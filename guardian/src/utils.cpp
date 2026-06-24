#include "utils.hpp"
#include "platform.hpp"
#include <iostream>
#include <sstream>
#include <cstring>
#include <cstdio>
#include <algorithm>

// ── Platform-specific includes ───────────────────────────────────────────────
#ifdef GUARDIAN_WINDOWS
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <direct.h>  // _getcwd
#else
  #include <dirent.h>
  #include <sys/stat.h>
  #include <unistd.h>
  #include <climits>
  #include <cstdlib>
#endif

namespace guardian {

// ── Internal state ───────────────────────────────────────────────────────────
namespace {
int             g_findings       = 0;
RemediationMode g_remediation    = RemediationMode::DRY_RUN;

const char* RESET   = "\033[0m";
const char* BOLD    = "\033[1m";
const char* RED     = "\033[31m";
const char* YELLOW  = "\033[33m";
const char* CYAN    = "\033[36m";
const char* MAGENTA = "\033[35m";
const char* DIM     = "\033[2m";

// Windows console doesn't support ANSI by default in older builds; we
// enable it at startup via enable_ansi_on_windows() in main.
const char* sev_color(Severity s) {
    switch (s) {
        case Severity::CRITICAL: return RED;
        case Severity::HIGH:     return RED;
        case Severity::MEDIUM:   return YELLOW;
        case Severity::LOW:      return CYAN;
        default:                 return DIM;
    }
}
const char* sev_label(Severity s) {
    switch (s) {
        case Severity::CRITICAL: return "CRITICAL";
        case Severity::HIGH:     return "HIGH";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::LOW:      return "LOW";
        default:                 return "INFO";
    }
}
} // anon namespace

// ── Report / finding counter ─────────────────────────────────────────────────
void report(Severity sev, const std::string& cat, const std::string& msg) {
    if (sev != Severity::INFO) ++g_findings;
    std::cout << sev_color(sev) << BOLD
              << "[" << sev_label(sev) << "]" << RESET
              << " " << MAGENTA << cat << RESET
              << " - " << msg << "\n";
}
int  finding_count()       { return g_findings; }
void reset_finding_count() { g_findings = 0; }

// ── Remediation mode ─────────────────────────────────────────────────────────
void            set_remediation_mode(RemediationMode m) { g_remediation = m; }
RemediationMode remediation_mode()                      { return g_remediation; }

bool running_as_root() {
#ifdef GUARDIAN_WINDOWS
    // Check for elevated token (Administrator or SYSTEM)
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev;
    DWORD sz = sizeof(elev);
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elev, sz, &sz))
        elevated = (elev.TokenIsElevated != 0);
    CloseHandle(token);
    return elevated;
#else
    return geteuid() == 0;
#endif
}

// ── String helpers ───────────────────────────────────────────────────────────
std::vector<std::string> split(const std::string& text, char delim) {
    std::vector<std::string> out;
    std::stringstream ss(text);
    std::string item;
    while (std::getline(ss, item, delim)) out.push_back(item);
    return out;
}
std::vector<std::string> split_lines(const std::string& t) { return split(t, '\n'); }
std::string trim(const std::string& s) {
    auto a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    auto b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

// ── Filesystem helpers ───────────────────────────────────────────────────────
#ifdef GUARDIAN_WINDOWS

bool file_exists(const std::string& path) {
    DWORD attr = GetFileAttributesA(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES;
}
bool path_is_dir(const std::string& path) {
    DWORD attr = GetFileAttributesA(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}
std::string canonical_path(const std::string& path) {
    char buf[MAX_PATH];
    DWORD n = GetFullPathNameA(path.c_str(), MAX_PATH, buf, nullptr);
    if (n == 0 || n >= MAX_PATH) return path;
    return std::string(buf);
}
bool is_world_writable(const std::string& path) {
    // On Windows "world writable" = Everyone has WRITE_DAC / GENERIC_WRITE.
    // We approximate by checking if the file is not read-only and is accessible
    // to non-privileged users via ACL.
    DWORD attr = GetFileAttributesA(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    // If not read-only: potentially writable. Full ACL check needs Security APIs.
    return !(attr & FILE_ATTRIBUTE_READONLY);
}
bool has_suid_bit(const std::string&) { return false; }
bool has_sgid_bit(const std::string&) { return false; }

void walk_files(const std::string& root,
                const std::function<void(const std::string&)>& cb,
                bool /*follow_symlinks*/) {
    std::string pattern = root;
    if (!pattern.empty() && pattern.back() != '\\' && pattern.back() != '/')
        pattern += "\\";
    pattern += "*";

    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::string name = fd.cFileName;
        if (name == "." || name == "..") continue;
        std::string full = root;
        if (!full.empty() && full.back() != '\\' && full.back() != '/')
            full += "\\";
        full += name;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walk_files(full, cb, false);
        } else if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            cb(full);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

std::string run_command(const std::string& cmd) {
    std::string result;
    std::string full_cmd = cmd + " 2>NUL";
    FILE* pipe = _popen(full_cmd.c_str(), "r");
    if (!pipe) return result;
    char buf[4096];
    while (fgets(buf, sizeof(buf), pipe)) result += buf;
    _pclose(pipe);
    return result;
}

#else // Linux / macOS

bool file_exists(const std::string& path) {
    struct stat st; return stat(path.c_str(), &st) == 0;
}
bool path_is_dir(const std::string& path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) return false;
    return S_ISDIR(st.st_mode);
}
std::string canonical_path(const std::string& path) {
    char resolved[PATH_MAX];
    if (realpath(path.c_str(), resolved)) return std::string(resolved);
    return path;
}
bool is_world_writable(const std::string& path) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) return false;
    return (st.st_mode & S_IWOTH) != 0;
}
bool has_suid_bit(const std::string& path) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) return false;
    return (st.st_mode & S_ISUID) != 0;
}
bool has_sgid_bit(const std::string& path) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) return false;
    return (st.st_mode & S_ISGID) != 0;
}
void walk_files(const std::string& root,
                const std::function<void(const std::string&)>& cb,
                bool follow_symlinks) {
    DIR* dir = opendir(root.c_str());
    if (!dir) return;
    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name = entry->d_name;
        if (name == "." || name == "..") continue;
        std::string full = root;
        if (!full.empty() && full.back() != '/') full += "/";
        full += name;
        struct stat st;
        int rc = follow_symlinks ? stat(full.c_str(), &st) : lstat(full.c_str(), &st);
        if (rc != 0) continue;
        if (S_ISLNK(st.st_mode) && !follow_symlinks) continue;
        if (S_ISDIR(st.st_mode))       walk_files(full, cb, follow_symlinks);
        else if (S_ISREG(st.st_mode))  cb(full);
    }
    closedir(dir);
}
std::string run_command(const std::string& cmd) {
    std::string result;
    FILE* pipe = popen(cmd.c_str(), "r");
    if (!pipe) return result;
    char buf[4096];
    while (fgets(buf, sizeof(buf), pipe)) result += buf;
    pclose(pipe);
    return result;
}

#endif // platform

} // namespace guardian
