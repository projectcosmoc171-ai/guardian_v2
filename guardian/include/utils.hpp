#pragma once
#include <string>
#include <vector>
#include <functional>

namespace guardian {

// ── Severity & reporting ────────────────────────────────────────────────────
enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL };

void report(Severity sev, const std::string& category, const std::string& message);

int  finding_count();
void reset_finding_count();

// ── Remediation mode ────────────────────────────────────────────────────────
enum class RemediationMode { OFF, DRY_RUN, APPLY };
void            set_remediation_mode(RemediationMode m);
RemediationMode remediation_mode();
bool            running_as_root();   // root on Linux/macOS, elevated on Windows

// ── String helpers ──────────────────────────────────────────────────────────
std::vector<std::string> split_lines(const std::string& text);
std::vector<std::string> split(const std::string& text, char delim);
std::string trim(const std::string& s);

// ── Cross-platform filesystem helpers ───────────────────────────────────────
bool        file_exists(const std::string& path);
bool        path_is_dir(const std::string& path);
std::string canonical_path(const std::string& path);  // resolves symlinks/junction points

// Recursively walk a directory; cb called for every regular file.
// follow_symlinks defaults to false.
void walk_files(const std::string& root,
                const std::function<void(const std::string&)>& cb,
                bool follow_symlinks = false);

// ── Permission / attribute helpers ─────────────────────────────────────────
bool is_world_writable(const std::string& path);
bool has_suid_bit(const std::string& path);   // Linux/macOS only; always false on Windows
bool has_sgid_bit(const std::string& path);   // Linux/macOS only; always false on Windows

// Execute a system command and capture stdout.
// ONLY used for well-known fixed command strings — never built from user input.
std::string run_command(const std::string& cmd);

} // namespace guardian
