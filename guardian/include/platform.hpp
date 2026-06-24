#pragma once

// ── Platform detection ──────────────────────────────────────────────────────
#if defined(_WIN32) || defined(_WIN64)
  #define GUARDIAN_WINDOWS 1
#elif defined(__APPLE__) && defined(__MACH__)
  #define GUARDIAN_MACOS 1
#elif defined(__linux__)
  #define GUARDIAN_LINUX 1
#else
  #error "Unsupported platform. Guardian supports Linux, Windows, and macOS."
#endif

#include <string>
#include <vector>

namespace guardian {
namespace platform {

// Each platform module implements this single entry point.
// It runs all platform-specific rootkit / malware-indicator checks
// and emits findings via guardian::report().
void run_all_checks();

// Returns a list of directory paths to scan by default on this platform.
std::vector<std::string> default_scan_dirs();

// Returns the default path for the signature database on this platform.
std::string default_sigdb_path();

// Returns the default baseline database path on this platform.
std::string default_baseline_path();

// Platform display name for banner/report.
std::string name();

} // namespace platform
} // namespace guardian
