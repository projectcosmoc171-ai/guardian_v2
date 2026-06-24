#pragma once
#include <string>

namespace guardian {
namespace remediation {

// Moves file to ./quarantine/<timestamp>/ and locks it down (chmod 000 / deny ACL).
// Honors remediation_mode(): OFF=no-op, DRY_RUN=print only, APPLY=act.
bool quarantine_file(const std::string& path, const std::string& reason);

// Clears SUID/SGID and/or world-write bits (POSIX) or sets read-only (Windows).
bool fix_permissions(const std::string& path,
                     bool clear_suid_sgid, bool clear_world_write,
                     const std::string& reason);

// Linux/macOS: disables /etc/ld.so.preload hijack by renaming it.
// Windows: removes a specific registry Run key value.
bool disable_ld_preload_hijack();
bool remove_registry_run_key(const std::string& key_path, const std::string& value_name);

} // namespace remediation
} // namespace guardian
