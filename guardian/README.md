# Guardian v2.0 — Host Integrity & Malware Scanner

Cross-platform rootkit indicator and malware detection tool for
**Linux · Windows · macOS** — written in C++17, no external dependencies.

---

## Quick start

### Linux / Kali
```bash
# Build
make linux

# Run full scan (rootkit checks + signature scan of system dirs)
sudo ./build/guardian_linux full

# Scan a specific folder and fix what it finds
sudo ./build/guardian_linux scan ~/Downloads --apply

# Create a file-integrity baseline of system binaries
sudo ./build/guardian_linux baseline create /bin /usr/bin /etc /sbin
# ... later ...
sudo ./build/guardian_linux baseline check
```

### Windows (VirtualBox)
1. Copy `build/guardian.exe` **and** the `build/signatures/` folder into your VM
2. Open **Command Prompt as Administrator** (right-click → Run as Administrator)
3. Run:
```cmd
guardian.exe full
guardian.exe full --apply        <-- actually fix what it finds
guardian.exe baseline create C:\Windows\System32
guardian.exe baseline check
```

### macOS
```bash
# Install Xcode Command Line Tools first if needed:
xcode-select --install

# Build
make -f Makefile.mac      # or: clang++ -std=c++17 ... (see Makefile.mac)

sudo ./guardian full
```

---

## What it actually detects

### Linux (Kali / Debian / Ubuntu)
| Check | What it finds |
|---|---|
| Hidden process check | PIDs in `/proc` missing from `ps` (LD_PRELOAD userland rootkits: Azazel, Jynx2) |
| Kernel module check | Modules in `/proc/modules` hidden from `lsmod` or `/sys/module` (LKM rootkits: Diamorphine, Reptile) |
| LD_PRELOAD hijack | `/etc/ld.so.preload` non-empty or `LD_PRELOAD` env var set |
| SUID binary audit | Unexpected setuid binaries outside a standard whitelist |
| Hidden port check | Listening ports in `/proc/net/tcp[6]` missing from `ss -tln` |
| Kernel taint | Non-zero `/proc/sys/kernel/tainted` (out-of-tree/unsigned modules) |
| Cron/init audit | World-writable cron jobs or init scripts |
| Known artifacts | File paths associated with Diamorphine, Reptile, Azazel rootkits |
| Immutable files | System files with `chattr +i` (malware persistence trick) |
| Signature scan | SHA-256 hash match against signature DB |
| Double-extension | Files like `invoice.pdf.exe` (social engineering disguise) |
| Executable in /tmp | Binaries dropped in world-writable temp dirs |
| File integrity | Any byte-level change vs a saved baseline |

### Windows
| Check | What it finds |
|---|---|
| Hidden process check | PIDs from `NtQuerySystemInformation` missing from `CreateToolhelp32Snapshot` (DKOM rootkits) |
| Driver audit | Kernel drivers loaded from non-standard paths |
| Registry persistence | Suspicious entries in Run/RunOnce keys (LOLBins: PowerShell, wscript, mshta, etc.) |
| Service audit | Running services with binaries in temp directories |
| Hidden port check | Ports from `GetExtendedTcpTable` missing from `netstat` |
| Scheduled task audit | Tasks with suspicious program paths or LOLBins |
| AppInit_DLLs hijack | DLLs injected into every user32.dll process (Windows LD_PRELOAD equivalent) |
| Temp executables | `.exe/.dll/.sys` files in `%TEMP%` |
| Signature + heuristics | Same SHA-256 engine, double-extension detection, temp-dir executables |
| File integrity | Baseline compare across any scanned paths |

### macOS
| Check | What it finds |
|---|---|
| SIP status | System Integrity Protection enabled/disabled |
| Gatekeeper status | Gatekeeper enabled/disabled |
| Kernel extensions | Non-Apple kexts; known-malicious kext names |
| DYLD_INSERT_LIBRARIES | Library injection env vars set (macOS LD_PRELOAD equivalent) |
| Launch persistence | World-writable `.plist` files; plists referencing `/tmp` |
| Hidden processes | PIDs from `lsof` absent from `ps` |
| Legacy startup items | Non-empty `/Library/StartupItems` on modern macOS |
| Crontab audit | Cron entries that download from network or execute from `/tmp` |
| Signature + heuristics | Same SHA-256 engine across all platforms |
| File integrity | Baseline compare |

---

## Remediation

All scans **default to dry-run** — they tell you exactly what would be changed
without touching anything. Add `--apply` to act:

| Action | What actually happens |
|---|---|
| Signature/double-extension match | File moved to `quarantine/<timestamp>/`, permissions set to `000` (locked, unrunnable) |
| World-writable executable | World-write bit stripped (Linux/macOS) or read-only flag set (Windows) |
| Unexpected SUID binary | SUID bit removed |
| LD_PRELOAD hijack | `/etc/ld.so.preload` renamed to `.quarantined-<timestamp>` |
| Suspicious registry Run key | Value deleted from the Run/RunOnce key |
| AppInit_DLLs | (detected only — registry write needs manual verification first) |

**What Guardian will never auto-remove** — by design, for safety:
- Kernel modules (`rmmod` on a hostile module can crash the system or
  trigger a destructive payload — you get the exact manual command instead)
- Running processes (killing the wrong PID is an outage; inspect first)
- Services (stop + disable manually after confirming the finding)

Quarantined files are **moved, not deleted**. Review `./quarantine/` and
delete manually once you're confident.

---

## Signature database

`signatures/signatures.txt` ships with one entry: the EICAR test file hash —
the industry-standard string for verifying detection tools work without using
real malware. Add your own entries (format below) from threat intelligence
sources you trust:

```
# sha256,name,severity
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,EICAR-Test,LOW
<hash>,<malware name>,<LOW|MEDIUM|HIGH|CRITICAL>
```

---

## Integrity baselines

A baseline records the SHA-256 hash of every file under the paths you specify.
Running `baseline check` re-hashes everything and reports:
- **CRITICAL** — file changed (possible tampering)
- **HIGH** — file removed (possible covering of tracks)
- **MEDIUM** — new file appeared (possible implant)

**Important**: store `guardian_baseline.db` somewhere the scanned machine
cannot write to — a USB drive, another host, or a read-only network share.
If it lives on the same disk it's checking, an attacker with root access can
simply update it to match their changes. That's not a bug, it's physics.

---

## Honest limits — read this

No tool detects 100% of malware or rootkits. This one uses:

1. **Signatures** — only catches *known* hashes in your DB. Novel malware is invisible.
2. **Behavioral heuristics** — pattern-based red flags. Produce false positives.
   Every finding needs a human to look at it.
3. **Cross-view consistency checks** — detects rootkits that hide from one view
   (`ps`, `lsmod`, `netstat`) but not another (`/proc`, `/sys/module`,
   `NtQuerySystemInformation`). A sufficiently sophisticated kernel rootkit
   that controls all views simultaneously can defeat this.

**If you genuinely believe your system is compromised**, the most reliable
approach is to **boot from trusted external media and inspect the disk
offline**. Nothing running on a live, potentially-compromised system can
fully trust its own view of that system — including Guardian.

Guardian is for everyday hygiene checks, catching known/common threats,
and giving you early warning of unexpected changes. That's genuinely useful.
It's not a guarantee, and I'd rather tell you that upfront.

---

## Building from source

### Linux / Kali
```bash
make linux         # builds build/guardian_linux
make windows       # cross-compiles build/guardian.exe (needs mingw-w64)
                   # apt install gcc-mingw-w64-x86-64-win32 g++-mingw-w64-x86-64-win32
```

### macOS
```bash
clang++ -std=c++17 -O2 -Wall -Iinclude -DGUARDIAN_MACOS \
    src/main.cpp src/utils.cpp src/sha256.cpp src/scanner.cpp \
    src/integrity.cpp src/remediation.cpp platform/macos/checks.cpp \
    -o guardian
```

### Windows (Visual Studio / MSVC)
Use CMake:
```cmd
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```
Or with mingw on Windows:
```cmd
g++ -std=c++17 -O2 -Iinclude -DGUARDIAN_WINDOWS ^
    src/main.cpp src/utils.cpp src/sha256.cpp src/scanner.cpp ^
    src/integrity.cpp src/remediation.cpp platform/windows/checks.cpp ^
    -o guardian.exe -lws2_32 -liphlpapi -lpsapi -ladvapi32
```
