#include "../../include/platform.hpp"
#ifdef GUARDIAN_LINUX

#include "../../include/utils.hpp"
#include "../../include/remediation.hpp"
#include <dirent.h>
#include <fstream>
#include <set>
#include <sstream>
#include <cstdlib>
#include <cstring>
#include <climits>
#include <cctype>
#include <algorithm>
#include <iostream>

namespace guardian {
namespace platform {

namespace {

bool is_digits(const std::string& s){
    if(s.empty()) return false;
    for(char c:s) if(!isdigit((unsigned char)c)) return false;
    return true;
}

// ── Process listing ──────────────────────────────────────────────────────────
std::set<int> pids_from_proc(){
    std::set<int> pids;
    DIR* d=opendir("/proc"); if(!d) return pids;
    struct dirent* e;
    while((e=readdir(d))!=nullptr){
        std::string n=e->d_name;
        if(is_digits(n)) pids.insert(std::stoi(n));
    }
    closedir(d);
    return pids;
}
std::set<int> pids_from_ps(){
    std::set<int> pids;
    for(auto& l:split_lines(run_command("ps -e -o pid= 2>/dev/null"))){
        auto t=trim(l);
        if(is_digits(t)) pids.insert(std::stoi(t));
    }
    return pids;
}

// ── Module listing ───────────────────────────────────────────────────────────
std::set<std::string> mods_from_proc(){
    std::set<std::string> m;
    std::ifstream f("/proc/modules");
    std::string line;
    while(std::getline(f,line)){
        std::istringstream iss(line); std::string n; iss>>n;
        if(!n.empty()) m.insert(n);
    }
    return m;
}
std::set<std::string> mods_from_lsmod(){
    std::set<std::string> m;
    auto lines=split_lines(run_command("lsmod 2>/dev/null"));
    for(size_t i=1;i<lines.size();++i){
        std::istringstream iss(lines[i]); std::string n; iss>>n;
        if(!n.empty()) m.insert(n);
    }
    return m;
}
std::set<std::string> mods_from_sysfs(){
    std::set<std::string> m;
    DIR* d=opendir("/sys/module"); if(!d) return m;
    struct dirent* e;
    while((e=readdir(d))!=nullptr){
        std::string n=e->d_name;
        if(n!="."&&n!="..") m.insert(n);
    }
    closedir(d);
    return m;
}

// ── SUID whitelist ───────────────────────────────────────────────────────────
const std::set<std::string>& suid_whitelist(){
    static const std::set<std::string> wl={
        "/usr/bin/sudo","/usr/bin/su","/usr/bin/passwd","/usr/bin/mount",
        "/usr/bin/umount","/usr/bin/chsh","/usr/bin/chfn","/usr/bin/gpasswd",
        "/usr/bin/newgrp","/usr/bin/pkexec","/usr/bin/fusermount",
        "/usr/bin/fusermount3","/usr/lib/openssh/ssh-keysign","/usr/bin/crontab",
        "/usr/sbin/pppd","/usr/bin/at","/usr/bin/ksu",
        "/usr/bin/Xorg","/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
        "/usr/lib/policykit-1/polkit-agent-helper-1"
    };
    return wl;
}

// ── Known rootkit artifact paths ─────────────────────────────────────────────
struct Artifact { std::string path, desc; };
const std::vector<Artifact>& known_artifacts(){
    static const std::vector<Artifact> a={
        {"/etc/ld.so.preload.bak","backup of preload hijack"},
        {"/lib/modules/diamorphine.ko","Diamorphine LKM rootkit"},
        {"/reptile","Reptile rootkit install path"},
        {"/dev/reptile","Reptile rootkit control device"},
        {"/dev/.udev","legacy rootkit hide-path"},
        {"/tmp/.X11-unix/.font-unix","malware staging disguise"},
        {"/usr/lib/.egcache","legacy rootkit artifact"},
        {"/usr/lib/.ROOT","legacy rootkit artifact"},
    };
    return a;
}

// ── Individual checks ────────────────────────────────────────────────────────
void check_hidden_processes(){
    auto proc=pids_from_proc(), ps=pids_from_ps();
    bool found=false;
    for(int pid:proc){
        if(ps.find(pid)==ps.end()){
            if(!file_exists("/proc/"+std::to_string(pid))) continue; // race
            report(Severity::HIGH,"HIDDEN PROCESS",
                "PID "+std::to_string(pid)+" visible in /proc but absent from `ps`. "
                "Possible LD_PRELOAD userland rootkit hiding it.\n"
                "  Inspect manually: cat /proc/"+std::to_string(pid)+"/cmdline");
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"PROCESS LISTING","/proc and `ps` agree — no hidden PIDs detected.");
}

void check_kernel_modules(){
    auto pm=mods_from_proc(), lm=mods_from_lsmod(), sm=mods_from_sysfs();
    if(lm.empty()){
        report(Severity::INFO,"KERNEL MODULES","`lsmod` unavailable — skipping cross-check.");
        return;
    }
    bool found=false;
    for(auto& m:pm){
        if(lm.find(m)==lm.end()){
            report(Severity::CRITICAL,"MODULE HIDDEN FROM LSMOD",
                "Module '"+m+"' in /proc/modules but not in `lsmod`. "
                "Strong indicator of a kernel-level rootkit.\n"
                "  Manual check: cat /proc/modules | grep "+m);
            found=true;
        }
        if(sm.find(m)==sm.end()){
            report(Severity::HIGH,"MODULE HIDDEN FROM SYSFS",
                "Module '"+m+"' in /proc/modules but no /sys/module/"+m+" entry.");
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"KERNEL MODULES","Module listings consistent — no hiding detected.");
}

void check_ld_preload(){
    const char* env=std::getenv("LD_PRELOAD");
    if(env&&strlen(env)>0)
        report(Severity::MEDIUM,"LD_PRELOAD (ENV)",
            "LD_PRELOAD is set in this shell: '"+std::string(env)+"'.\n"
            "  Legitimate uses exist but this is the #1 userland rootkit technique.");

    std::ifstream f("/etc/ld.so.preload");
    if(f.is_open()){
        std::string c((std::istreambuf_iterator<char>(f)),{});
        if(!trim(c).empty()){
            report(Severity::CRITICAL,"LD_PRELOAD HIJACK",
                "/etc/ld.so.preload is non-empty — injecting libraries into EVERY process:\n"
                "  "+trim(c)+"\n"
                "  Classic technique: Azazel, Jynx2, and most Linux userland rootkits.\n"
                "  If you did not put this there, your system is likely compromised.");
            remediation::disable_ld_preload_hijack();
        }
    }
}

void check_suid_binaries(){
    const std::vector<std::string> dirs={
        "/usr/bin","/bin","/sbin","/usr/sbin","/usr/local/bin","/usr/local/sbin"
    };
    const auto& wl=suid_whitelist();
    std::set<std::string> seen;
    bool found=false;
    for(auto& d:dirs){
        if(!path_is_dir(d)) continue;
        walk_files(d,[&](const std::string& f){
            if(!has_suid_bit(f)) return;
            std::string real=canonical_path(f);
            if(!seen.insert(real).second) return;
            if(wl.find(f)!=wl.end()||wl.find(real)!=wl.end()) return;
            report(Severity::MEDIUM,"UNEXPECTED SUID BINARY",
                real+" has SUID set — not in standard whitelist.\n"
                "  Every unexpected SUID binary is a potential privilege-escalation vector.");
            remediation::fix_permissions(real,true,false,"removed unexpected SUID bit");
            found=true;
        });
    }
    if(!found) report(Severity::INFO,"SUID BINARIES","No unexpected SUID binaries found.");
}

void check_hidden_sockets(){
    auto parse=[](const std::string& p){
        std::set<int> ports;
        std::ifstream f(p); std::string line; bool first=true;
        while(std::getline(f,line)){
            if(first){first=false;continue;}
            std::istringstream iss(line);
            std::string sl,la,ra,st; iss>>sl>>la>>ra>>st;
            if(st!="0A") continue;
            auto col=la.find(':');
            if(col==std::string::npos) continue;
            ports.insert(std::stoi(la.substr(col+1),nullptr,16));
        }
        return ports;
    };
    auto kp=parse("/proc/net/tcp");
    for(int p:parse("/proc/net/tcp6")) kp.insert(p);

    std::set<int> ss_ports;
    for(auto& line:split_lines(run_command("ss -tln 2>/dev/null"))){
        auto pos=line.rfind(':');
        if(pos==std::string::npos) continue;
        auto rest=trim(line.substr(pos+1));
        std::istringstream iss(rest); std::string ps; iss>>ps;
        if(is_digits(ps)) ss_ports.insert(std::stoi(ps));
    }
    if(ss_ports.empty()){
        report(Severity::INFO,"NETWORK SOCKETS","`ss` unavailable — skipping socket cross-check.");
        return;
    }
    bool found=false;
    for(int port:kp){
        if(ss_ports.find(port)==ss_ports.end()){
            report(Severity::HIGH,"HIDDEN LISTENING PORT",
                "Port "+std::to_string(port)+" listening per /proc/net/tcp "
                "but absent from `ss -tln`.\n"
                "  Manual check: sudo lsof -i :"+std::to_string(port));
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"NETWORK SOCKETS","Socket listings consistent — no hidden ports.");
}

void check_kernel_taint(){
    std::ifstream f("/proc/sys/kernel/tainted");
    if(!f.is_open()) return;
    int t=0; f>>t;
    if(t==0)
        report(Severity::INFO,"KERNEL TAINT","Kernel is clean (taint=0).");
    else
        report(Severity::MEDIUM,"KERNEL TAINTED",
            "Kernel taint="+std::to_string(t)+". "
            "Out-of-tree, unsigned, or staging module loaded.\n"
            "  Often legitimate (e.g. GPU drivers). Check: dmesg | grep -i taint");
}

void check_cron_and_rc(){
    const std::vector<std::string> suspect_dirs={
        "/etc/cron.d","/etc/cron.daily","/etc/cron.hourly",
        "/var/spool/cron/crontabs","/etc/rc.d","/etc/init.d"
    };
    for(auto& d:suspect_dirs){
        if(!path_is_dir(d)) continue;
        walk_files(d,[&](const std::string& f){
            if(is_world_writable(f))
                report(Severity::HIGH,"WORLD-WRITABLE CRON/INIT SCRIPT",
                    f+" is world-writable — any user can modify what it runs.\n"
                    "  This is a classic persistence and privilege-escalation vector.");
        });
    }
}

void check_known_artifacts(){
    bool found=false;
    for(auto& a:known_artifacts()){
        if(file_exists(a.path)){
            report(Severity::CRITICAL,"KNOWN ROOTKIT ARTIFACT",
                a.path+" exists — "+a.desc+". "
                "This path has no legitimate everyday use.");
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"KNOWN ARTIFACTS","No known rootkit artifact paths found.");
}

void check_immutable_files(){
    // Check if critical system binaries have been made immutable (chattr +i)
    // as a persistence trick to prevent their replacement.
    std::string out=run_command("lsattr /etc/passwd /etc/shadow /etc/hosts 2>/dev/null");
    for(auto& line:split_lines(out)){
        if(line.size()<16) continue;
        if(line[4]=='i'){ // immutable flag column
            auto parts=split(line,' ');
            if(parts.size()>=2)
                report(Severity::HIGH,"IMMUTABLE SYSTEM FILE",
                    parts.back()+" has the immutable flag (chattr +i). "
                    "Malware sometimes sets this to prevent security tools from "
                    "modifying or removing it.\n"
                    "  Remove with: sudo chattr -i "+parts.back());
        }
    }
}

} // anon

// ── Platform interface ───────────────────────────────────────────────────────
std::string name() { return "Linux"; }

std::vector<std::string> default_scan_dirs(){
    return {"/usr/bin","/bin","/sbin","/usr/sbin","/tmp","/dev/shm","/usr/local/bin"};
}
std::string default_sigdb_path()   { return "signatures/signatures.txt"; }
std::string default_baseline_path(){ return "guardian_baseline.db"; }

void run_all_checks(){
    std::cout<<"\n\033[1m── Linux Rootkit & Malware Indicator Checks ──\033[0m\n\n";
    check_hidden_processes();
    check_kernel_modules();
    check_ld_preload();
    check_suid_binaries();
    check_hidden_sockets();
    check_kernel_taint();
    check_cron_and_rc();
    check_known_artifacts();
    check_immutable_files();
}

} // namespace platform
} // namespace guardian
#endif // GUARDIAN_LINUX
