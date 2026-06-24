#include "../../include/platform.hpp"
#ifdef GUARDIAN_MACOS

#include "../../include/utils.hpp"
#include "../../include/remediation.hpp"
#include <iostream>
#include <fstream>
#include <set>
#include <sstream>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <climits>

namespace guardian {
namespace platform {

namespace {

// ── SIP (System Integrity Protection) ───────────────────────────────────────
void check_sip(){
    std::string out=run_command("csrutil status 2>/dev/null");
    if(out.find("enabled")!=std::string::npos){
        report(Severity::INFO,"SYSTEM INTEGRITY PROTECTION",
            "SIP is enabled. Core system directories are protected from modification.");
    } else if(out.find("disabled")!=std::string::npos){
        report(Severity::HIGH,"SIP DISABLED",
            "System Integrity Protection is DISABLED.\n"
            "  This removes kernel-level protection from /System, /usr, /bin, /sbin.\n"
            "  Re-enable: boot to Recovery Mode, run 'csrutil enable', reboot.\n"
            "  Disabling SIP is required by some rootkits before they can install.");
    } else {
        report(Severity::INFO,"SYSTEM INTEGRITY PROTECTION",
            "SIP status unknown (csrutil output: "+trim(out)+")");
    }
}

// ── Kernel Extensions ────────────────────────────────────────────────────────
void check_kexts(){
    // kextstat lists loaded kernel extensions
    std::string out=run_command("kextstat 2>/dev/null");
    std::set<std::string> suspicious_vendors={
        // 3rd-party kexts that are not from well-known vendors warrant scrutiny
    };
    // Flag kexts from non-Apple, non-well-known vendors
    for(auto& line:split_lines(out)){
        if(line.empty()||line[0]==' '&&line.find("com.apple")!=std::string::npos) continue;
        if(line.find("com.apple")!=std::string::npos) continue; // Apple kext, skip
        // Non-Apple kext: report for awareness
        // (Most 3rd-party kexts are legitimate: VirtualBox, VMware, antivirus, etc.)
        std::istringstream iss(line);
        std::string idx,refs,addr,size,wired,name;
        iss>>idx>>refs>>addr>>size>>wired>>name;
        if(!name.empty()&&name!="Name"){
            report(Severity::INFO,"THIRD-PARTY KEXT",
                name+" is a non-Apple kernel extension. "
                "Legitimate for VMs, drivers, etc. — verify you installed it.");
        }
    }
    // Check for known malicious kext names
    const std::vector<std::string> known_bad={
        "com.osmium.load","com.blackcat","OSXRootkit"
    };
    for(auto& b:known_bad){
        if(out.find(b)!=std::string::npos)
            report(Severity::CRITICAL,"KNOWN MALICIOUS KEXT",
                "'"+b+"' is loaded — matches a known macOS rootkit kernel extension.");
    }
}

// ── DYLD_INSERT_LIBRARIES (macOS equivalent of LD_PRELOAD) ──────────────────
void check_dyld_insert(){
    const char* env=std::getenv("DYLD_INSERT_LIBRARIES");
    if(env&&strlen(env)>0)
        report(Severity::HIGH,"DYLD_INSERT_LIBRARIES",
            "DYLD_INSERT_LIBRARIES is set: '"+std::string(env)+"'\n"
            "  This is the macOS equivalent of LD_PRELOAD — injects libraries "
            "into every process in this shell session.\n"
            "  Unset with: unset DYLD_INSERT_LIBRARIES");

    const char* env2=std::getenv("DYLD_LIBRARY_PATH");
    if(env2&&strlen(env2)>0)
        report(Severity::MEDIUM,"DYLD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH is set: '"+std::string(env2)+"'\n"
            "  Can be used to redirect dylib loading to attacker-controlled libraries.");
}

// ── Launch Agents/Daemons (persistence mechanism) ───────────────────────────
void check_launch_persistence(){
    const std::vector<std::string> dirs={
        "/Library/LaunchDaemons",
        "/Library/LaunchAgents",
        "/System/Library/LaunchDaemons",
        "/System/Library/LaunchAgents",
    };
    // Add user-specific dirs
    const char* home=std::getenv("HOME");
    std::vector<std::string> all_dirs=dirs;
    if(home){
        all_dirs.push_back(std::string(home)+"/Library/LaunchAgents");
    }

    for(auto& d:all_dirs){
        if(!path_is_dir(d)) continue;
        walk_files(d,[&](const std::string& f){
            if(f.size()<6||f.substr(f.size()-6)!=".plist") return;
            // World-writable plist = any user can change what gets launched
            if(is_world_writable(f)){
                report(Severity::HIGH,"WORLD-WRITABLE LAUNCH PLIST",
                    f+" is world-writable. Any user can modify what this launches.");
                remediation::fix_permissions(f,false,true,"removed world-write on launch plist");
            }
            // Read file and look for suspicious program paths
            std::ifstream in(f);
            std::string content((std::istreambuf_iterator<char>(in)),{});
            if(content.find("/tmp/")!=std::string::npos||
               content.find("/var/tmp/")!=std::string::npos){
                report(Severity::HIGH,"SUSPICIOUS LAUNCH ITEM",
                    f+" references /tmp or /var/tmp as a program path.\n"
                    "  Review: plutil -p '"+f+"'");
            }
        });
    }
}

// ── Hidden processes (macOS sysctl-based) ───────────────────────────────────
void check_hidden_processes(){
    // Compare ps -axo pid output with /proc equivalent:
    // macOS doesn't have /proc but we can use sysctl KERN_PROC
    // For simplicity: cross-check ps -ax against lsof -n
    std::set<int> ps_pids, lsof_pids;

    for(auto& l:split_lines(run_command("ps -axo pid= 2>/dev/null"))){
        auto t=trim(l); if(!t.empty()) try{ ps_pids.insert(std::stoi(t)); }catch(...){}
    }
    // lsof lists PIDs using file descriptors; any PID there not in ps is suspicious
    for(auto& l:split_lines(run_command("lsof -n -F p 2>/dev/null"))){
        if(!l.empty()&&l[0]=='p') try{ lsof_pids.insert(std::stoi(l.substr(1))); }catch(...){}
    }

    bool found=false;
    for(int pid:lsof_pids){
        if(pid==0) continue;
        if(ps_pids.find(pid)==ps_pids.end()){
            report(Severity::HIGH,"POSSIBLE HIDDEN PROCESS",
                "PID "+std::to_string(pid)+" appears in lsof but not `ps`.\n"
                "  Manual check: sudo lsof -p "+std::to_string(pid));
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"PROCESS CHECK","No hidden processes detected via ps/lsof cross-check.");
}

// ── Gatekeeper status ────────────────────────────────────────────────────────
void check_gatekeeper(){
    std::string out=run_command("spctl --status 2>/dev/null");
    if(out.find("enabled")!=std::string::npos){
        report(Severity::INFO,"GATEKEEPER","Gatekeeper is enabled. Unsigned apps are blocked by default.");
    } else {
        report(Severity::HIGH,"GATEKEEPER DISABLED",
            "Gatekeeper is disabled. Unsigned and unnotarized applications can run without warning.\n"
            "  Re-enable: sudo spctl --master-enable");
    }
}

// ── Startup items (legacy) ───────────────────────────────────────────────────
void check_startup_items(){
    const std::vector<std::string> paths={"/Library/StartupItems","/System/Library/StartupItems"};
    for(auto& p:paths){
        if(path_is_dir(p)){
            // Non-empty legacy StartupItems directory is suspicious on modern macOS
            int count=0;
            walk_files(p,[&](const std::string&){ ++count; });
            if(count>0)
                report(Severity::MEDIUM,"LEGACY STARTUP ITEMS",
                    p+" contains "+std::to_string(count)+" file(s). "
                    "Legacy startup items are deprecated since macOS 10.4 and "
                    "their presence on a modern system warrants inspection.");
        }
    }
}

// ── CronTab (shared with Linux approach) ─────────────────────────────────────
void check_crontabs(){
    std::string out=run_command("crontab -l 2>/dev/null");
    for(auto& line:split_lines(out)){
        if(line.empty()||line[0]=='#') continue;
        std::string low=line;
        for(char& c:low) c=tolower((unsigned char)c);
        if(low.find("/tmp/")!=std::string::npos||low.find("curl")!=std::string::npos||
           low.find("wget")!=std::string::npos){
            report(Severity::HIGH,"SUSPICIOUS CRONTAB ENTRY",
                line+"\n  Crontab entry downloads from network or executes from /tmp.");
        }
    }
}

} // anon

// ── Platform interface ───────────────────────────────────────────────────────
std::string name() { return "macOS"; }

std::vector<std::string> default_scan_dirs(){
    const char* home=std::getenv("HOME");
    std::vector<std::string> dirs={
        "/usr/bin","/bin","/sbin","/usr/sbin","/tmp","/var/tmp","/usr/local/bin"
    };
    if(home){
        dirs.push_back(std::string(home)+"/Library");
        dirs.push_back(std::string(home)+"/Downloads");
    }
    return dirs;
}
std::string default_sigdb_path()    { return "signatures/signatures.txt"; }
std::string default_baseline_path() { return "guardian_baseline.db"; }

void run_all_checks(){
    std::cout<<"\n\033[1m── macOS Rootkit & Malware Indicator Checks ──\033[0m\n\n";
    check_sip();
    check_gatekeeper();
    check_kexts();
    check_dyld_insert();
    check_launch_persistence();
    check_hidden_processes();
    check_startup_items();
    check_crontabs();
}

} // namespace platform
} // namespace guardian
#endif // GUARDIAN_MACOS
