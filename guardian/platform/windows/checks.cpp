#include "../../include/platform.hpp"
#ifdef GUARDIAN_WINDOWS

#ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winsvc.h>
#include <winreg.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <ntsecapi.h>

#include "../../include/utils.hpp"
#include "../../include/remediation.hpp"
#include <iostream>
#include <set>
#include <vector>
#include <string>
#include <algorithm>
#include <sstream>

// NtQuerySystemInformation declaration (undocumented but stable since NT 4)
typedef LONG NTSTATUS;
#define STATUS_SUCCESS 0
#define STATUS_INFO_LENGTH_MISMATCH 0xC0000004

typedef struct _SYSTEM_PROCESS_INFO {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    BYTE  Reserved1[48];
    PVOID Reserved2[3];
    HANDLE UniqueProcessId;
    PVOID Reserved3;
    ULONG HandleCount;
    BYTE  Reserved4[4];
    PVOID Reserved5[11];
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER Reserved6[6];
} SYSTEM_PROCESS_INFO;

typedef NTSTATUS(WINAPI* NtQuerySystemInformation_t)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

namespace guardian {
namespace platform {

namespace {

// ── Process: Toolhelp vs NtQuerySystemInformation ───────────────────────────
std::set<DWORD> pids_from_toolhelp(){
    std::set<DWORD> pids;
    HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snap==INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32 pe; pe.dwSize=sizeof(pe);
    if(Process32First(snap,&pe)){
        do{ pids.insert(pe.th32ProcessID); } while(Process32Next(snap,&pe));
    }
    CloseHandle(snap);
    return pids;
}

std::set<DWORD> pids_from_nt(){
    std::set<DWORD> pids;
    HMODULE ntdll=GetModuleHandleA("ntdll.dll");
    if(!ntdll) return pids;
    auto NtQSI = reinterpret_cast<NtQuerySystemInformation_t>(
        reinterpret_cast<void*>(GetProcAddress(ntdll,"NtQuerySystemInformation")));
    if(!NtQSI) return pids;

    std::vector<BYTE> buf(1024*1024);
    ULONG ret=0;
    NTSTATUS st=NtQSI(5,buf.data(),(ULONG)buf.size(),&ret);
    if(st!=STATUS_SUCCESS) return pids;

    SYSTEM_PROCESS_INFO* pi=(SYSTEM_PROCESS_INFO*)buf.data();
    while(true){
        pids.insert((DWORD)(uintptr_t)pi->UniqueProcessId);
        if(pi->NextEntryOffset==0) break;
        pi=(SYSTEM_PROCESS_INFO*)((BYTE*)pi+pi->NextEntryOffset);
    }
    return pids;
}

void check_hidden_processes(){
    auto th=pids_from_toolhelp(), nt=pids_from_nt();
    if(nt.empty()){
        report(Severity::INFO,"PROCESS CHECK","NtQuerySystemInformation unavailable.");
        return;
    }
    bool found=false;
    // PIDs in NT list but NOT in Toolhelp = hidden from userland tools
    for(DWORD pid:nt){
        if(pid==0||pid==4) continue; // System Idle / System
        if(th.find(pid)==th.end()){
            report(Severity::HIGH,"HIDDEN PROCESS",
                "PID "+std::to_string(pid)+" visible to NtQuerySystemInformation "
                "but absent from CreateToolhelp32Snapshot.\n"
                "  This is a classic DKOM (Direct Kernel Object Manipulation) rootkit indicator.\n"
                "  Manual check: tasklist /FI \"PID eq "+std::to_string(pid)+"\"");
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"PROCESS CHECK","Toolhelp and NtQuerySystemInformation agree — no hidden PIDs.");
}

// ── Kernel drivers ───────────────────────────────────────────────────────────
void check_unsigned_drivers(){
    // Enumerate loaded drivers via EnumDeviceDrivers
    std::vector<LPVOID> drivers(1024);
    DWORD needed=0;
    if(!EnumDeviceDrivers(drivers.data(),(DWORD)(drivers.size()*sizeof(LPVOID)),&needed)){
        report(Severity::INFO,"DRIVER CHECK","EnumDeviceDrivers failed — insufficient privileges?");
        return;
    }
    DWORD count=needed/sizeof(LPVOID);
    int unsigned_count=0;
    for(DWORD i=0;i<count;++i){
        char path[MAX_PATH]={};
        if(!GetDeviceDriverFileNameA(drivers[i],path,MAX_PATH)) continue;
        std::string p=path;
        // Normalize \Device\HarddiskVolume paths to C:\... equivalent
        // (simplified — full path translation needs NtQueryObject)
        if(p.empty()||(p.find("\\SystemRoot\\")==std::string::npos&&
                        p.find("\\Windows\\"   )==std::string::npos&&
                        p.find("system32"      )==std::string::npos&&
                        p.rfind("\\",0)!=0)){
            // Non-standard driver path — worth noting
            // (We can't verify signatures without WinTrust/CryptQueryObject
            //  which would need additional DLLs; we flag non-system paths)
            report(Severity::MEDIUM,"NON-STANDARD DRIVER PATH",
                "Driver at non-standard location: "+p+"\n"
                "  Verify with: Get-AuthenticodeSignature '"+p+"' in PowerShell");
            unsigned_count++;
        }
    }
    if(unsigned_count==0)
        report(Severity::INFO,"DRIVER CHECK",
            std::to_string(count)+" drivers loaded, all at standard system paths.");
}

// ── Registry persistence ─────────────────────────────────────────────────────
struct RegLocation { HKEY root; std::string key; std::string label; };

const std::vector<RegLocation>& run_key_locations(){
    static const std::vector<RegLocation> locs={
        {HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",    "HKLM Run"},
        {HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","HKLM RunOnce"},
        {HKEY_CURRENT_USER,  "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",    "HKCU Run"},
        {HKEY_CURRENT_USER,  "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce","HKCU RunOnce"},
        {HKEY_LOCAL_MACHINE, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run","HKLM Run (32-bit)"},
        {HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services",                  "Services (spot-check)"},
    };
    return locs;
}

// Paths that are always suspicious as autorun targets
bool is_suspicious_autorun_path(const std::string& val){
    std::string low=val;
    std::transform(low.begin(),low.end(),low.begin(),::tolower);
    return low.find("\\temp\\"  )!=std::string::npos ||
           low.find("\\tmp\\"   )!=std::string::npos ||
           low.find("\\appdata\\local\\temp")!=std::string::npos||
           low.find("\\appdata\\roaming\\"  )!=std::string::npos||
           low.find("powershell")!=std::string::npos||
           low.find("cmd.exe")!=std::string::npos||
           low.find("wscript")!=std::string::npos||
           low.find("cscript")!=std::string::npos||
           low.find("mshta")!=std::string::npos||
           low.find("regsvr32")!=std::string::npos||
           low.find("rundll32")!=std::string::npos;
}

void check_registry_persistence(){
    for(auto& loc:run_key_locations()){
        if(loc.label=="Services (spot-check)") continue; // checked separately
        HKEY hkey;
        if(RegOpenKeyExA(loc.root,loc.key.c_str(),0,KEY_READ,&hkey)!=ERROR_SUCCESS) continue;

        DWORD idx=0;
        char vname[16384]; DWORD vname_len=sizeof(vname);
        BYTE  data[16384]; DWORD data_len =sizeof(data);
        DWORD type=0;

        while(RegEnumValueA(hkey,idx,vname,&vname_len,nullptr,&type,data,&data_len)==ERROR_SUCCESS){
            std::string name(vname,vname_len);
            std::string value;
            if(type==REG_SZ||type==REG_EXPAND_SZ)
                value=std::string(reinterpret_cast<char*>(data));

            if(!value.empty()&&is_suspicious_autorun_path(value)){
                report(Severity::HIGH,"SUSPICIOUS AUTORUN ENTRY",
                    "["+loc.label+"] '"+name+"' -> '"+value+"'\n"
                    "  This autorun entry points to a suspicious location or uses a "
                    "LOLBin (living-off-the-land binary) that malware commonly abuses.");
                // Offer to remove it
                std::string full_key=(loc.root==HKEY_LOCAL_MACHINE?"HKLM\\":"HKCU\\")+loc.key;
                remediation::remove_registry_run_key(full_key,name);
            } else if(!value.empty()){
                report(Severity::INFO,"AUTORUN ENTRY",
                    "["+loc.label+"] '"+name+"' -> '"+value+"'");
            }
            idx++;
            vname_len=sizeof(vname); data_len=sizeof(data); type=0;
        }
        RegCloseKey(hkey);
    }
}

// ── Services ─────────────────────────────────────────────────────────────────
void check_suspicious_services(){
    SC_HANDLE scm=OpenSCManagerA(nullptr,nullptr,SC_MANAGER_ENUMERATE_SERVICE);
    if(!scm){
        report(Severity::INFO,"SERVICES","Cannot open Service Control Manager (need elevation).");
        return;
    }
    DWORD needed=0,returned=0,resume=0;
    EnumServicesStatusExA(scm,SC_ENUM_PROCESS_INFO,SERVICE_WIN32|SERVICE_DRIVER,
                          SERVICE_ACTIVE,nullptr,0,&needed,&returned,&resume,nullptr);

    std::vector<BYTE> buf(needed);
    if(!EnumServicesStatusExA(scm,SC_ENUM_PROCESS_INFO,SERVICE_WIN32|SERVICE_DRIVER,
                               SERVICE_ACTIVE,buf.data(),needed,&needed,&returned,&resume,nullptr)){
        CloseServiceHandle(scm);
        return;
    }

    auto* svc=(ENUM_SERVICE_STATUS_PROCESSA*)buf.data();
    for(DWORD i=0;i<returned;++i){
        SC_HANDLE sh=OpenServiceA(scm,svc[i].lpServiceName,SERVICE_QUERY_CONFIG);
        if(!sh){ ++svc; continue; }
        DWORD cb=0;
        QueryServiceConfigA(sh,nullptr,0,&cb);
        std::vector<BYTE> cbuf(cb);
        auto* cfg=(QUERY_SERVICE_CONFIGA*)cbuf.data();
        if(QueryServiceConfigA(sh,cfg,cb,&cb)){
            std::string path=cfg->lpBinaryPathName?cfg->lpBinaryPathName:"";
            if(is_suspicious_autorun_path(path)){
                report(Severity::HIGH,"SUSPICIOUS SERVICE",
                    "Service '"+std::string(svc[i].lpServiceName)+"' running from: "+path+"\n"
                    "  This service binary path uses a known malware staging location or LOLBin.");
            }
        }
        CloseServiceHandle(sh);
    }
    CloseServiceHandle(scm);
}

// ── Network: hidden listening ports ─────────────────────────────────────────
void check_hidden_ports(){
    // Compare GetExtendedTcpTable (kernel view) against netstat output
    DWORD size=0;
    GetExtendedTcpTable(nullptr,&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0);
    std::vector<BYTE> buf(size);
    auto* table=(MIB_TCPTABLE_OWNER_PID*)buf.data();
    if(GetExtendedTcpTable(buf.data(),&size,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0)!=NO_ERROR){
        report(Severity::INFO,"NETWORK CHECK","GetExtendedTcpTable failed.");
        return;
    }

    std::set<int> kernel_ports;
    for(DWORD i=0;i<table->dwNumEntries;++i){
        int port=ntohs((u_short)table->table[i].dwLocalPort);
        kernel_ports.insert(port);
    }

    // Parse netstat output
    std::set<int> ns_ports;
    for(auto& line:split_lines(run_command("netstat -an 2>NUL"))){
        if(line.find("LISTENING")==std::string::npos) continue;
        auto col=line.rfind(':');
        if(col==std::string::npos) continue;
        auto rest=trim(line.substr(col+1));
        std::istringstream iss(rest); std::string ps; iss>>ps;
        try{ ns_ports.insert(std::stoi(ps)); } catch(...){}
    }
    if(ns_ports.empty()){
        report(Severity::INFO,"NETWORK CHECK","netstat output empty — skipping cross-check.");
        return;
    }
    bool found=false;
    for(int port:kernel_ports){
        if(ns_ports.find(port)==ns_ports.end()){
            report(Severity::HIGH,"HIDDEN LISTENING PORT",
                "Port "+std::to_string(port)+" listening per GetExtendedTcpTable "
                "but absent from netstat.\n"
                "  Manual check: netstat -ano | findstr :"+std::to_string(port));
            found=true;
        }
    }
    if(!found) report(Severity::INFO,"NETWORK CHECK","No hidden listening ports detected.");
}

// ── Suspicious scheduled tasks ───────────────────────────────────────────────
void check_scheduled_tasks(){
    std::string out=run_command("schtasks /query /fo CSV /nh 2>NUL");
    for(auto& line:split_lines(out)){
        std::string low=line;
        std::transform(low.begin(),low.end(),low.begin(),::tolower);
        if(low.find("\\temp\\"  )!=std::string::npos||
           low.find("\\tmp\\"   )!=std::string::npos||
           low.find("powershell")!=std::string::npos||
           low.find("wscript"  )!=std::string::npos||
           low.find("mshta"    )!=std::string::npos){
            auto parts=split(line,',');
            std::string name=parts.empty()?"(unknown)":parts[0];
            report(Severity::HIGH,"SUSPICIOUS SCHEDULED TASK",
                "Task "+name+" uses a suspicious command/path: "+line+"\n"
                "  Review with: schtasks /query /TN "+name+" /fo LIST /v");
        }
    }
}

// ── AppInit_DLLs (Windows equivalent of LD_PRELOAD) ─────────────────────────
void check_appinit_dlls(){
    const std::string key="SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
    HKEY hkey;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,key.c_str(),0,KEY_READ,&hkey)!=ERROR_SUCCESS) return;
    char val[4096]={}; DWORD sz=sizeof(val); DWORD type=0;
    if(RegQueryValueExA(hkey,"AppInit_DLLs",nullptr,&type,(LPBYTE)val,&sz)==ERROR_SUCCESS&&sz>1){
        report(Severity::CRITICAL,"APPINIT_DLLS HIJACK",
            "AppInit_DLLs is set to: '"+std::string(val)+"'\n"
            "  This injects the listed DLLs into every process that loads user32.dll.\n"
            "  This is a Windows equivalent of LD_PRELOAD and a classic rootkit technique.\n"
            "  Legitimate software rarely uses this. If you didn't set it, treat as compromised.");
    }
    RegCloseKey(hkey);
}

// ── Temp folder executables ──────────────────────────────────────────────────
void check_temp_executables(){
    char temp_path[MAX_PATH]={};
    GetTempPathA(MAX_PATH,temp_path);
    std::string tmp(temp_path);

    int found=0;
    walk_files(tmp,[&](const std::string& f){
        std::string low=f;
        std::transform(low.begin(),low.end(),low.begin(),::tolower);
        if(low.size()>=4&&(
            low.substr(low.size()-4)==".exe"||
            low.substr(low.size()-4)==".dll"||
            low.substr(low.size()-4)==".sys")){
            report(Severity::MEDIUM,"EXECUTABLE IN TEMP FOLDER",
                f+"\n  Malware commonly drops executables into %TEMP% before executing.");
            ++found;
        }
    });
    if(found==0)
        report(Severity::INFO,"TEMP FOLDER","No executable files found in %TEMP%.");
}

} // anon

// ── Platform interface ───────────────────────────────────────────────────────
std::string name() { return "Windows"; }

std::vector<std::string> default_scan_dirs(){
    char win[MAX_PATH]={},sys[MAX_PATH]={},tmp[MAX_PATH]={};
    GetWindowsDirectoryA(win,MAX_PATH);
    GetSystemDirectoryA(sys,MAX_PATH);
    GetTempPathA(MAX_PATH,tmp);
    return {std::string(sys),std::string(win)+"\\SysWOW64",std::string(tmp)};
}
std::string default_sigdb_path()    { return "signatures\\signatures.txt"; }
std::string default_baseline_path() { return "guardian_baseline.db"; }

void run_all_checks(){
    std::cout<<"\n\033[1m-- Windows Rootkit & Malware Indicator Checks --\033[0m\n\n";
    check_hidden_processes();
    check_unsigned_drivers();
    check_registry_persistence();
    check_suspicious_services();
    check_hidden_ports();
    check_scheduled_tasks();
    check_appinit_dlls();
    check_temp_executables();
}

} // namespace platform
} // namespace guardian
#endif // GUARDIAN_WINDOWS
