#include "scanner.hpp"
#include "sha256.hpp"
#include "utils.hpp"
#include "remediation.hpp"
#include "platform.hpp"
#include <fstream>
#include <iostream>
#include <algorithm>
#include <cctype>
#include <cstring>

#ifndef GUARDIAN_WINDOWS
#include <sys/stat.h>
#endif

namespace guardian {
namespace {

Severity sev_from_str(const std::string& s){
    if(s=="CRITICAL") return Severity::CRITICAL;
    if(s=="HIGH")     return Severity::HIGH;
    if(s=="MEDIUM")   return Severity::MEDIUM;
    return Severity::LOW;
}

bool is_executable(const std::string& path){
#ifdef GUARDIAN_WINDOWS
    std::string low = path;
    std::transform(low.begin(),low.end(),low.begin(),::tolower);
    return low.size()>=4 &&
        (low.substr(low.size()-4)==".exe"||low.substr(low.size()-4)==".dll"||
         low.substr(low.size()-4)==".sys"||low.substr(low.size()-4)==".scr"||
         low.substr(low.size()-4)==".com"||low.substr(low.size()-4)==".bat"||
         low.substr(low.size()-3)==".ps1"||low.substr(low.size()-4)==".vbs");
#else
    struct stat st;
    if(stat(path.c_str(),&st)!=0) return false;
    return (st.st_mode&S_IXUSR)||(st.st_mode&S_IXGRP)||(st.st_mode&S_IXOTH);
#endif
}

bool in_staging_dir(const std::string& path){
#ifdef GUARDIAN_WINDOWS
    std::string low=path;
    std::transform(low.begin(),low.end(),low.begin(),::tolower);
    return low.find("\\temp\\"  )!=std::string::npos ||
           low.find("\\tmp\\"   )!=std::string::npos ||
           low.find("\\appdata\\local\\temp")!=std::string::npos;
#else
    return path.rfind("/tmp/",0)==0 ||
           path.rfind("/var/tmp/",0)==0 ||
           path.rfind("/dev/shm/",0)==0;
#endif
}

bool has_double_extension(const std::string& path){
    // e.g. invoice.pdf.exe  — classic malware trick
    auto slash = path.find_last_of("/\\");
    std::string fname = (slash==std::string::npos) ? path : path.substr(slash+1);
    std::string low=fname;
    std::transform(low.begin(),low.end(),low.begin(),::tolower);
    static const char* tricks[] = {
        ".pdf.exe",".doc.exe",".docx.exe",".xls.exe",".xlsx.exe",
        ".jpg.exe",".png.exe",".mp4.exe",".zip.exe",".rar.exe",
        ".pdf.bat",".doc.bat",".pdf.scr",".jpg.scr",nullptr
    };
    for(auto t=tricks; *t; ++t)
        if(low.size()>strlen(*t) && low.substr(low.size()-strlen(*t))==*t) return true;
    return false;
}
} // anon

bool SignatureScanner::load_signatures(const std::string& db_path){
    std::ifstream f(db_path);
    if(!f.is_open()) return false;
    std::string line;
    while(std::getline(f,line)){
        line=trim(line);
        if(line.empty()||line[0]=='#') continue;
        auto parts=split(line,',');
        if(parts.size()<3) continue;
        db_[trim(parts[0])]={trim(parts[1]),trim(parts[2])};
    }
    return true;
}

void SignatureScanner::scan_file(const std::string& path){
    std::string real=canonical_path(path);
    if(!seen_real_paths_.insert(real).second) return;

    std::string hash=sha256_file(path);
    if(hash.empty()) return;

    auto it=db_.find(hash);
    if(it!=db_.end()){
        report(sev_from_str(it->second.severity),"SIGNATURE MATCH",
            path+" matches known signature '"+it->second.name+
            "' (sha256:"+hash+")");
        remediation::quarantine_file(path,"matched known-malicious signature '"+it->second.name+"'");
    }
    apply_heuristics(path);
}

void SignatureScanner::apply_heuristics(const std::string& path){
    if(has_double_extension(path)){
        report(Severity::HIGH,"DOUBLE EXTENSION",
            path+" has a double extension (e.g. .pdf.exe). "
            "This is a common social-engineering technique to disguise executables as documents.");
        remediation::quarantine_file(path,"suspicious double-extension file");
    }
    if(is_executable(path)&&is_world_writable(path)){
        report(Severity::HIGH,"WORLD-WRITABLE EXECUTABLE",
            path+" is executable and writable by any user.");
        remediation::fix_permissions(path,false,true,"removed world-write bit");
    }
    if(is_executable(path)&&in_staging_dir(path)){
        report(Severity::MEDIUM,"EXECUTABLE IN TEMP DIRECTORY",
            path+" is an executable in a world-writable temp directory — "
            "a common malware drop location.");
    }
#ifndef GUARDIAN_WINDOWS
    if(has_suid_bit(path)||has_sgid_bit(path)){
        report(Severity::INFO,"SUID/SGID BINARY",
            path+" has SUID/SGID set. Audit if not a known system binary.");
    }
#endif
}

void SignatureScanner::scan_directory(const std::string& path){
    if(!path_is_dir(path)){
        if(file_exists(path)) scan_file(path);
        return;
    }
    walk_files(path,[this](const std::string& f){ scan_file(f); });
}

} // namespace guardian
