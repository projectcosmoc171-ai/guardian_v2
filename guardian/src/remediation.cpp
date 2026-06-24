#include "remediation.hpp"
#include "utils.hpp"
#include "platform.hpp"
#include <iostream>
#include <fstream>
#include <ctime>
#include <cstring>
#include <cerrno>
#include <cstdio>
#include <algorithm>

#ifdef GUARDIAN_WINDOWS
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <aclapi.h>
#else
  #include <sys/stat.h>
  #include <unistd.h>
  #include <errno.h>
#endif

namespace guardian {
namespace remediation {

namespace {

std::string timestamp(){
    std::time_t t=std::time(nullptr);
    char buf[32];
    std::strftime(buf,sizeof(buf),"%Y%m%d-%H%M%S",std::localtime(&t));
    return buf;
}

std::string flatten(const std::string& path){
    std::string out=path;
    for(char& c:out) if(c=='/'||c=='\\'||c==':'||c==' ') c='_';
    return out;
}

bool mkdir_recursive(const std::string& path){
#ifdef GUARDIAN_WINDOWS
    return CreateDirectoryA(path.c_str(),nullptr)||GetLastError()==ERROR_ALREADY_EXISTS;
#else
    return mkdir(path.c_str(),0700)==0||errno==EEXIST;
#endif
}

bool ensure_dir_chain(const std::string& path){
    for(size_t i=1;i<path.size();++i){
        char c=path[i];
        if(c=='/'||c=='\\'){
            if(!mkdir_recursive(path.substr(0,i))) return false;
        }
    }
    return mkdir_recursive(path);
}

bool copy_then_remove(const std::string& src,const std::string& dst){
    std::ifstream in(src,std::ios::binary);
    if(!in.is_open()) return false;
    std::ofstream out(dst,std::ios::binary|std::ios::trunc);
    if(!out.is_open()) return false;
    out<<in.rdbuf();
    in.close(); out.close();
    return std::remove(src.c_str())==0;
}

void print_action(const std::string& label,const std::string& detail){
    std::cout<<"  \033[36m["<<label<<"]\033[0m "<<detail<<"\n";
}

} // anon

bool quarantine_file(const std::string& path,const std::string& reason){
    auto mode=remediation_mode();
    if(mode==RemediationMode::OFF) return false;
    std::string qdir="quarantine"+std::string(1,
#ifdef GUARDIAN_WINDOWS
        '\\'
#else
        '/'
#endif
    )+timestamp();
    std::string dest=qdir+
#ifdef GUARDIAN_WINDOWS
        "\\"
#else
        "/"
#endif
        +flatten(path);

    if(mode==RemediationMode::DRY_RUN){
        print_action("DRY-RUN","would quarantine '"+path+"' -> '"+dest+"' ("+reason+")");
        return false;
    }
    if(!ensure_dir_chain(qdir)){
        print_action("FAILED","could not create quarantine dir '"+qdir+"'");
        return false;
    }
    bool moved=(std::rename(path.c_str(),dest.c_str())==0);
    if(!moved) moved=copy_then_remove(path,dest);
    if(!moved){
        print_action("FAILED","could not quarantine '"+path+"'"+(running_as_root()?"":" (try running as Administrator/sudo)"));
        return false;
    }
#ifdef GUARDIAN_WINDOWS
    SetFileAttributesA(dest.c_str(),FILE_ATTRIBUTE_READONLY|FILE_ATTRIBUTE_HIDDEN);
#else
    chmod(dest.c_str(),0000);
#endif
    print_action("QUARANTINED",path+" -> "+dest+" (locked)");
    return true;
}

bool fix_permissions(const std::string& path,
                     bool clear_suid_sgid,bool clear_world_write,
                     const std::string& reason){
    auto mode=remediation_mode();
    if(mode==RemediationMode::OFF) return false;

#ifdef GUARDIAN_WINDOWS
    (void)clear_suid_sgid;
    if(!clear_world_write) return false;
    if(mode==RemediationMode::DRY_RUN){
        print_action("DRY-RUN","would set FILE_ATTRIBUTE_READONLY on '"+path+"' ("+reason+")");
        return false;
    }
    DWORD attr=GetFileAttributesA(path.c_str());
    if(attr==INVALID_FILE_ATTRIBUTES) return false;
    if(SetFileAttributesA(path.c_str(),attr|FILE_ATTRIBUTE_READONLY)){
        print_action("FIXED","set read-only on '"+path+"' ("+reason+")");
        return true;
    }
    print_action("FAILED","could not set read-only on '"+path+"'");
    return false;
#else
    struct stat st;
    if(stat(path.c_str(),&st)!=0) return false;
    mode_t nm=st.st_mode&07777;
    if(clear_suid_sgid)   nm&=~(S_ISUID|S_ISGID);
    if(clear_world_write) nm&=~S_IWOTH;
    if(nm==(st.st_mode&07777)) return false;

    char buf[16]; snprintf(buf,sizeof(buf),"%04o",nm);
    if(mode==RemediationMode::DRY_RUN){
        print_action("DRY-RUN","would chmod '"+path+"' -> "+buf+" ("+reason+")");
        return false;
    }
    if(chmod(path.c_str(),nm)!=0){
        print_action("FAILED","chmod '"+path+"': "+std::strerror(errno)+
            (running_as_root()?"":" (try sudo)"));
        return false;
    }
    print_action("FIXED","chmod '"+path+"' -> "+buf+" ("+reason+")");
    return true;
#endif
}

bool disable_ld_preload_hijack(){
#ifdef GUARDIAN_WINDOWS
    return false; // Not applicable on Windows
#else
    auto mode=remediation_mode();
    const std::string path="/etc/ld.so.preload";
    if(!file_exists(path)) return false;
    std::string dest=path+".quarantined-"+timestamp();
    if(mode==RemediationMode::DRY_RUN){
        print_action("DRY-RUN","would move '"+path+"' -> '"+dest+
            "' to stop system-wide library injection");
        return false;
    }
    if(std::rename(path.c_str(),dest.c_str())!=0){
        print_action("FAILED","could not disable ld.so.preload: "+
            std::string(std::strerror(errno)));
        return false;
    }
    print_action("DISABLED",path+" -> "+dest+" (system-wide injection stopped)");
    return true;
#endif
}

bool remove_registry_run_key(const std::string& key_path,const std::string& value_name){
#ifdef GUARDIAN_WINDOWS
    auto mode=remediation_mode();
    if(mode==RemediationMode::DRY_RUN){
        print_action("DRY-RUN","would delete registry value '"+value_name+
            "' from '"+key_path+"'");
        return false;
    }
    HKEY root=HKEY_LOCAL_MACHINE;
    std::string sub=key_path;
    if(key_path.rfind("HKCU\\",0)==0){ root=HKEY_CURRENT_USER; sub=key_path.substr(5); }
    else if(key_path.rfind("HKLM\\",0)==0){ root=HKEY_LOCAL_MACHINE; sub=key_path.substr(5); }

    HKEY hkey;
    LONG rc=RegOpenKeyExA(root,sub.c_str(),0,KEY_SET_VALUE,&hkey);
    if(rc!=ERROR_SUCCESS){
        print_action("FAILED","cannot open registry key '"+key_path+"' (error "+std::to_string(rc)+")");
        return false;
    }
    rc=RegDeleteValueA(hkey,value_name.c_str());
    RegCloseKey(hkey);
    if(rc==ERROR_SUCCESS){
        print_action("REMOVED","registry value '"+value_name+"' deleted from '"+key_path+"'");
        return true;
    }
    print_action("FAILED","could not delete registry value (error "+std::to_string(rc)+")");
    return false;
#else
    (void)key_path; (void)value_name;
    return false;
#endif
}

} // namespace remediation
} // namespace guardian
