#include "platform.hpp"
#include "utils.hpp"
#include "scanner.hpp"
#include "integrity.hpp"
#include <iostream>
#include <vector>
#include <string>

#ifdef GUARDIAN_WINDOWS
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  static void enable_ansi(){
      HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE);
      DWORD mode=0;
      if(GetConsoleMode(h,&mode))
          SetConsoleMode(h,mode|ENABLE_VIRTUAL_TERMINAL_PROCESSING);
  }
#else
  static void enable_ansi(){}
#endif

using namespace guardian;

namespace {

void print_banner(){
    std::cout <<
    "\033[36m\033[1m"
    "  ________  ___  ___  ________  ________  ________  ___  ________  ________      \n"
    " |\\   ____\\|\\  \\|\\  \\|\\   __  \\|\\   __  \\|\\   ___ \\|\\  \\|\\   __  \\|\\   ___  \\   \n"
    " \\ \\  \\___|\\ \\  \\\\\\  \\ \\  \\|\\  \\ \\  \\|\\  \\ \\  \\_|\\ \\ \\  \\ \\  \\|\\  \\ \\  \\\\ \\  \\  \n"
    "  \\ \\  \\  __\\ \\  \\\\\\  \\ \\   __  \\ \\   _  _\\ \\  \\ \\\\ \\ \\  \\ \\   __  \\ \\  \\\\ \\  \\ \n"
    "   \\ \\  \\|\\  \\ \\  \\\\\\  \\ \\  \\ \\  \\ \\  \\\\  \\\\ \\  \\_\\\\ \\ \\  \\ \\  \\ \\  \\ \\  \\\\ \\  \\\n"
    "    \\ \\_______\\ \\_______\\ \\__\\ \\__\\ \\__\\\\ _\\\\ \\_______\\ \\__\\ \\__\\ \\__\\ \\__\\\\ \\__\\\n"
    "     \\|_______|\\|_______|\\|__|\\|__|\\|__|\\|__|\\|_______|\\|__|\\|__|\\|__|\\|__| \\|__|\n"
    "\033[0m"
    "\033[1m"
    "         Host Integrity & Malware Scanner  |  Platform: \033[36m";
    std::cout << platform::name();
    std::cout << "\033[0m\033[1m  |  v2.0\033[0m\n";
    std::cout <<
    " ─────────────────────────────────────────────────────────────────────────────────\n"
    " Checks: signatures · rootkit indicators · file integrity · persistence mechanisms\n"
    " ─────────────────────────────────────────────────────────────────────────────────\n\n";
}

void print_usage(const char* prog){
    std::cout <<
        "Usage:\n"
        "  "<<prog<<" quickscan              Rootkit checks + scan default system dirs\n"
        "  "<<prog<<" rootkit                Rootkit indicator checks only\n"
        "  "<<prog<<" scan <path>            Signature + heuristic scan of path/dir\n"
        "  "<<prog<<" full                   Everything: rootkit + full scan\n"
        "  "<<prog<<" baseline create <paths...>   Hash files and save integrity baseline\n"
        "  "<<prog<<" baseline check               Compare current state against baseline\n"
        "\n"
        "Remediation:\n"
        "  --dry-run   (default) Show what would be fixed without doing it\n"
        "  --apply     Actually quarantine files, fix permissions, remove persistence\n"
        "\n"
        "Options:\n"
        "  --sigdb <file>   Custom signature database (default: signatures/signatures.txt)\n"
        "\n"
        "Examples:\n";
#ifdef GUARDIAN_WINDOWS
    std::cout <<
        "  guardian.exe quickscan\n"
        "  guardian.exe full --apply         (run as Administrator for full visibility)\n"
        "  guardian.exe baseline create C:\\Windows\\System32\n"
        "  guardian.exe scan C:\\Users\\Public --apply\n";
#else
    std::cout <<
        "  sudo ./guardian quickscan\n"
        "  sudo ./guardian full --apply\n"
        "  sudo ./guardian baseline create /bin /usr/bin /etc\n"
        "  ./guardian scan ~/Downloads\n";
#endif
    std::cout << "\nImportant: Run as Administrator/root for full visibility into kernel structures.\n";
}

bool has_flag(const std::vector<std::string>& args,const std::string& f){
    for(auto& a:args) if(a==f) return true;
    return false;
}
std::string get_option(const std::vector<std::string>& args,const std::string& opt){
    for(size_t i=0;i+1<args.size();++i)
        if(args[i]==opt) return args[i+1];
    return "";
}

void apply_remediation_flags(const std::vector<std::string>& args){
    if(has_flag(args,"--apply")){
        set_remediation_mode(RemediationMode::APPLY);
        std::cout<<"\033[33mRemediation: APPLY\033[0m";
        if(!running_as_root())
            std::cout<<" \033[31m(WARNING: not elevated — system file fixes may fail)\033[0m";
        std::cout<<"\n\n";
    } else {
        set_remediation_mode(RemediationMode::DRY_RUN);
        std::cout<<"\033[2mRemediation: DRY-RUN (add --apply to actually fix things)\033[0m\n\n";
    }
}

int print_summary(){
    int n=finding_count();
    std::cout<<"\n ─────────────────────────────────────────────────────────────────────────────────\n";
    if(n==0){
        std::cout<<" \033[32m✓ No findings.\033[0m Nothing matched — but no scanner catches everything.\n"
                   "   See README.md for an honest list of what this tool does and does not cover.\n";
    } else {
        std::cout<<" \033[31m⚠  "<<n<<" finding(s) reported above.\033[0m"
                   " Review CRITICAL and HIGH items first.\n";
        if(!running_as_root())
            std::cout<<"   TIP: Re-run as Administrator/root for deeper visibility.\n";
    }
    std::cout<<" ─────────────────────────────────────────────────────────────────────────────────\n";
    return n>0 ? 1 : 0;
}

} // anon

int main(int argc,char** argv){
    enable_ansi();
    print_banner();

    if(argc<2){ print_usage(argv[0]); return 2; }

    std::string cmd=argv[1];
    std::vector<std::string> args(argv+2,argv+argc);

    if(cmd=="--help"||cmd=="-h"||cmd=="help"){ print_usage(argv[0]); return 0; }

    auto run_scanner=[&](bool include_default_dirs){
        std::string sigdb=get_option(args,"--sigdb");
        if(sigdb.empty()) sigdb=platform::default_sigdb_path();
        SignatureScanner sc;
        if(!sc.load_signatures(sigdb))
            std::cout<<"Note: signature DB '"+sigdb+"' not found — heuristics only.\n\n";
        else
            std::cout<<"Loaded "<<sc.signature_count()<<" signature(s) from "<<sigdb<<".\n\n";

        if(include_default_dirs){
            for(auto& d:platform::default_scan_dirs())
                if(path_is_dir(d)) sc.scan_directory(d);
        }
        return sc;
    };

    if(cmd=="quickscan"){
        apply_remediation_flags(args);
        platform::run_all_checks();
        std::cout<<"\n\033[1m── File Scan (default system directories) ──\033[0m\n\n";
        run_scanner(true);
        return print_summary();
    }

    if(cmd=="rootkit"){
        apply_remediation_flags(args);
        platform::run_all_checks();
        return print_summary();
    }

    if(cmd=="scan"){
        if(args.empty()||args[0].rfind("--",0)==0){
            std::cerr<<"Error: 'scan' requires a target path.\n\n";
            print_usage(argv[0]); return 2;
        }
        std::string target=args[0];
        apply_remediation_flags(args);
        std::string sigdb=get_option(args,"--sigdb");
        if(sigdb.empty()) sigdb=platform::default_sigdb_path();
        SignatureScanner sc;
        if(!sc.load_signatures(sigdb))
            std::cout<<"Note: no signature DB loaded — heuristics only.\n\n";
        else
            std::cout<<"Loaded "<<sc.signature_count()<<" signatures.\n\n";
        sc.scan_directory(target);
        return print_summary();
    }

    if(cmd=="full"){
        apply_remediation_flags(args);
        platform::run_all_checks();
        std::cout<<"\n\033[1m── File Scan ──\033[0m\n\n";
        run_scanner(true);
        return print_summary();
    }

    if(cmd=="baseline"){
        if(args.empty()){
            std::cerr<<"'baseline' needs: create <paths...> | check\n"; return 2;
        }
        IntegrityChecker ic(platform::default_baseline_path());
        if(args[0]=="create"){
            std::vector<std::string> paths(args.begin()+1,args.end());
            if(paths.empty()){ std::cerr<<"baseline create needs at least one path.\n"; return 2; }
            return ic.create_baseline(paths) ? 0 : 1;
        } else if(args[0]=="check"){
            return ic.check_against_baseline() ? print_summary() : 1;
        } else {
            std::cerr<<"Unknown baseline subcommand: "<<args[0]<<"\n"; return 2;
        }
    }

    std::cerr<<"Unknown command: "<<cmd<<"\n\n";
    print_usage(argv[0]); return 2;
}
