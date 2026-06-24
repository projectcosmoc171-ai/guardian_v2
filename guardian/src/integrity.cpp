#include "integrity.hpp"
#include "sha256.hpp"
#include "utils.hpp"
#include <fstream>
#include <unordered_map>
#include <iostream>

namespace guardian {

IntegrityChecker::IntegrityChecker(std::string p): baseline_path_(std::move(p)){}

bool IntegrityChecker::create_baseline(const std::vector<std::string>& paths){
    std::ofstream out(baseline_path_,std::ios::trunc);
    if(!out.is_open()){
        std::cerr<<"Cannot write baseline: "<<baseline_path_<<"\n";
        return false;
    }
    out<<"#ROOTS";
    for(auto& p:paths) out<<":"<<p;
    out<<"\n";

    size_t count=0;
    for(auto& root:paths){
        if(path_is_dir(root)){
            walk_files(root,[&](const std::string& f){
                auto h=sha256_file(f);
                if(!h.empty()){ out<<f<<"|"<<h<<"\n"; ++count; }
            });
        } else if(file_exists(root)){
            auto h=sha256_file(root);
            if(!h.empty()){ out<<root<<"|"<<h<<"\n"; ++count; }
        }
    }
    std::cout<<"Baseline created: "<<count<<" files -> "<<baseline_path_<<"\n"
             <<"Store this file somewhere the scanned machine cannot write to\n"
             <<"(e.g. a USB drive or separate host) to protect it from tampering.\n";
    return true;
}

bool IntegrityChecker::check_against_baseline(){
    std::ifstream in(baseline_path_);
    if(!in.is_open()){
        std::cerr<<"No baseline at "<<baseline_path_
                 <<". Run with --baseline-create first.\n";
        return false;
    }

    std::vector<std::string> roots;
    std::unordered_map<std::string,std::string> baseline;
    std::string line; bool first=true;
    while(std::getline(in,line)){
        if(first){ first=false;
            if(line.rfind("#ROOTS",0)==0){
                auto parts=split(line,':');
                for(size_t i=1;i<parts.size();++i) roots.push_back(parts[i]);
                continue;
            }
        }
        auto sep=line.find('|');
        if(sep==std::string::npos) continue;
        baseline[line.substr(0,sep)]=line.substr(sep+1);
    }
    if(roots.empty()){
        std::cerr<<"Baseline malformed (missing #ROOTS).\n"; return false;
    }

    std::unordered_map<std::string,std::string> current;
    for(auto& root:roots){
        if(path_is_dir(root))
            walk_files(root,[&](const std::string& f){
                auto h=sha256_file(f); if(!h.empty()) current[f]=h;
            });
        else if(file_exists(root)){
            auto h=sha256_file(root); if(!h.empty()) current[root]=h;
        }
    }

    int mod=0,add=0,rem=0;
    for(auto& [path,hash]:baseline){
        auto it=current.find(path);
        if(it==current.end()){
            report(Severity::HIGH,"FILE REMOVED",
                path+" was in the baseline but is now missing.");
            ++rem;
        } else if(it->second!=hash){
            report(Severity::CRITICAL,"FILE MODIFIED",
                path+" changed since baseline.\n"
                "  Expected: "+hash+"\n"
                "  Current:  "+it->second+"\n"
                "  If you did not intentionally change this file, treat it as compromised.");
            ++mod;
        }
    }
    for(auto& [path,hash]:current)
        if(baseline.find(path)==baseline.end()){
            report(Severity::MEDIUM,"NEW FILE",
                path+" was not in baseline (new or baseline predates it).");
            ++add;
        }

    std::cout<<"\nIntegrity check complete: "<<mod<<" modified, "
             <<add<<" new, "<<rem<<" removed (baseline: "
             <<baseline.size()<<" files).\n";
    return true;
}

} // namespace guardian
