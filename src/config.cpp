#include "config.hpp"


void parse_arg(Configuration &config,int argc,char**argv){
    for(int i = 1;i<argc;i++){
        std::string arg = argv[i];
        if(arg=="--bpf"){
            if(i==argc-1){
                break;
            }
            config.bpf = argv[i+1];
            i++;
        }
        else if(arg=="--if"){
            if(i==argc-1){
                break;
            }
            config.interface = argv[i+1];
            i++;
        }else if(arg=="--list_if"){
            config.list_if = true;
        }else if(arg=="--num"){
            if(i==argc-1){
                break;
            }
            config.count = std::stoi(argv[i+1]);
            i++;
        }
    }
}
