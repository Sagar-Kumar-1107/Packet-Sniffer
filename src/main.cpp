#include "config.hpp"
#include "capture.hpp"
#include "stats.hpp"

#include <iostream>


int main(int argc,char**argv){
    
    Configuration config;
    Statistics stats;
    parse_arg(config, argc, argv);

    if(config.list_if){
        list_interface();
        return 0;
    }
    if(config.interface.empty()){
        std::cerr << "Please specify an interface.\n";
        std::cout << "Available interfaces:\n";
        list_interface();        
        return 1;
    }

    start_capture(config);
    
    return 0;
}