#include "capture.hpp"
#include "stats.hpp"
#include "parser.hpp"

#include <iostream>
#include <csignal>

pcap_t* global_handle = nullptr;

void list_interface(){
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t * dev;
    if(pcap_findalldevs(&dev,errbuf)==-1){
        std::cerr<<"Find Device error "<<errbuf;
        return ;
    }

    std::cout<<"Availiable Device \n\n";

    for(pcap_if_t* d = dev;d!=NULL;d=d->next){
        std::cout<<"NAME - "<<d->name<<"\n";
        if(d->description!=NULL){
            std::cout<<"DESC - "<<d->description<<"\n";
        }
        std::cout<<"\n";
    }

    pcap_freealldevs(dev);

}

void signal_handler(int signum)
{
    if (global_handle != nullptr){
        pcap_breakloop(global_handle);
    }
}


bool apply_filter(pcap_t*handle,const Configuration&config){
    struct bpf_program filter;
    if(config.bpf.empty()){
        return true;
    }
    if(pcap_compile(handle,&filter,config.bpf.c_str(),1,PCAP_NETMASK_UNKNOWN)==-1){
        std::cerr<<"Filter compilation error "<<pcap_geterr(handle)<<"\n";
        std::cout<<"\n";
        return false;
    }

    if(pcap_setfilter(handle,&filter)==-1){
        std::cerr<<"Filter setting error "<<pcap_geterr(handle)<<"\n";
        pcap_freecode(&filter);
        std::cout<<"\n";
        return false;
    }
    pcap_freecode(&filter);
    return true;
}

pcap_t* open_interface(const Configuration &config){
    char errbuff[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(config.interface.c_str(),BUFSIZ,1,1000,errbuff);

    if (handle == nullptr) {
        std::cerr << "Open interface error : " << errbuff << '\n';
        std::cout<<"See availiable interface\n";
        list_interface();
        return nullptr;
    }

    return handle;

}

void start_capture(const Configuration &config){
    
    pcap_t* handle = open_interface(config);
    global_handle = handle;
    signal(SIGINT, signal_handler);
    if(handle==NULL){
        pcap_close(handle);
        return;
    }
    apply_filter(handle,config);
    if(!apply_filter(handle,config)){
        pcap_close(handle);
        return;
    }
    UserData data;
    data.interface = config.interface;
    int status = pcap_loop(handle, config.count, packet_handler,  reinterpret_cast<u_char*>(&data));

    if (status == -1) {
        std::cerr << "Error: " << pcap_geterr(handle) << '\n';
    }
    else if (status == -2) {
        std::cout << "\nCapture interrupted\n";
    }     
    pcap_close(handle);

    std::cout<<"\n";
    std::cout << "\n===== Statistics =====\n";
    std::cout << "Total packets       : " << data.stats.total_packets << '\n';
    std::cout << "Total bytes         : " << data.stats.total_bytes << '\n';
    std::cout << "Total payload bytes : " << data.stats.total_payload_bytes << '\n';
    std::cout << "TCP packets         : " << data.stats.tcp_packets << '\n';
    std::cout << "UDP packets         : " << data.stats.udp_packets << '\n';
    std::cout << "ICMP packets        : " << data.stats.icmp_packets << '\n';
    std::cout << "Other packets       : " << data.stats.other_packets << '\n';


}
