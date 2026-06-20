#include <iostream>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <iomanip>


const char *filter_type;

void parse_eth_header(const u_char* packet){
    struct ether_header* eth = (struct ether_header*)packet;
    std::cout<<"Ethernet Header\n";
    std::cout<<"Destination Mac address : "<<std::hex<< (int)eth->ether_dhost[0] << ":"<< (int)eth->ether_dhost[1] << ":"
    << (int)eth->ether_dhost[2] << ":"<< (int)eth->ether_dhost[3] << ":"<< (int)eth->ether_dhost[4] << ":"<< (int)eth->ether_dhost[5]<< "\n";

    std::cout<<"Source Mac Address : "<<std::hex<< (int)eth->ether_shost[0] << ":"<< (int)eth->ether_shost[1] << ":"
    << (int)eth->ether_shost[2] << ":"<< (int)eth->ether_shost[3] << ":"<< (int)eth->ether_shost[4] << ":"<< (int)eth->ether_shost[5]<< "\n";
   
    std::cout<< "Ether Type : 0x"<< std::hex<< ntohs(eth->ether_type)<< std::dec << '\n';

}

void parse_ip_header(const u_char* packet,int& protocol){
    struct ip * ip_header = (struct ip *)(packet+sizeof(ether_header));
    std::cout<<"IP Header\n";
    char des_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_header->ip_dst), des_ip, INET_ADDRSTRLEN);
    std::cout<<"Destination IP Address : "<< des_ip << '\n';
    char src_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
    std::cout<<"Source IP Address : "<< src_ip << '\n';
    std::cout<<"Protocol : "<<ip_header->ip_p<<'\n';
    protocol = ip_header->ip_p;
}

void parse_tcp_header(const u_char* packet, int &header_len){
    struct ip * ip_header = (struct ip *)(packet+sizeof(ether_header));
    struct tcphdr * tcp_header = (struct tcphdr*)(packet+(ip_header->ip_hl * 4)+sizeof(struct ether_header));
    std::cout<<"TCP Header\n";
    std::cout<<"Destination Port : "<<ntohs(tcp_header->dest)<<'\n';
    std::cout<<"Source Port : "<<ntohs(tcp_header->source)<<'\n';
    header_len = sizeof(struct ether_header)+ ip_header->ip_hl * 4+ tcp_header->th_off * 4;
}

void parse_udp_header(const u_char *packet, int &header_len) {
    struct ip *ip_header = (struct ip *)(packet + sizeof(struct ether_header));

    struct udphdr *udp_header =(struct udphdr *)(packet +sizeof(struct ether_header) +ip_header->ip_hl * 4);

    std::cout << "UDP Header\n";
    std::cout << "Source Port : "<< ntohs(udp_header->source) << '\n';

    std::cout << "Destination Port : " << ntohs(udp_header->dest) << '\n';
    header_len = sizeof(struct ether_header)+ ip_header->ip_hl * 4+ sizeof(struct udphdr);
}

void parse_icmp_header(const u_char* packet, int &header_len){
    struct ip *ip_header = (struct ip *)(packet + sizeof(struct ether_header));
    struct icmphdr * icmp_header = (struct icmphdr*)(packet +sizeof(struct ether_header) +ip_header->ip_hl * 4);
    std::cout << "ICMP Header\n";
    std::cout << "Type : "<< (int)icmp_header->type << '\n';
    std::cout << "Code : "<< (int)icmp_header->code << '\n';
   // std::cout << "Checksum : 0x"<< std::hex << ntohs(icmp_header->checksum)<< std::dec << '\n';
    header_len = sizeof(struct ether_header)+ ip_header->ip_hl * 4 + sizeof(struct icmphdr);}

void parse_payload(const u_char *packet,int header_len,int packet_len){
    const u_char *payload = packet + header_len;
    int payload_len = packet_len - header_len;

    std::cout << "Payload Data\n";
    std::cout << "ASCII : ";
    for (int i = 0; i < std::min(payload_len, 16); i++) {
        std::cout << payload[i]<< " ";
    }

    std::cout<<"\n";
    std::cout<<"Hexadecimal : ";
    for (int i = 0; i < std::min(payload_len, 16); i++) {
        std::cout << std::hex
                  << std::setw(2)
                  << std::setfill('0')
                  << (unsigned int)payload[i]
                  << " ";
    }

    std::cout << std::dec << "\n\n";

}

void packet_handler(u_char* user, const struct pcap_pkthdr *header,const u_char*packet){

    char *device = reinterpret_cast<char*>(user);
    std::cout<< "\033[34m"<< "[" << device << "]"<< "\033[0m "<< "Captured packet length = "<< header->len << '\n';
    parse_eth_header(packet);
    int protocol = 0;
    int header_len = 0;
    parse_ip_header(packet,protocol);
    if(protocol==IPPROTO_TCP){
        parse_tcp_header(packet,header_len);
    }else if(protocol==IPPROTO_UDP){
        parse_udp_header(packet,header_len);
    }else if(protocol==IPPROTO_ICMP){
        parse_icmp_header(packet,header_len);
    }else{
        std::cout<<"Other Protocol : "<<protocol<<"\n";
        header_len =sizeof(struct ether_header)+ ((struct ip *)(packet + sizeof(struct ether_header)))->ip_hl * 4;
    }

    parse_payload(packet,header_len,header->caplen);

}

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
        //std::cout<<"\n";
        
        pcap_t *handle;
        char *device = d->name; 
        handle = pcap_open_live(device,BUFSIZ,1,1000,errbuf);
        // 1 is for promiscous mode which dont filter network and list every packet which are going to processor 
        struct bpf_program filter;
        if(handle==NULL){
            std::cout<<"Could not open device "<<device<<" : "<<errbuf<<"\n";
            std::cout<<"\n";
          //  pcap_close(handle);
            std::cout<<"\n";
            continue;
        }

        if(pcap_compile(handle,&filter,filter_type,1,PCAP_NETMASK_UNKNOWN)==-1){
            std::cerr<<"Filter compilation error "<<pcap_geterr(handle)<<"\n";
            pcap_close(handle);
            pcap_freecode(&filter);
            std::cout<<"\n";
            continue;
        }

        if(pcap_setfilter(handle,&filter)==-1){
            std::cerr<<"Filter setting error "<<pcap_geterr(handle)<<"\n";
            pcap_close(handle);
            pcap_freecode(&filter);
            std::cout<<"\n";

            continue;
        }

        
        int ret = pcap_loop(handle, 5, packet_handler,  reinterpret_cast<u_char*>(d->name));

        if (ret == -1)
        {
            std::cerr << "Error: " << pcap_geterr(handle) << '\n';

        }     
        pcap_close(handle);
        pcap_freecode(&filter);
        std::cout<<"\n";

    }



    pcap_freealldevs(dev);
}

int main(){
    
    

    list_interface();
    return 0;
}
