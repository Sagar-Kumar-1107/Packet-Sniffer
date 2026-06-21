#include "parser.hpp"
#include "stats.hpp"

#include <iostream>
#include <netinet/ip.h>
#include <netinet/if_ether.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <iomanip>


void parse_eth_header(const u_char* packet){
    struct ether_header* eth = (struct ether_header*)packet;
    std::cout<<"Ethernet Header\n";
    std::cout<<"Destination Mac address : "<<std::hex<< (int)eth->ether_dhost[0] << ":"<< (int)eth->ether_dhost[1] << ":"
    << (int)eth->ether_dhost[2] << ":"<< (int)eth->ether_dhost[3] << ":"<< (int)eth->ether_dhost[4] << ":"<< (int)eth->ether_dhost[5]<< "\n";

    std::cout<<"Source Mac Address : "<<std::hex<< (int)eth->ether_shost[0] << ":"<< (int)eth->ether_shost[1] << ":"
    << (int)eth->ether_shost[2] << ":"<< (int)eth->ether_shost[3] << ":"<< (int)eth->ether_shost[4] << ":"<< (int)eth->ether_shost[5]<< "\n";
   
    std::cout<< "Ether Type : 0x"<< std::hex<< ntohs(eth->ether_type)<< std::dec << '\n';

}

void parse_ip_header(const u_char* packet,int& protocol,UserData* data){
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
    data->stats.source_ip_count[src_ip]++;
    data->stats.destination_ip_count[des_ip]++;
    
}

void parse_tcp_header(const u_char* packet, int &header_len,UserData * data){
    struct ip * ip_header = (struct ip *)(packet+sizeof(ether_header));
    struct tcphdr * tcp_header = (struct tcphdr*)(packet+(ip_header->ip_hl * 4)+sizeof(struct ether_header));
    std::cout<<"TCP Header\n";
    std::cout<<"Destination Port : "<<ntohs(tcp_header->dest)<<'\n';
    std::cout<<"Source Port : "<<ntohs(tcp_header->source)<<'\n';
    header_len = sizeof(struct ether_header)+ ip_header->ip_hl * 4+ tcp_header->th_off * 4;

    data->stats.source_port_count[ntohs(tcp_header->source)]++;
    data->stats.destination_port_count[ntohs(tcp_header->dest)]++;


}

void parse_udp_header(const u_char *packet, int &header_len,UserData*data){
    struct ip *ip_header = (struct ip *)(packet + sizeof(struct ether_header));

    struct udphdr *udp_header =(struct udphdr *)(packet +sizeof(struct ether_header) +ip_header->ip_hl * 4);

    std::cout << "UDP Header\n";
    std::cout << "Source Port : "<< ntohs(udp_header->source) << '\n';

    std::cout << "Destination Port : " << ntohs(udp_header->dest) << '\n';
    header_len = sizeof(struct ether_header)+ ip_header->ip_hl * 4+ sizeof(struct udphdr);
    data->stats.source_port_count[ntohs(udp_header->source)]++;
    data->stats.destination_port_count[ntohs(udp_header->dest)]++;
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
    if(payload_len <= 0) {
        std::cout<<"No Payload Data :( \n\n";
        return ;
    }
    std::cout << "Payload Data\n";
    std::cout << "ASCII : ";
    for (int i = 0; i < std::min(payload_len, 16); i++) {
        if(isprint(payload[i])){
            std::cout << (char)payload[i];
        }else{
            std::cout << '.';
        }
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
    
    UserData* data = reinterpret_cast<UserData*>(user);

    data->stats.total_packets++;
    data->stats.total_bytes += header->caplen;
    data->stats.avg_packet_size = (double)data->stats.total_bytes/data->stats.total_packets;
    
    auto now = std::chrono::steady_clock::now();
    double duration = std::chrono::duration<double>(now - data->start_time).count();

    if(duration > 0)
    {
        data->stats.packets_per_sec =data->stats.total_packets / duration;

        data->stats.bytes_per_sec =data->stats.total_bytes / duration;

        data->stats.avg_packet_size = (double)data->stats.total_bytes /data->stats.total_packets;
    }

    //const char *device = reinterpret_cast<const char*>(user);
    std::cout<< "\033[34m"<< "[" << data->interface << "]"<< "\033[0m "<< "Captured packet length = "<< header->caplen << '\n';
    parse_eth_header(packet);
    int protocol = 0;
    int payload_offset = 0;
    parse_ip_header(packet,protocol,data);

    switch(protocol){
        case IPPROTO_TCP:
            data->stats.tcp_packets++;
            parse_tcp_header(packet, payload_offset,data);
            break;

        case IPPROTO_UDP:
            data->stats.udp_packets++;
            parse_udp_header(packet, payload_offset,data);
            break;

        case IPPROTO_ICMP:
            data->stats.icmp_packets++;
            parse_icmp_header(packet, payload_offset);
            break;

        default:
            data->stats.other_packets++;
            payload_offset =sizeof(struct ether_header) +((struct ip *)(packet + sizeof(struct ether_header)))->ip_hl * 4;
    }
    
    int payload_len = header->caplen - payload_offset;

    if(payload_len > 0){
        data->stats.total_payload_bytes += payload_len;
    }
    parse_payload(packet,payload_offset,header->caplen);

}
