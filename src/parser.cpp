#include "parser.hpp"
#include "stats.hpp"
#include "display.hpp"

#include <iostream>
#include <netinet/ip.h>
#include <netinet/if_ether.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <iomanip>

std::string mac_to_string(const uint8_t *mac)
{
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for(int i = 0; i < 6; i++){
        if(i) ss << ":";
        ss << std::setw(2) << (int)mac[i];
    }
    return ss.str();
}

void parse_eth_header(const u_char* packet,PacketInfo& info){
    struct ether_header* eth = (struct ether_header*)packet;
    info.src_mac_add = mac_to_string(eth->ether_shost);
    info.des_mac_add = mac_to_string(eth->ether_dhost);
    
    info.ether_type = ntohs(eth->ether_type);
    // std::cout<<"Ethernet Header\n";
    // std::cout<<"Destination Mac address : "<<std::hex<< (int)eth->ether_dhost[0] << ":"<< (int)eth->ether_dhost[1] << ":"
    // << (int)eth->ether_dhost[2] << ":"<< (int)eth->ether_dhost[3] << ":"<< (int)eth->ether_dhost[4] << ":"<< (int)eth->ether_dhost[5]<< "\n";

    // std::cout<<"Source Mac Address : "<<std::hex<< (int)eth->ether_shost[0] << ":"<< (int)eth->ether_shost[1] << ":"
    // << (int)eth->ether_shost[2] << ":"<< (int)eth->ether_shost[3] << ":"<< (int)eth->ether_shost[4] << ":"<< (int)eth->ether_shost[5]<< "\n";
   
    // std::cout<< "Ether Type : 0x"<< std::hex<< ntohs(eth->ether_type)<< std::dec << '\n';


}

void parse_ip_header(const u_char* packet,UserData* data,int &curr_offset,PacketInfo& info){
    struct ip * ip_header = (struct ip *)(packet+curr_offset);
    //std::cout<<"IP Header\n";
    char des_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_header->ip_dst), des_ip, INET_ADDRSTRLEN);
   // std::cout<<"Destination IP Address : "<< des_ip << '\n';
    char src_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
    //std::cout<<"Source IP Address : "<< src_ip << '\n';
    //std::cout<<"Protocol : "<<std::to_string(ip_header->ip_p)<<'\n';
    info.protocol = ip_header->ip_p;
    info.src_ip_add = src_ip;
    info.des_ip_add = des_ip;
    data->stats.source_ip_count[src_ip]++;
    data->stats.destination_ip_count[des_ip]++;
    curr_offset+=(ip_header->ip_hl * 4);
    
}

void parse_tcp_header(const u_char* packet, int &header_len,UserData * data,PacketInfo &info){
    //struct ip * ip_header = (struct ip *)(packet+sizeof(ether_header));
    struct tcphdr * tcp_header = (struct tcphdr*)(packet+header_len);
    // std::cout<<"TCP Header\n";
    // std::cout<<"Destination Port : "<<ntohs(tcp_header->dest)<<'\n';
    // std::cout<<"Source Port : "<<ntohs(tcp_header->source)<<'\n';
    info.des_port = ntohs(tcp_header->dest);
    info.source_port = ntohs(tcp_header->source);
    header_len += tcp_header->th_off * 4;

    data->stats.source_port_count[ntohs(tcp_header->source)]++;
    data->stats.destination_port_count[ntohs(tcp_header->dest)]++;


}

void parse_udp_header(const u_char *packet, int &header_len,UserData*data,PacketInfo & info){
   // struct ip *ip_header = (struct ip *)(packet + sizeof(struct ether_header));

    struct udphdr *udp_header =(struct udphdr *)(packet +header_len);

    // std::cout << "UDP Header\n";
    // std::cout << "Source Port : "<< ntohs(udp_header->source) << '\n';
    // std::cout << "Destination Port : " << ntohs(udp_header->dest) << '\n';
    info.des_port = ntohs(udp_header->dest);
    info.source_port = ntohs(udp_header->source);
    header_len += sizeof(struct udphdr);
    data->stats.source_port_count[ntohs(udp_header->source)]++;
    data->stats.destination_port_count[ntohs(udp_header->dest)]++;
}

void parse_icmp_header(const u_char* packet, int &header_len,PacketInfo & info){
    //struct ip *ip_header = (struct ip *)(packet + sizeof(struct ether_header));
    struct icmphdr * icmp_header = (struct icmphdr*)(packet +header_len);
    // std::cout << "ICMP Header\n";
    // std::cout << "Type : "<< (int)icmp_header->type << '\n';
    // std::cout << "Code : "<< (int)icmp_header->code << '\n';
   // std::cout << "Checksum : 0x"<< std::hex << ntohs(icmp_header->checksum)<< std::dec << '\n';
    info.icmp_type = icmp_header->type;
    info.icmp_code = icmp_header->code;
    header_len += sizeof(struct icmphdr);}

void parse_payload(const u_char *packet,int header_len,int packet_len,PacketInfo & info){
    const u_char *payload = packet + header_len;
    int payload_len = packet_len - header_len;
    if(payload_len <= 0) {
        info.ascii_data ="";
        return ;
    }
    //std::cout << "Payload Data\n";
    //std::cout << "ASCII : ";

    //its only print 16 byte coz payload could be thousand of bytes 
    info.ascii_data.clear();
    info.hex_data.clear();
    for (int i = 0; i < std::min(payload_len, 16); i++) {
        if(isprint(payload[i])){
            info.ascii_data+=payload[i];
        }else{
            info.ascii_data+='.';
        }
    }

    std::ostringstream ss;
    ss<<std::hex<<std::setfill('0');

    for(int i=0; i<std::min(16,payload_len);i++)
    {
        ss<<std::setw(2)<<static_cast<unsigned int>(payload[i]);

        if(i!=payload_len-1)
            ss<<' ';
    }

    info.hex_data = ss.str();

    //std::cout<<"\n";
    //std::cout<<"Hexadecimal : ";
    // for (int i = 0; i < std::min(payload_len, 16); i++) {
    //     std::cout << std::hex
    //               << std::setw(2)
    //               << std::setfill('0')
    //               << (unsigned int)payload[i]
    //               << " ";
    // }

    //std::cout << std::dec << "\n\n";

}

void packet_handler(u_char* user, const struct pcap_pkthdr *header,const u_char*packet){
    
    UserData* data = reinterpret_cast<UserData*>(user);
    PacketInfo packet_info;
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
    packet_info.interface = data->interface;
    packet_info.cap_packet_length = header->caplen;

    int curr_offset;

    switch(data->link_type)
    {
        case DLT_EN10MB:
            curr_offset = 14;
            parse_eth_header(packet,packet_info);
            packet_info.l2_header_type = "Ethernet Header";
            break;

        case DLT_LINUX_SLL:
            curr_offset = 16;
            packet_info.l2_header_type = "SLL Header";
            break;

        default:
            return;
    }
    
    int protocol = 0;
    //int payload_offset = 0;
    parse_ip_header(packet,data,curr_offset,packet_info);
    bool unsupported_protocol = 0;
    switch(packet_info.protocol){
        case IPPROTO_TCP:
            data->stats.tcp_packets++;
            parse_tcp_header(packet,curr_offset,data,packet_info);
            break;

        case IPPROTO_UDP:
            data->stats.udp_packets++;
            parse_udp_header(packet, curr_offset,data,packet_info);
            break;

        case IPPROTO_ICMP:
            data->stats.icmp_packets++;
            parse_icmp_header(packet,curr_offset,packet_info);
            break;

        default:
            data->stats.other_packets++;
            unsupported_protocol = 1;
            //curr_offset =sizeof(struct ether_header) +((struct ip *)(packet + sizeof(struct ether_header)))->ip_hl * 4;
    }
    
    int payload_len = header->caplen - curr_offset;

    if(payload_len > 0 && unsupported_protocol==false){
        data->stats.total_payload_bytes += payload_len;
        parse_payload(packet,curr_offset,header->caplen,packet_info);
    }else if(unsupported_protocol){
        packet_info.ascii_data  = "Unsupported Protocol";
        packet_info.hex_data = ":(";   
    }

    

    if(data->save_json){
        display_pac_json(packet_info,data->json_file);
    }else{
        display_pac(packet_info);
    }


}


//std::cout<< "\033[34m"<< "[" << data->interface << "]"<< "\033[0m "<< "Captured packet length = "<< header->caplen << '\n';