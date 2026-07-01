#pragma once

#include <pcap.h>
#include <string>
struct PacketInfo{
    std::string interface;
    
    int cap_packet_length;
    std::string l2_header_type;
    
    std::string des_mac_add;
    std::string src_mac_add;
    
    uint16_t ether_type;
    
    std::string des_ip_add;
    std::string src_ip_add;
    
    uint8_t protocol;

    uint8_t icmp_type = 0;     
    uint8_t icmp_code = 0;
    
    uint16_t des_port;
    uint16_t source_port;
    
    //payload data
    std::string ascii_data;
    std::string hex_data;
};

void parse_eth_header(const u_char*,struct PacketInfo&);
void parse_ip_header(const u_char*,int&,int& ,struct PacketInfo&);
void parse_tcp_header(const u_char*,int&,int&,struct PacketInfo&);
void parse_udp_header(const u_char*,int&,int&,struct PacketInfo&);
void parse_icmp_header(const u_char*,int&,int&,struct PacketInfo&);
void parse_payload(const u_char*,int,int,struct PacketInfo&);
void packet_handler(u_char*,const pcap_pkthdr*,const u_char*);