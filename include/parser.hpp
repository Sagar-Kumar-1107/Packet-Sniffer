#pragma once

#include <pcap.h>

void parse_eth_header(const u_char*);
void parse_ip_header(const u_char*,int&);
void parse_tcp_header(const u_char*,int&);
void parse_udp_header(const u_char*,int&);
void parse_icmp_header(const u_char*,int&);
void parse_payload(const u_char*,int,int);
void packet_handler(u_char*,const pcap_pkthdr*,const u_char*);