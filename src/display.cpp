#include "display.hpp"
#include <iostream>


void display_stats(const Statistics& stats){
    double tcp_percent = (double)(stats.tcp_packets)/stats.total_packets*100.0; 
    double udp_percent = (double)(stats.udp_packets)/stats.total_packets*100.0; 
    double icmp_percent = (double)(stats.icmp_packets)/stats.total_packets*100.0; 
    double other_protocl_percent = (double)(stats.other_packets)/stats.total_packets*100.0; 

    std::cout << "\n===== Statistics =====\n";
    std::cout << "Total packets       : " << stats.total_packets << '\n';
    std::cout << "Total bytes         : " << stats.total_bytes << '\n';
    std::cout << "Total payload bytes : " << stats.total_payload_bytes << '\n';
    std::cout << "Average Packet Size : " << stats.avg_packet_size << '\n';
    std::cout << "Packet per second   : " << stats.packets_per_sec << '\n';
    std::cout << "Bytes per second    : " << stats.bytes_per_sec << '\n';
    std::cout << "TCP packets         : " << stats.tcp_packets <<'('<<tcp_percent<<"%)"<< '\n';
    std::cout << "UDP packets         : " << stats.udp_packets <<'('<<udp_percent<<"%)"<<'\n';
    std::cout << "ICMP packets        : " << stats.icmp_packets <<'('<<icmp_percent<<"%)"<<'\n'; 
    std::cout << "Other packets       : " << stats.other_packets <<'('<<other_protocl_percent<<"%)"<<'\n';
}

