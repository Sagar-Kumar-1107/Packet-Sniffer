#include "display.hpp"
#include <iostream>
#include <fstream>
#include <iomanip>
#include "parser.hpp"
#include <nlohmann/json.hpp>

using json = nlohmann::json;

void display_pac(const PacketInfo &info){
    std::cout<<"\033[34m"<< "[" << info.interface << "]\033[0m \nCaptured packet length "<<info.cap_packet_length<<'\n';
    std::cout<<info.l2_header_type<<'\n';
    std::cout<<"Destination Mac address : "<<info.des_mac_add<<'\n';
    std::cout<<"Source Mac address : "<<info.src_mac_add<<'\n';
    std::cout<<"Ether Type : "<<info.ether_type<<'\n';
    std::cout<<"IP Header\nDestination IP Address : "<<info.des_ip_add<<'\n';
    std::cout<<"Source IP Address : "<<info.src_ip_add<<'\n';
    std::cout<<"Protocol : "<<(int)info.protocol<<'\n';
    std::cout<<"Payload Data\nASCII : "<<info.ascii_data<<'\n';
    std::cout<<"Hexadecimal : "<<info.hex_data<<"\n\n";
}

void display_pac_json(const PacketInfo &info, std::ofstream &file)
{
    json j;

    j["interface"] = info.interface;
    j["captured_packet_length"] = info.cap_packet_length;
    j["link_layer"] = info.l2_header_type;

    j["ethernet"] = {
        {"destination_mac", info.des_mac_add},
        {"source_mac", info.src_mac_add},
        {"ether_type", info.ether_type}
    };

    j["ip"] = {
        {"destination_ip", info.des_ip_add},
        {"source_ip", info.src_ip_add},
        {"protocol", (int)info.protocol}
    };

    j["payload"] = {
        {"ascii", info.ascii_data},
        {"hex", info.hex_data}
    };

    file << j.dump() << '\n';
}

void display_stats(const Statistics& stats,std::string interface)
{   

    double tcp_percent = (double)stats.tcp_packets / stats.total_packets * 100.0;
    double udp_percent = (double)stats.udp_packets / stats.total_packets * 100.0;
    double icmp_percent = (double)stats.icmp_packets / stats.total_packets * 100.0;
    double other_protocol_percent = (double)stats.other_packets / stats.total_packets * 100.0;

    std::cout << std::fixed << std::setprecision(2);
    
    std::cout << "\n========== Capture Statistics ==========\n\n";
    std::cout << std::left;
    std::cout << std::setw(24) << "Interface"            << ": " << interface << '\n';  
    std::cout << std::setw(24) << "Total Packets"        << ": " << stats.total_packets << '\n';
    std::cout << std::setw(24) << "Total Bytes"          << ": " << stats.total_bytes << " bytes\n";
    std::cout << std::setw(24) << "Payload Bytes"        << ": " << stats.total_payload_bytes << " bytes\n";
    std::cout << std::setw(24) << "Average Packet Size"  << ": " << stats.avg_packet_size << " bytes\n";
    std::cout << std::setw(24) << "Packets Per Second"   << ": " << stats.packets_per_sec << " pkt/s\n";
    std::cout << std::setw(24) << "Bytes Per Second"     << ": " << stats.bytes_per_sec << " B/s\n";
    std::cout << std::setw(24) << "Capture Duration"     << ": " << stats.duration << " s\n";

    std::cout << "\nProtocol Distribution\n";
    std::cout << "---------------------\n";

    std::cout << std::setw(24) << "TCP Packets"<< ": " << stats.tcp_packets<< " (" << tcp_percent << "%)\n";

    std::cout << std::setw(24) << "UDP Packets"<< ": " << stats.udp_packets<< " (" << udp_percent << "%)\n";

    std::cout << std::setw(24) << "ICMP Packets" << ": " << stats.icmp_packets << " (" << icmp_percent << "%)\n";

    std::cout << std::setw(24) << "Other Packets"<< ": " << stats.other_packets << " (" << other_protocol_percent << "%)\n";

    std::cout << "\nTop 5 Source IPs\n";
    std::cout << "----------------\n";
    display_top(stats.source_ip_count);

    std::cout << "\nTop 5 Destination IPs\n";
    std::cout << "---------------------\n";
    display_top(stats.destination_ip_count);

    std::cout << "\nTop 5 Source Ports\n";
    std::cout << "------------------\n";
    display_top(stats.source_port_count);

    std::cout << "\nTop 5 Destination Ports\n";
    std::cout << "-----------------------\n";
    display_top(stats.destination_port_count);

    std::cout << "\n========================================\n";

}


void display_stats_json(const Statistics& stats,std::string filename){
    std::ofstream outfile(filename);
    


    outfile.close();
}