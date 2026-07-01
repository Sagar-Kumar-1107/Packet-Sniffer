#pragma once

#include <string>
#include <cstdint>
#include <chrono>
#include <fstream>
#include <unordered_map>

struct Statistics {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t total_payload_bytes = 0;
    double avg_packet_size = 0;
    double packets_per_sec;
    double bytes_per_sec;
    double duration;

    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t other_packets = 0;

    std::unordered_map<std::string,uint64_t> source_ip_count;
    std::unordered_map<std::string,uint64_t> destination_ip_count;
    std::unordered_map<int,uint64_t> source_port_count;
    std::unordered_map<int,uint64_t> destination_port_count;
};


struct UserData {
    std::string interface;
    Statistics stats;
    bool save_json;
    std::string save_file_name;
    int link_type;
    std::ofstream json_file;
    
    std::chrono::steady_clock::time_point start_time;
};

