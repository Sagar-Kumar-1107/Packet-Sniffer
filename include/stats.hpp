#pragma once

#include <string>
#include <cstdint>

struct Statistics {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t total_payload_bytes = 0;

    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t other_packets = 0;
};


struct UserData {
    std::string interface;
    Statistics stats;
};