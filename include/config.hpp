#pragma once

#include <string>

struct Configuration {
    std::string interface = "eth0";
    std::string bpf;
    std::string output_file;
    std::string report;
    int count = -1;
    bool list_if = 0;
};

void parse_arg(Configuration&,int,char**);