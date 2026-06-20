#pragma once

#include <pcap.h>
#include "config.hpp"

extern pcap_t* global_handle;

void list_interface();
void signal_handler(int);
bool apply_filter(pcap_t*,const Configuration&);
pcap_t* open_interface(const Configuration&);
void start_capture(const Configuration&);