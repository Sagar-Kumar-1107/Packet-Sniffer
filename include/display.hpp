#pragma once
#include "stats.hpp"
#include <vector>
#include <algorithm>
#include <iostream>
#include <cstdint>

void display_stats(const Statistics&);
void display_top_source_ips(const Statistics&);

template<typename K>
void display_top(const std::unordered_map<K,uint64_t>& mp,int n = 5){
    std::vector<std::pair<K,uint64_t>>vec(mp.begin(), mp.end());

    std::sort(vec.begin(),vec.end(),[](const auto& a, const auto& b){return a.second > b.second;});

    for(int i = 0;i < std::min(n,(int)vec.size());i++){
        std::cout<< vec[i].first<< " : "<< vec[i].second<< '\n';
    }
}