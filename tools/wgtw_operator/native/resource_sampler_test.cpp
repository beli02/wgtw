#include "resource_sampler.hpp"
#include <cstdlib>
#include <unistd.h>
#include <iostream>

int main()
{
    using namespace wgtw::vps;
    char pattern[]="/tmp/wgtw-resources-XXXXXX";
    if (!mkdtemp(pattern)) return 1;
    const std::filesystem::path base(pattern), proc=base/"proc", cg=base/"cgroup";
    auto put=[](const auto& path,const auto& text) {
        std::filesystem::create_directories(path.parent_path());
        std::ofstream(path)<<text;
    };
    try {
        ResourceSampler missing(proc,cg);
        if (missing.sample().at("available")!=false) throw std::runtime_error("missing proc");
        put(proc/"stat","cpu 10 0 10 70 0 0 5 5 0 0\n");
        put(proc/"self/cgroup","0::/svc\n");
        put(proc/"meminfo","MemTotal: 1000 kB\nMemAvailable: 300 kB\nSecret: 123 kB\n");
        put(proc/"net/snmp","Udp: InDatagrams RcvbufErrors SndbufErrors Secret\nUdp: 12 3 0 99\n");
        put(proc/"pressure/cpu","some avg10=1.0 avg60=0 avg300=0 total=25\n");
        put(cg/"svc/cpu.stat","usage_usec 100\nnr_throttled 0\n");
        put(cg/"svc/memory.current","200");
        put(cg/"svc/memory.max","max");
        put(cg/"svc/cpu.max","max 100000");
        ResourceSampler sampler(proc,cg);
        const auto first=sampler.sample();
        if (!first.at("available") || first["session"]["memory_current_bytes"]!=200 ||
            first["host"]["cpu_pressure_us"]["some"]!=25 ||
            first["host"]["udp"]["RcvbufErrors"]!=3 || first["host"]["udp"].contains("Secret") ||
            first["host"]["memory_kib"].contains("Secret:") ||
            first["session"].contains("cpu_cores"))
            throw std::runtime_error("initial aggregates");
        put(proc/"stat","cpu 20 0 20 140 0 0 10 10 0 0\n");
        put(cg/"svc/cpu.stat","usage_usec 200\nnr_throttled 0\n");
        const auto next=sampler.sample();
        if (next["host"]["busy_percent"]!=30.0 || next["host"]["steal_percent"]!=5.0 ||
            !next["session"]["cpu_cores"].is_number() || next["interval_us"].get<long long>()<=0)
            throw std::runtime_error("counter deltas");
        put(proc/"self/cgroup","0::/../../escape\n");
        ResourceSampler escaped(proc,cg);
        if (!escaped.sample()["session"].is_null()) throw std::runtime_error("cgroup path escape");
        std::filesystem::remove_all(base);
        std::cout<<"resource sampler fixture passed\n";
    } catch(const std::exception& e) {
        std::filesystem::remove_all(base);
        std::cerr<<e.what()<<'\n'; return 1;
    }
}
