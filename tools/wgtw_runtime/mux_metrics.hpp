#pragma once

#include <array>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ostream>

// Fixed storage and fixed time buckets. Observations never affect forwarding.
struct MuxMetrics {
    struct Duration {
        void observe(std::uint64_t us) {
            ++count; total_us+=us; max_us=std::max(max_us,us);
            std::size_t i=0;
            while(i<upper.size() && us>upper[i]) ++i;
            ++hist[i];
        }
        void print(std::ostream& out) const {
            out << "{\"count\":" << count << ",\"total_us\":" << total_us
                << ",\"max_us\":" << max_us << ",\"hist\":[";
            for(std::size_t i=0;i<hist.size();++i) { if(i) out << ','; out << hist[i]; }
            out << "]}";
        }
        static constexpr std::array<std::uint64_t,9> upper{10,50,100,250,500,1000,5000,20000,40000};
        std::uint64_t count=0,total_us=0,max_us=0;
        std::array<std::uint64_t,10> hist{};
    };
    struct Event { std::uint64_t monotonic_us=0,kernel_drops=0,expired=0; };
    void event(std::uint64_t now,std::uint64_t kernel,std::uint64_t expiry) {
        if(!kernel && !expiry) return;
        // Coalesce within a millisecond to keep burst instrumentation cheap.
        if(event_size) {
            auto& last=events[(event_head+event_size-1)%events.size()];
            if(now/1000==last.monotonic_us/1000) {
                last.kernel_drops+=kernel; last.expired+=expiry; return;
            }
        }
        if(event_size==events.size()) { event_head=(event_head+1)%events.size(); --event_size; ++events_overwritten; }
        events[(event_head+event_size++)%events.size()]={now,kernel,expiry};
    }
    void print_scheduler(std::ostream& out) const {
        out << ",\"scheduler\":{\"intake\":"; intake.print(out);
        out << ",\"forward\":"; forward.print(out);
        out << ",\"drain\":"; drain.print(out);
        out << ",\"timer_delay\":"; timer_delay.print(out);
        out << ",\"duration_upper_us\":[10,50,100,250,500,1000,5000,20000,40000,null]"
            << ",\"receive_work_limit_hits\":" << receive_work_limit_hits
            << ",\"drain_work_limit_hits\":" << drain_work_limit_hits
            << ",\"receive_time_limit_hits\":" << receive_time_limit_hits
            << ",\"drain_time_limit_hits\":" << drain_time_limit_hits << '}';
        out << ",\"diagnostics\":{\"events_overwritten\":" << events_overwritten << ",\"events\":[";
        for(std::size_t i=0;i<event_size;++i) {
            const auto& e=events[(event_head+i)%events.size()];
            if(i) out << ',';
            out << "{\"monotonic_us\":" << e.monotonic_us << ",\"kernel_drops\":" << e.kernel_drops
                << ",\"expired\":" << e.expired << '}';
        }
        out << "]}";
    }
    struct Burst {
        explicit Burst(std::uint64_t width) : width_us(width) {}
        void observe(std::uint64_t now, std::size_t size) {
            const auto current=now/width_us;
            if (current!=bucket) { bucket=current; bytes=0; }
            bytes+=size;
            if (bytes>peak) peak=bytes;
        }
        std::uint64_t width_us, bucket=0, bytes=0, peak=0;
    };
    void ingress(bool peer, std::size_t size, std::uint64_t now) {
        auto& packets=peer?peer_packets:lane_packets;
        auto& bytes=peer?peer_bytes:lane_bytes;
        ++packets; bytes+=size;
        for (auto& burst : peer?peer_bursts:lane_bursts) burst.observe(now,size);
    }
    void residence(std::uint64_t us) {
        constexpr std::array<std::uint64_t,6> limits{1000,5000,10000,20000,40000,100000};
        std::size_t bucket=0;
        while (bucket<limits.size() && us>limits[bucket]) ++bucket;
        ++residence_hist[bucket];
    }
    void print(std::ostream& out) const {
        out << ",\"observed\":{\"peer_packets\":" << peer_packets
            << ",\"peer_bytes\":" << peer_bytes << ",\"lane_packets\":" << lane_packets
            << ",\"lane_bytes\":" << lane_bytes << ",\"socket_datagrams\":" << socket_packets
            << ",\"socket_observed_bytes\":" << socket_bytes
            << ",\"egress_packets\":" << egress_packets << ",\"egress_bytes\":" << egress_bytes
            << ",\"peer_fixed_window_peak_bytes\":[";
        print_bursts(out,peer_bursts);
        out << "],\"lane_fixed_window_peak_bytes\":[";
        print_bursts(out,lane_bursts);
        out << "],\"window_us\":[1000,5000,10000],\"queue_residence_hist\":[";
        for (std::size_t i=0;i<residence_hist.size();++i) {
            if (i) out << ',';
            out << residence_hist[i];
        }
        out << "],\"residence_upper_us\":[1000,5000,10000,20000,40000,100000,null]}";
    }
    static void print_bursts(std::ostream& out,const std::array<Burst,3>& bursts) {
        for (std::size_t i=0;i<bursts.size();++i) {
            if (i) out << ',';
            out << bursts[i].peak;
        }
    }
    std::uint64_t peer_packets=0,peer_bytes=0,lane_packets=0,lane_bytes=0;
    std::uint64_t socket_packets=0,socket_bytes=0,egress_packets=0,egress_bytes=0;
    std::array<Burst,3> peer_bursts{Burst{1000},Burst{5000},Burst{10000}};
    std::array<Burst,3> lane_bursts{Burst{1000},Burst{5000},Burst{10000}};
    std::array<std::uint64_t,7> residence_hist{};
    Duration intake,forward,drain,timer_delay;
    std::uint64_t receive_work_limit_hits=0,drain_work_limit_hits=0;
    std::uint64_t receive_time_limit_hits=0,drain_time_limit_hits=0,events_overwritten=0;
    // Keep a full 60-lane status below the operator's 16 KiB line cap.
    std::array<Event,16> events{};
    std::size_t event_head=0,event_size=0;
};
