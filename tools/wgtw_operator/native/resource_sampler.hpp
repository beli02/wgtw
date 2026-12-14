#pragma once

#include <algorithm>
#include <cstdint>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <utility>
#include <sstream>
#include <string>
#include <nlohmann/json.hpp>

namespace wgtw::vps {

// Read-only Linux counters. Files contain kernel aggregates, never process
// command lines, network endpoints or packet data.
class ResourceSampler {
public:
    using Json = nlohmann::json;
    explicit ResourceSampler(std::filesystem::path proc = "/proc",
                             std::filesystem::path cgroups = "/sys/fs/cgroup")
        : proc_(std::move(proc)), cgroups_(std::move(cgroups)) {}

    Json sample()
    {
        const auto now = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        Json result{{"sample_monotonic_us", now}, {"available", false}};
        const auto stat = read(proc_ / "stat");
        std::istringstream cpu(stat);
        std::string label;
        std::uint64_t user=0, nice=0, system=0, idle=0, wait=0, irq=0, soft=0, steal=0;
        if (!(cpu >> label >> user >> nice >> system >> idle >> wait >> irq >> soft >> steal) ||
            label != "cpu")
            return result;
        const auto total = user+nice+system+idle+wait+irq+soft+steal;
        result["available"] = true;
        auto& host = result["host"];
        host["cpu_ticks"] = {{"total",total},{"idle",idle},{"iowait",wait},
                             {"steal",steal},{"softirq",soft}};
        host["memory_kib"] = selected(proc_/"meminfo",
            {"MemTotal:","MemAvailable:","SwapTotal:","SwapFree:"});
        host["udp"] = udp_counters(proc_/"net/snmp");
        host["cpu_pressure_us"] = pressure(proc_/"pressure/cpu");
        host["memory_pressure_us"] = pressure(proc_/"pressure/memory");
        auto& session = result["session"];
        const auto group = group_path();
        if (!group.empty()) {
            session["cpu_stat"] = selected(group/"cpu.stat",
                {"usage_usec","user_usec","system_usec","nr_periods","nr_throttled","throttled_usec"});
            session["memory_current_bytes"] = scalar(group/"memory.current");
            session["memory_peak_bytes"] = scalar(group/"memory.peak");
            session["memory_limit_bytes"] = scalar(group/"memory.max");
            session["memory_events"] = selected(group/"memory.events",
                {"low","high","max","oom","oom_kill"});
            session["pids_current"] = scalar(group/"pids.current");
            session["cpu_pressure_us"] = pressure(group/"cpu.pressure");
            session["memory_pressure_us"] = pressure(group/"memory.pressure");
            std::istringstream limit(read(group/"cpu.max"));
            std::string quota;
            std::uint64_t period=0;
            if (limit >> quota >> period) {
                session["cpu_quota_us"] = parse_number(quota);
                session["cpu_period_us"] = period;
            }
        }
        if (previous_time_ && now > previous_time_) {
            const auto elapsed = now-previous_time_;
            result["interval_us"] = elapsed;
            if (total > previous_total_ && idle >= previous_idle_ &&
                wait >= previous_wait_ && steal >= previous_steal_ && soft >= previous_soft_) {
                const auto ticks = total-previous_total_;
                const auto inactive = idle-previous_idle_+wait-previous_wait_;
                host["busy_percent"] = 100.0*(ticks-std::min(ticks,inactive))/ticks;
                host["steal_percent"] = 100.0*(steal-previous_steal_)/ticks;
                host["softirq_percent"] = 100.0*(soft-previous_soft_)/ticks;
            }
            const auto usage = session.contains("cpu_stat") ?
                session["cpu_stat"].value("usage_usec",Json()) : Json();
            if (usage.is_number_unsigned() && previous_usage_.is_number_unsigned() &&
                usage.get<std::uint64_t>() >= previous_usage_.get<std::uint64_t>())
                session["cpu_cores"] = double(usage.get<std::uint64_t>()-
                    previous_usage_.get<std::uint64_t>())/elapsed;
        }
        previous_time_=now; previous_total_=total; previous_idle_=idle;
        previous_wait_=wait; previous_steal_=steal; previous_soft_=soft;
        previous_usage_ = session.contains("cpu_stat") ?
            session["cpu_stat"].value("usage_usec",Json()) : Json();
        return result;
    }

private:
    static std::string read(const std::filesystem::path& path)
    {
        std::ifstream stream(path);
        std::string body;
        char buffer[1024];
        while (stream && body.size() < 32768) {
            stream.read(buffer, std::min<std::size_t>(sizeof(buffer),32768-body.size()));
            body.append(buffer,static_cast<std::size_t>(stream.gcount()));
        }
        return body;
    }
    static Json parse_number(const std::string& value)
    {
        if (value.empty() || value.size()>20 || value.find_first_not_of("0123456789")!=value.npos)
            return nullptr;
        try { return std::stoull(value); }
        catch (...) { return nullptr; }
    }
    static Json scalar(const std::filesystem::path& path)
    {
        std::istringstream input(read(path));
        std::string value;
        input >> value;
        return parse_number(value);
    }
    static Json selected(const std::filesystem::path& path,
                         std::initializer_list<const char*> allowed)
    {
        Json values=Json::object();
        std::istringstream input(read(path));
        for (std::string line; std::getline(input,line);) {
            std::istringstream fields(line);
            std::string key, value;
            if (!(fields >> key >> value)) continue;
            if (std::find(allowed.begin(),allowed.end(),key)==allowed.end()) continue;
            const auto number = parse_number(value);
            if (!number.is_null()) values[key]=number;
        }
        return values;
    }
    static Json udp_counters(const std::filesystem::path& path)
    {
        std::istringstream input(read(path));
        for (std::string line; std::getline(input,line);) {
            if (!line.starts_with("Udp: ")) continue;
            std::string row;
            if (!std::getline(input,row) || !row.starts_with("Udp: ")) return Json::object();
            std::istringstream keys(line.substr(5)), values(row.substr(5));
            Json result=Json::object();
            std::string key,value;
            while (keys>>key && values>>value) {
                if (key=="InDatagrams" || key=="OutDatagrams" || key=="InErrors" ||
                    key=="RcvbufErrors" || key=="SndbufErrors" || key=="InCsumErrors") {
                    const auto number=parse_number(value);
                    if (!number.is_null()) result[key]=number;
                }
            }
            return result;
        }
        return Json::object();
    }
    static Json pressure(const std::filesystem::path& path)
    {
        Json values=Json::object();
        std::istringstream input(read(path));
        for (std::string line; std::getline(input,line);) {
            std::istringstream fields(line);
            std::string kind, field;
            fields >> kind;
            if (kind!="some" && kind!="full") continue;
            while (fields >> field) {
                if (field.starts_with("total=")) {
                    auto value=parse_number(field.substr(6));
                    if (!value.is_null()) values[kind]=value;
                }
            }
        }
        return values;
    }
    std::filesystem::path group_path() const
    {
        std::istringstream input(read(proc_/"self/cgroup"));
        for (std::string line; std::getline(input,line);) {
            if (!line.starts_with("0::/")) continue;
            const std::filesystem::path relative(line.substr(4));
            if (relative.is_absolute()) return {};
            for (const auto& part : relative)
                if (part=="..") return {};
            return cgroups_/relative;
        }
        return {};
    }

    std::filesystem::path proc_, cgroups_;
    std::int64_t previous_time_=0;
    std::uint64_t previous_total_=0, previous_idle_=0, previous_wait_=0,
                  previous_steal_=0, previous_soft_=0;
    Json previous_usage_;
};
}
