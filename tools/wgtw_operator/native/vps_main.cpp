#include "vps_platform.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>

#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace wgtw::vps {
namespace {
using namespace std::chrono_literals;

const Path wg_state = run/"wg-state.json";
constexpr char guard_rules[] = R"(
table inet wgtw {
 chain guard {
 type filter hook input priority -310; policy accept;
 udp dport 39212 iifname != "lo" drop
 }
}
)";

void require_owned_interface(const Json& saved_profile)
{
    if (read_json(wg_state).value("owned", false) != true ||
        trim(command({wg,"show",interface_name,"public-key"})) != saved_profile.at("server_public_key").get<std::string>())
        throw std::invalid_argument("interface_ownership_mismatch");
}

void wg_up()
{
    const auto selected = profile();
    const auto& network = selected.at("network");
    const auto client = network.at("client_ip").get<std::string>();
    const auto server = network.at("server_ip").get<std::string>();
    if (succeeds({ip,"link","show","dev",interface_name})) {
        require_owned_interface(selected);
        return;
    }
    const auto routes = Json::parse(command({ip,"-j","-4","route","show","table","all"}));
    for (const auto& route : routes) {
        const auto destination = route.value("dst", std::string());
        if (destination == client || destination == client + "/32")
            throw std::invalid_argument("peer_route_already_exists");
    }
    if (succeeds({nft,"list","table","inet","wgtw"}))
        throw std::invalid_argument("guard_table_already_exists");

    bool created = false, guard = false, icmp = false, http = false;
    try {
        const auto anchor = input_chain();
        (void)command({nft,"--check","-f","-"}, guard_rules);
        (void)command({nft,"-f","-"}, guard_rules);
        guard = true;
        Args rule {nft, "insert", "rule"};
        rule.insert(rule.end(), anchor.begin(), anchor.end());
        rule.insert(rule.end(), {"iifname",interface_name,"ip","saddr",client,"ip","daddr",server});
        auto icmp_rule = rule;
        icmp_rule.insert(icmp_rule.end(), {"ip","protocol","icmp","accept","comment","\"wgtw-base-icmp\""});
        (void)command(icmp_rule);
        icmp = true;
        rule.insert(rule.end(), {"tcp","dport","7081","accept","comment","\"wgtw-base-http\""});
        (void)command(rule);
        http = true;
        (void)command({ip,"link","add","dev",interface_name,"type","wireguard"});
        created = true;
        (void)command({wg,"setconf",interface_name,(base/"keys/server.conf").string()});
        (void)command({ip,"address","add",server+"/32","dev",interface_name});
        (void)command({ip,"link","set","dev",interface_name,"mtu","1120","up"});
        (void)command({ip,"route","add",client+"/32","dev",interface_name});
        atomic_json(wg_state, {{"owned",true}});
    } catch (...) {
        bool rolled_back = true;
        const auto attempt = [&](auto operation) {
            try { operation(); } catch (...) { rolled_back = false; }
        };
        if (created)
            attempt([&] { (void)command({ip,"link","delete","dev",interface_name}); });
        if (icmp)
            attempt([] { delete_tag("wgtw-base-icmp"); });
        if (http)
            attempt([] { delete_tag("wgtw-base-http"); });
        if (guard)
            attempt([] { (void)command({nft,"delete","table","inet","wgtw"}); });
        if (!rolled_back)
            throw std::runtime_error("wireguard_rollback_failed");
        throw;
    }
}

void wg_down()
{
    const auto selected = profile();
    if (!std::filesystem::exists(wg_state))
        return;
    if (!read_json(wg_state).value("owned", false))
        throw std::invalid_argument("interface_ownership_mismatch");
    if (succeeds({ip,"link","show","dev",interface_name})) {
        require_owned_interface(selected);
        (void)command({ip,"link","delete","dev",interface_name});
    }
    delete_tag("wgtw-base-icmp");
    delete_tag("wgtw-base-http");
    if (succeeds({nft,"list","table","inet","wgtw"}))
        (void)command({nft,"delete","table","inet","wgtw"});
    std::filesystem::remove(wg_state);
}

Json wg_status()
{
    unsigned long long latest = 0, rx_total = 0, tx_total = 0;
    {
        std::istringstream rows(command({wg,"show",interface_name,"latest-handshakes"}));
        std::string key;
        unsigned long long timestamp = 0;
        while (rows >> key >> timestamp)
            latest = std::max(latest, timestamp);
    }
    {
        std::istringstream rows(command({wg,"show",interface_name,"transfer"}));
        std::string key;
        unsigned long long rx = 0, tx = 0;
        while (rows >> key >> rx >> tx) {
            rx_total += rx;
            tx_total += tx;
        }
    }
    return {{"handshake",latest}, {"received",rx_total}, {"sent",tx_total}};
}

bool active(const char* unit) { return succeeds({systemctl,"is-active","--quiet",unit}); }

int pool_capacity()
{
    std::map<std::string, std::string> values;
    std::istringstream output(command({systemctl,"show",session_unit,"-p","TasksMax","-p","MemoryMax"}));
    for (std::string line; std::getline(output,line);) {
        if (const auto i = line.find('='); i != line.npos)
            values.emplace(line.substr(0,i),line.substr(i+1));
    }
    const auto& tasks = values.at("TasksMax");
    const auto& memory = values.at("MemoryMax");
    const auto by_tasks = tasks == "infinity" ? max_lanes : number(tasks)-8;
    const auto by_memory = memory == "infinity" ? max_lanes : (number(memory)/(1024*1024)-64)/8;
    return static_cast<int>(std::clamp(std::min(by_tasks,by_memory),0ll,static_cast<long long>(max_lanes)));
}

const Path native_mux = base/"bin/wgtw_parallel_mux";

bool mux_ready()
{
    struct stat info {};
    return ::lstat(native_mux.c_str(),&info)==0 && S_ISREG(info.st_mode) &&
           info.st_uid==0 && (info.st_mode&0022)==0 && (info.st_mode&0001);
}

Json start(const std::map<std::string,std::string>& options)
{
    Json selected {{"address",options.at("--address")},{"port",number(options.at("--port"))},
                   {"internet",false}};
    if (options.contains("--address2"))
        selected["address2"] = options.at("--address2");
    if (options.contains("--port2"))
        selected["port2"] = number(options.at("--port2"));
    if (options.contains("--internet")) {
        const auto enabled = options.at("--internet");
        if (enabled != "0" && enabled != "1")
            throw std::invalid_argument("invalid_internet_flag");
        selected["internet"] = enabled == "1";
    }
    if (options.contains("--downlink-pace")) {
        const auto& enabled = options.at("--downlink-pace");
        if (enabled != "0" && enabled != "1")
            throw std::invalid_argument("invalid_downlink_pace_flag");
        selected["downlink_pace"] = enabled == "1";
    }
    if (options.contains("--metrics-interval")) {
        const auto interval=number(options.at("--metrics-interval"));
        if (interval<1 || interval>30)
            throw std::invalid_argument("invalid_metrics_interval");
        selected["metrics_interval"]=interval;
    }
    if (options.contains("--pool")) {
        const auto& pool = options.at("--pool");
        if (pool.size() > 2048)
            throw std::invalid_argument("pool_input_too_large");
        selected["pool"] = Json::parse(pool);
    }
    const auto lanes = session_endpoints(selected).size();
    if (!active(wg_unit))
        throw std::invalid_argument("wireguard_service_not_ready");
    const auto state = trim(command({systemctl,"show",session_unit,"-p","ActiveState","--value"}));
    if (state != "inactive" && state != "failed")
        throw std::invalid_argument("session_already_active");
    if (lanes > 1 && !mux_ready())
        throw std::invalid_argument("native_mux_not_staged");
    if (lanes > 2 && lanes > static_cast<std::size_t>(pool_capacity()))
        throw std::invalid_argument("pool_exceeds_session_resource_budget");
    // Preserve any previous ownership record until its cleanup succeeds.
    cleanup();
    const auto id = new_session_id();
    selected["id"] = id;
    atomic_json(run/"session.json",selected);
    atomic_json(run/"lease.json",{{"id",id},{"sequence",0}});
    atomic_json(run/"status.json",{{"id",id},{"state","starting"}});
    if (state == "failed")
        (void)command({systemctl,"reset-failed",session_unit});
    try {
        (void)command({systemctl,"start",session_unit});
    } catch (...) {
        // A controller timeout does not guarantee that systemd cancelled the job.
        (void)command({systemctl,"stop",session_unit}, {}, 15s);
        throw;
    }
    return {{"id",id},{"state","starting"}};
}

Json heartbeat(const std::map<std::string,std::string>& options, const Json& selected)
{
    const auto id = session_id(selected.at("id"));
    const auto old = read_json(run/"lease.json");
    if (old.at("id").get<std::string>() != id)
        throw std::invalid_argument("stale_lease");
    const auto count = session_endpoints(selected).size();
    const auto disabled = options.contains("--disabled") ? number(options.at("--disabled")) : 0;
    if (disabled < 0 || static_cast<unsigned long long>(disabled) >= (1ull << count) ||
        (disabled && count < 3))
        throw std::invalid_argument("invalid_disabled_lanes");
    Json weights = nullptr;
    if (options.contains("--weights")) {
        const auto& raw = options.at("--weights");
        if (count < 3 || raw.size() != count || raw.find_first_not_of("1234") != raw.npos)
            throw std::invalid_argument("invalid_lane_weights");
        weights = raw;
    }
    const auto sequence = old.at("sequence").get<std::int64_t>();
    if (sequence < 0 || sequence == INT64_MAX)
        throw std::invalid_argument("invalid_lease_sequence");
    atomic_json(run/"lease.json",{{"id",id},{"sequence",sequence+1},
                                  {"disabled",old.value("disabled",0ll)|disabled},{"weights",weights}});
    return {{"lease_renewed",true}};
}

Json dispatch(const std::string& action, const std::map<std::string,std::string>& options)
{
    ensure_runtime();
    const Fd lock(::open((run/"control.lock").c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600));
    if (lock.get()<0)
        throw std::runtime_error("control_lock_open_failed");
    struct stat info {};
    if (::fstat(lock.get(),&info)!=0 || !S_ISREG(info.st_mode) ||
        info.st_uid!=0 || (info.st_mode&0077) || ::flock(lock.get(),LOCK_EX|LOCK_NB)!=0)
        throw std::runtime_error("control_lock_unavailable");
    if (action == "wg-up") {
        wg_up();
        return {{"wireguard_ready",true}};
    }
    if (action == "wg-down") {
        wg_down();
        return {{"wireguard_stopped",true}};
    }
    if (action == "ready") {
        Json result {{"ready",active(wg_unit)&&active(probe_unit)},{"session_active",active(session_unit)}};
        if (options.contains("--capacity")) {
            if (options.at("--capacity") != "1")
                throw std::invalid_argument("invalid_capacity_flag");
            result["pool_capacity"] = pool_capacity();
            result["native_mux_ready"] = mux_ready();
        }
        return result;
    }
    if (action == "start")
        return start(options);
    const auto id = session_id(options.at("--id"));
    const auto selected = read_json(run/"session.json");
    if (selected.at("id").get<std::string>() != id)
        throw std::invalid_argument("stale_session");
    if (action == "heartbeat")
        return heartbeat(options,selected);
    if (action == "stop")
        (void)command({systemctl,"stop",session_unit},{},15s);
    auto status = read_json(run/"status.json",max_status_bytes);
    if (status.at("id").get<std::string>() != id)
        throw std::invalid_argument("stale_status");
    status["wireguard"] = wg_status();
    return status;
}

} // namespace
} // namespace wgtw::vps

int main(int argc, char** argv)
{
    using namespace wgtw::vps;
    try {
        static const std::map<std::string,Args> valid {
            {"wg-up",{}},{"wg-down",{}},{"ready",{"--capacity"}},
            {"start",{"--address","--port","--address2","--port2","--pool","--internet","--downlink-pace","--metrics-interval"}},
            {"heartbeat",{"--id","--disabled","--weights"}},{"status",{"--id"}},{"stop",{"--id"}},
            {"session",{}},{"cleanup",{}},{"probe",{"--address"}},
        };
        if (argc < 2 || argc % 2 != 0 || !valid.contains(argv[1]))
            throw std::invalid_argument("invalid_action");
        const std::string action = argv[1];
        const auto& allowed = valid.at(action);
        std::map<std::string,std::string> options;
        for (int i=2; i<argc; i+=2) {
            const std::string name = argv[i];
            if (std::find(allowed.begin(),allowed.end(),name) == allowed.end() ||
                std::string_view(argv[i+1]).size()>2048 || !options.emplace(name,argv[i+1]).second)
                throw std::invalid_argument("invalid_option");
        }
        ::umask(0077);
        ::signal(SIGPIPE,SIG_IGN);
        if (action == "probe") {
            probe(options.at("--address"));
            return 0;
        }
        if (::geteuid() != 0)
            throw std::invalid_argument("root_controller_required");
        if (action == "session")
            supervise();
        else if (action == "cleanup")
            cleanup();
        else
            std::cout << dispatch(action,options).dump() << '\n';
        return 0;
    } catch (const std::invalid_argument& error) {
        std::cout << Json{{"error","invalid_argument"},{"reason",error.what()}}.dump() << '\n';
    } catch (const std::out_of_range&) {
        std::cout << R"({"error":"invalid_argument","reason":"required_option_missing"})" << '\n';
    } catch (const std::exception&) {
        std::cout << R"({"error":"operation_failed","reason":"platform_operation_failed"})" << '\n';
    }
    return 1;
}
