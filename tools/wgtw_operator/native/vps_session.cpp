#include "failure_diagnostics.hpp"
#include "vps_platform.hpp"
#include "resource_sampler.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>

#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace wgtw::vps {
namespace {
using namespace std::chrono_literals;
volatile std::sig_atomic_t stop_requested = 0;
void on_signal(int) { stop_requested = 1; }

Fd lock_session()
{
    const auto path = run/"session.lock";
    Fd lock(::open(path.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600));
    struct stat info {};
    if (lock.get()<0 || ::fstat(lock.get(),&info)!=0 || !S_ISREG(info.st_mode) ||
        info.st_uid!=::geteuid() || (info.st_mode&0077) || ::flock(lock.get(),LOCK_EX|LOCK_NB)!=0)
        throw std::runtime_error("session_lock_unavailable");
    return lock;
}

Path config_path(const std::string& id, std::size_t lane, std::size_t count)
{
    return run/"app"/(id + (count > 1 ? "-" + std::to_string(lane + 1) : "") + ".cfg");
}

std::string exit_rules(const std::string& client)
{
    std::ifstream forwarding("/proc/sys/net/ipv4/ip_forward");
    int enabled = 0;
    if (!(forwarding >> enabled) || enabled != 1)
        throw std::invalid_argument("ipv4_forwarding_not_enabled");
    const auto routes = Json::parse(command({ip,"-j","-4","route","get","1.1.1.1"}));
    const auto& route = routes.at(0);
    const auto device = route.value("dev",std::string());
    if (!device.starts_with("eth") || device.size() <= 3 || device.size() > 15 ||
        device.find_first_not_of("0123456789",3) != device.npos ||
        route.value("gateway",std::string()).empty())
        throw std::invalid_argument("unexpected_vps_egress");
    const std::string table = "ip wgtw_exit";
    return "create table " + table + "\n"
           "add chain " + table + " restrict { type filter hook forward priority -10; policy accept; }\n"
           "add rule " + table + " restrict iifname \"wgtw\" ip daddr "
           "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, "
           "172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } drop\n"
           "add rule " + table + " restrict iifname \"wgtw\" oifname \"" + device +
           "\" ip saddr " + client + " accept\n"
           "add rule " + table + " restrict iifname \"wgtw\" drop\n"
           "add rule " + table + " restrict iifname \"" + device + "\" oifname \"wgtw\" ip daddr " +
           client + " ct state established,related accept\n"
           "add rule " + table + " restrict oifname \"wgtw\" drop\n"
           "add chain " + table + " natout { type nat hook postrouting priority 90; policy accept; }\n"
           "add rule " + table + " natout iifname \"wgtw\" oifname \"" + device +
           "\" ip saddr " + client + " counter masquerade\n";
}

const Path exit_owner = run/"exit-owner.json";

bool delete_session_files(const std::string& id, std::size_t count)
{
    bool cleaned = true;
    Args tags;
    tags.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        tags.push_back(media_tag(id,i));
        std::error_code error;
        std::filesystem::remove(config_path(id,i,count),error);
        cleaned = !error && cleaned;
    }
    try { delete_tags(tags); } catch (...) { cleaned = false; }
    try {
        if (std::filesystem::exists(exit_owner) && read_json(exit_owner).at("id").get<std::string>() == id) {
            remove_exit();
            std::filesystem::remove(exit_owner);
        }
    } catch (...) {
        cleaned = false;
    }
    return cleaned;
}

struct Lane {
    explicit Lane(const Args& argv, std::optional<Account> account)
        : process(argv,account) {}
    Child process;
    diagnostics::Lines lines;
    diagnostics::Terminal diagnostic;
    std::string state = "starting";
    std::string transport;
    std::int64_t transport_sample_us=0;
    Clock::time_point stop_deadline {};
    bool drained = false;
    bool disabled = false;
};

template<class Callback>
void poll_child(Lane& child, Callback callback)
{
    child.lines.append(child.process.read_output(),[&](auto line) {
        child.diagnostic.observe(line);
        callback(line);
    });
    if(child.process.output_fd()<0 && !child.lines.pending.empty()) {
        child.diagnostic.observe(child.lines.pending);
        child.lines.pending.clear();
    }
}

bool drained_line(std::string_view text)
{
    return text == "closed drained=1" || text.starts_with("closed drained=1 ");
}

bool stop_children(std::vector<std::unique_ptr<Lane>>& lanes, Lane* mux)
{
    std::vector<Lane*> all;
    all.reserve(lanes.size()+1);
    for (auto& lane : lanes)
        all.push_back(lane.get());
    if (mux)
        all.push_back(mux);
    for (auto* child : all) {
        (void)child->process.send("stop\n");
        child->process.close_input();
    }
    const auto deadline = Clock::now()+5s;
    bool forced = false;
    for (;;) {
        bool pending = false;
        for (auto* child : all) {
            try {
                poll_child(*child,[&](auto line) { child->drained |= drained_line(line); });
            } catch (...) {
                forced = true;
            }
            const bool exited = child->process.exited();
            pending |= !exited || child->process.output_fd() >= 0;
            if (Clock::now() >= deadline && !exited)
                child->process.signal(SIGKILL);
        }
        if (!pending || Clock::now() >= deadline+1s)
            break;
        (void)::poll(nullptr,0,15);
    }
    return !forced && !all.empty() && std::all_of(all.begin(),all.end(),[&](const Lane* child) {
        return (child->process.status() == 0 ||
               (child->disabled && child->process.status() == 3)) &&
               (child == mux || child->drained);
    });
}

} // namespace

void remove_exit()
{
    if (succeeds({nft,"list","table","ip","wgtw_exit"}))
        (void)command({nft,"delete","table","ip","wgtw_exit"});
}

void cleanup()
{
    if (!std::filesystem::exists(run/"session.json"))
        return;
    const auto lock = lock_session();
    const auto selected = read_json(run/"session.json");
    if (!delete_session_files(session_id(selected.at("id")),session_endpoints(selected).size()))
        throw std::runtime_error("session_cleanup_failed");
}

void supervise()
{
    ensure_runtime();
    const auto lock = lock_session();
    const auto selected = read_json(run/"session.json");
    const auto id = session_id(selected.at("id"));
    const auto endpoints = session_endpoints(selected);
    const auto count = endpoints.size();
    const auto metrics_interval=selected.value("metrics_interval",10);
    if (metrics_interval<1 || metrics_interval>30)
        throw std::invalid_argument("invalid_metrics_interval");
    const bool parallel = count > 1;
    const auto account = transport_account();
    const auto selected_profile = profile();
    const auto pin = selected_profile.at("client_transport_pin").get<std::string>();
    std::vector<std::unique_ptr<Lane>> lanes;
    lanes.reserve(count);
    std::unique_ptr<Lane> mux;
    bool mux_ready = !parallel, mux_enabled = false;
    Json state {{"id",id},{"state","starting"},{"reason","none"}};
    std::string published, weights;
    ResourceSampler resources;
    auto next_resources = Clock::now();
    std::int64_t lease_sequence = -1;
    auto last_lease = Clock::now(), next_status = last_lease;
    stop_requested = 0;
    for (auto sig : {SIGTERM,SIGINT,SIGHUP})
        std::signal(sig,on_signal);

    const auto require_send = [](Lane& child, const std::string& line) {
        if (!child.process.send(line+"\n"))
            throw std::runtime_error("control_pipe_unavailable");
    };
    const auto disable = [&](Lane& child, std::size_t i) {
        if (child.disabled)
            return;
        require_send(*mux,"down "+std::to_string(local_port(i)));
        delete_tag(media_tag(id,i));
        child.disabled = true;
        child.state = "failed";
        child.stop_deadline = Clock::now()+6s;
        if (!child.process.send("stop\n") && !child.process.exited())
            child.process.signal(SIGTERM);
        child.process.close_input();
    };

    try {
        if (selected.value("internet",false)) {
            const auto rules = exit_rules(selected_profile.at("network").at("client_ip").get<std::string>());
            if (std::filesystem::exists(exit_owner) ||
                succeeds({nft,"list","table","ip","wgtw_exit"}))
                throw std::runtime_error("exit_table_already_exists");
            (void)command({nft,"--check","-f","-"},rules);
            // Record ownership before the atomic nft transaction so a killed
            // supervisor can have its stop-post hook remove the installed table.
            atomic_json(exit_owner,{{"id",id}});
            (void)command({nft,"-f","-"},rules);
        }

        const auto anchor = input_chain();
        if (parallel) {
            Args argv {(base/"bin/wgtw_parallel_mux").string(),"--listen","39211","--peer","39212"};
            if (selected.value("downlink_pace",true))
                argv.insert(argv.end(),{"--pace-kib","247","--burst-bytes","16384",
                                       "--queue-packets","512","--queue-bytes","524288",
                                       "--queue-ms","40","--overhead-bytes","30"});
            for (std::size_t i=0;i<count;++i)
                argv.insert(argv.end(),{"--lane",std::to_string(local_port(i))});
            mux = std::make_unique<Lane>(argv,account);
        }
        for (std::size_t i=0;i<count;++i) {
            if (stop_requested)
                throw std::runtime_error("startup_interrupted");
            const auto& endpoint = endpoints[i];
            const auto media_port = std::to_string(56671+i);
            Args rule {nft,"insert","rule"};
            rule.insert(rule.end(),anchor.begin(),anchor.end());
            rule.insert(rule.end(),{"ip","saddr",endpoint.address,"udp","sport",std::to_string(endpoint.port),
                                    "udp","dport",media_port,"counter","accept","comment",
                                    "\""+media_tag(id,i)+"\""});
            (void)command(rule);
            const auto path = config_path(id,i,count);
            const auto bind = std::to_string(parallel ? local_port(i) : 39211);
            const std::string peer = parallel ? "39211" : "39212";
            exclusive_file(path,
                "network_mode=external\n"
                "cert_pem_path=/opt/wgtw/server/server-cert.pem\n"
                "key_pem_path=/opt/wgtw/server/server-key.pem\n"
                "peer_fingerprint="+pin+"\nlocal_bind_port="+bind+"\nwg_peer_port="+peer+
                "\nserver_media_bind_address=0.0.0.0\nserver_media_bind_port="+media_port+
                "\nexpected_relay_address="+endpoint.address+"\nexpected_relay_port="+
                std::to_string(endpoint.port)+"\n",account);
            lanes.push_back(std::make_unique<Lane>(
                Args{(base/"bin/wgtw_runtime").string(),"server","--config",path.string()},account));
        }

        while (!stop_requested) {
            const auto now = Clock::now();
            const auto lease = read_json(run/"lease.json");
            if (lease.at("id").get<std::string>() != id) {
                state["reason"] = "lease_replaced";
                break;
            }
            if (!lease.at("sequence").is_number_integer())
                throw std::runtime_error("invalid_lease_sequence");
            const auto sequence = lease.at("sequence").get<std::int64_t>();
            if (sequence < 0)
                throw std::runtime_error("invalid_lease_sequence");
            if (sequence > lease_sequence) {
                lease_sequence = sequence;
                last_lease = now;
            }
            if (now-last_lease > 45s) {
                state["reason"] = "lease_expired";
                break;
            }
            if (mux_enabled && count > 2) {
                const auto desired = lease.contains("weights") && lease.at("weights").is_string()
                    ? lease.at("weights").get<std::string>() : std::string();
                if (!desired.empty() && desired != weights) {
                    if (desired.size() != count || desired.find_first_not_of("1234") != desired.npos)
                        throw std::runtime_error("invalid_lane_weights");
                    for (std::size_t i=0;i<count;++i)
                        require_send(*mux,"weight "+std::to_string(local_port(i))+" "+desired[i]);
                    weights = desired;
                }
                const auto mask = lease.value("disabled",std::uint64_t{0});
                if (mask >= (std::uint64_t{1} << count))
                    throw std::runtime_error("invalid_disabled_lanes");
                for (std::size_t i=0;i<count;++i) {
                    auto& child = *lanes[i];
                    if (mask & (std::uint64_t{1} << i))
                        disable(child,i);
                    if (child.disabled && now >= child.stop_deadline && !child.process.exited())
                        child.process.signal(SIGKILL);
                }
            }
            if (now >= next_status) {
                if (mux)
                    (void)mux->process.send("status\n");
                for (auto& child : lanes) {
                    if (!child->disabled)
                        (void)child->process.send("status\n");
                }
                next_status = now+std::chrono::seconds(metrics_interval);
            }

            std::vector<pollfd> descriptors;
            descriptors.reserve(count+1);
            if (mux)
                descriptors.push_back({mux->process.output_fd(),POLLIN,0});
            for (const auto& child : lanes)
                descriptors.push_back({child->process.output_fd(),POLLIN,0});
            if (::poll(descriptors.data(),descriptors.size(),200) < 0 && errno != EINTR)
                throw std::runtime_error("session_poll_failed");

            if (mux) {
                poll_child(*mux,[&](auto line) {
                    if (line == "ready")
                        mux_ready = true;
                    else if (line.starts_with("{"))
                        state["mux"] = Json::parse(line);
                });
                if (mux->process.exited()) {
                    for(int i=0;i<8 && mux->process.output_fd()>=0;++i)
                        poll_child(*mux,[](auto){});
                    throw std::runtime_error("mux_exited");
                }
            }
            for (std::size_t i=0;i<count;++i) {
                auto& child = *lanes[i];
                poll_child(child,[&](auto line) {
                    if (drained_line(line))
                        child.drained = true;
                    else if (line.starts_with("status ")) {
                        child.transport = line;
                        child.transport_sample_us=std::chrono::duration_cast<std::chrono::microseconds>(
                            Clock::now().time_since_epoch()).count();
                    }
                    else if (!child.disabled && line == "listening")
                        child.state = "listening";
                    else if (!child.disabled && line == "media_ready")
                        child.state = "running";
                    else if (!child.disabled && line.starts_with("failed ")) {
                        if (mux_enabled && count > 2)
                            disable(child,i);
                        else
                            throw std::runtime_error("lane_start_failed");
                    }
                });
                if (child.process.exited() && !child.disabled) {
                    if (mux_enabled && count > 2)
                        disable(child,i);
                    else
                        throw std::runtime_error("runtime_exited");
                }
            }
            const auto all_lanes = [&](auto predicate) {
                return std::all_of(lanes.begin(),lanes.end(),[&](const auto& lane) { return predicate(*lane); });
            };
            if (all_lanes([](const Lane& lane) { return lane.disabled; }))
                throw std::runtime_error("all_lanes_failed");
            if (mux_ready && all_lanes([](const Lane& lane) { return lane.state == "running"; })) {
                if (mux && !mux_enabled) {
                    for (std::size_t i=0;i<count;++i)
                        require_send(*mux,"up "+std::to_string(local_port(i)));
                    mux_enabled = true;
                }
                state["state"] = "running";
            } else if (mux_ready && all_lanes([](const Lane& lane) {
                return lane.state=="listening" || lane.state=="running";
            })) {
                state["state"] = "listening";
            }
            if (!lanes.front()->transport.empty())
                state["transport"] = lanes.front()->transport;
            if (parallel) {
                Json reports = Json::array();
                for (const auto& lane : lanes) {
                    Json report {{"state",lane->state}};
                    if(!lane->diagnostic.fault.is_null()) report["failure"]=lane->diagnostic.fault;
                    if (!lane->transport.empty()) {
                        report["transport"] = lane->transport;
                        report["transport_sample_monotonic_us"] = lane->transport_sample_us;
                    }
                    reports.push_back(std::move(report));
                }
                state["lanes"] = std::move(reports);
            }
            if (now >= next_resources) {
                state["resources"] = resources.sample();
                next_resources = now + 1s;
            }
            auto snapshot = state.dump();
            if (snapshot != published) {
                atomic_json(run/"status.json",state);
                published = std::move(snapshot);
            }
        }
    } catch (const std::runtime_error& error) {
        state["reason"] = error.what();
    } catch (const std::exception&) {
        state["reason"] = "session_failed";
    }

    const auto retain_children=[&] {
        state["child_diagnostics"]=Json::array();
        const auto retain=[&](const Lane& child,const char* component,int lane) {
            state["child_diagnostics"].push_back(child.diagnostic.record(component,lane,
                child.process.status(),child.process.termination_signal()));
        };
        if(mux) retain(*mux,"mux",-1);
        for(std::size_t i=0;i<lanes.size();++i) retain(*lanes[i],"runtime",static_cast<int>(i));
    };
    retain_children();
    state["state"]="stopping";
    try { atomic_json(run/"status.json",state); } catch(...) {}
    bool drained = false;
    try {
        drained = stop_children(lanes,mux.get());
    } catch (...) {
        lanes.clear();
        mux.reset();
    }
    const bool cleaned = delete_session_files(id,count);
    if(mux || !lanes.empty()) retain_children();
    state["state"] = "stopped";
    state["drained"] = drained;
    state["rule_removed"] = cleaned;
    atomic_json(run/"status.json",state);
    if(state.value("reason",std::string{})!="none" || !drained || !cleaned) {
        const auto failure=diagnostics::server_record(state);
        try { atomic_json(run/"last-failure.json",failure); } catch(...) {}
        std::cout << "session_failure " << failure.dump() << std::endl;
    }
    std::cout << "session_closed drained=" << drained << " rule_removed=" << cleaned << std::endl;
    if (!cleaned)
        throw std::runtime_error("session_cleanup_failed");
}

} // namespace wgtw::vps
