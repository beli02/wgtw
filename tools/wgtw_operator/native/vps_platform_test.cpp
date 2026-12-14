#include "vps_platform.hpp"

#include <csignal>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

namespace {
using namespace wgtw::vps;

void require(bool ok, const char* message)
{
    if (!ok)
        throw std::runtime_error(message);
}

template<class Error, class Callback>
void rejects(Callback action)
{
    try {
        action();
    } catch (const Error&) {
        return;
    }
    throw std::runtime_error("invalid input was accepted");
}

void validate_endpoints()
{
    const Json two{{"address","192.0.2.1"},{"port",60001},{"address2","192.0.2.2"},{"port2",60002}};
    const auto endpoints = session_endpoints(two);
    require(endpoints.size()==2 && endpoints[1].port==60002, "two-lane profile");

    for (const auto& bad : std::vector<Json>{
            {{"address","192.0.2.1"},{"port",false}},
            {{"address","224.0.0.1"},{"port",60001}},
            {{"address","192.0.2.1"},{"port",60001},{"port2",60002}},
            {{"address","192.0.2.1"},{"port",60001},{"address2","192.0.2.1"},{"port2",60001}},
            {{"address","192.0.2.1"},{"port",60001},{"pool",Json::array()}}}) {
        rejects<std::invalid_argument>([&] { (void)session_endpoints(bad); });
    }

    Json full{{"address","223.255.255.254"},{"port",60001},{"pool",Json::array()}};
    for (int i=0;i<59;++i)
        full["pool"].push_back(Json::array({"223.255.255.254",60002+i}));
    require(session_endpoints(full).size()==60, "maximum lane profile");
    require(full["pool"].dump().size() <= 2048, "largest pool exceeds RPC input bound");
    require(local_port(59)==39459, "last lane local port");
    full["pool"][58] = full["pool"][57];
    rejects<std::invalid_argument>([&] { (void)session_endpoints(full); });
    full["pool"][58] = Json::array({"223.255.255.254",60060});
    full["pool"].push_back(Json::array({"192.0.2.1",60100}));
    rejects<std::invalid_argument>([&] { (void)session_endpoints(full); });
}

void verify_process_io()
{
    const std::string bytes(200000,'s');
    require(command({"/bin/cat"},bytes)==bytes, "large command input/output integrity");
    require(succeeds({"/usr/bin/true"}) && !succeeds({"/usr/bin/false"}), "exit status");
    rejects<std::invalid_argument>([] { (void)command({"true"}); });
    const auto start = Clock::now();
    rejects<std::runtime_error>([] {
        (void)command({"/bin/sleep","5"},{},std::chrono::seconds(1));
    });
    require(Clock::now()-start<std::chrono::seconds(3), "subprocess timeout");
}

void verify_protected_state()
{
    char temp[]="/tmp/wgtw-vps-test.XXXXXX";
    require(::mkdtemp(temp)!=nullptr,"fixture directory");
    const Path directory(temp);
    try {
        const auto path = directory/"owned.json";
        const auto id = new_session_id();
        require(session_id(id)==id,"generated session id");
        rejects<std::invalid_argument>([] { (void)session_id("not an id"); });
        atomic_json(path,{{"id",id},{"sequence",1}});
        require(read_json(path).at("sequence").get<int>()==1,"initial state");
        atomic_json(path,{{"id",id},{"sequence",2}});
        require(read_json(path).at("sequence").get<int>()==2,"atomic update");
        const std::string counters(70000, '1');
        atomic_json(path, {{"counters", counters}});
        require(read_json(path, max_status_bytes).at("counters") == counters, "large status snapshot");
        rejects<std::runtime_error>([&] { (void)read_json(path, 65536); });
        const auto link = directory/"link";
        std::filesystem::create_symlink(path,link);
        rejects<std::runtime_error>([&] { (void)read_json(link); });
    } catch (...) {
        std::filesystem::remove_all(directory);
        throw;
    }
    std::filesystem::remove_all(directory);
}
} // namespace

int main()
{
    std::signal(SIGPIPE,SIG_IGN);
    try {
        validate_endpoints();
        verify_process_io();
        verify_protected_state();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
