#include "bootstrap_job.hpp"
#include "net/endpoint_policy.hpp"
#include "test_identity.hpp"
#include "turn/turn_ingress.hpp"
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <poll.h>
#include <signal.h>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

using namespace wgtw;
using Bytes = std::vector<std::byte>;
#define CHECK(x)                                                                          \
    do {                                                                                  \
        if (!(x))                                                                         \
            throw std::runtime_error("check failed at line " + std::to_string(__LINE__)); \
    } while (false)
namespace {
void set16(Bytes& p, std::size_t at, unsigned n)
{
    p[at] = std::byte(n >> 8);
    p[at + 1] = std::byte(n & 255);
}
Bytes stun(unsigned type, unsigned id = 7)
{
    Bytes p(20, std::byte(id));
    set16(p, 0, type);
    set16(p, 2, 0);
    p[4] = std::byte { 0x21 };
    p[5] = std::byte { 0x12 };
    p[6] = std::byte { 0xa4 };
    p[7] = std::byte { 0x42 };
    return p;
}
void attribute(Bytes& p, unsigned type, Bytes value)
{
    const auto at = p.size();
    p.resize(at + 4);
    set16(p, at, type);
    set16(p, at + 2, value.size());
    p.insert(p.end(), value.begin(), value.end());
    while (p.size() % 4)
        p.push_back(std::byte { 0 });
    set16(p, 2, p.size() - 20);
}
void ingress()
{
    turn::TurnIngress filter;
    const auto request = stun(3);
    filter.observe_request(request);
    auto success = stun(0x103);
    CHECK(!filter.inspect(success));
    attribute(success, 8, Bytes(20));
    CHECK(filter.inspect(success) == success.size()); // Presence, not HMAC proof.
    auto other = success;
    other[8] ^= std::byte { 1 };
    CHECK(!filter.inspect(other));
    other = success;
    set16(other, 0, 0x109);
    CHECK(!filter.inspect(other));
    other = success;
    attribute(other, 0xd, Bytes(4));
    CHECK(!filter.inspect(other));
    other = success;
    attribute(other, 8, Bytes(20));
    CHECK(!filter.inspect(other));
    other = success;
    attribute(other, 0x8028, Bytes(4));
    CHECK(filter.inspect(other));
    other[4] = std::byte { 0 };
    CHECK(!filter.inspect(other));
    other = success;
    set16(other, 2, 25);
    CHECK(!filter.inspect(other));
    other = success;
    set16(other, 22, 200);
    CHECK(!filter.inspect(other));
    auto error = stun(0x113);
    attribute(error, 9, { std::byte { 0 }, std::byte { 0 }, std::byte { 4 }, std::byte { 1 } });
    CHECK(filter.inspect(error));
    error[27] = std::byte { 3 };
    CHECK(!filter.inspect(error));
    auto data = stun(0x17);
    attribute(data, 0x12, { std::byte { 0 }, std::byte { 1 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 } });
    CHECK(!filter.inspect(data));
    attribute(data, 0x13, Bytes(23));
    CHECK(filter.inspect(data));
    filter.set_channel(0x4001);
    Bytes channel(27, std::byte { 9 });
    set16(channel, 0, 0x4001);
    set16(channel, 2, 23);
    CHECK(filter.inspect(channel) == 27);
    channel.push_back(std::byte { 0xa5 });
    CHECK(filter.inspect(channel) == 27);
    channel.push_back(std::byte { 0 });
    CHECK(!filter.inspect(channel));
    channel.resize(27);
    set16(channel, 2, 24);
    CHECK(!filter.inspect(channel));
    set16(channel, 2, 23);
    set16(channel, 0, 0x4002);
    CHECK(!filter.inspect(channel));
    set16(channel, 0, 0x543a);
    CHECK(!filter.inspect(channel));
    CHECK(!filter.inspect(Bytes(4097)));
    Bytes excessive(1205, std::byte { 9 });
    set16(excessive, 0, 0x4001);
    set16(excessive, 2, 1201);
    bool over_cap = false;
    CHECK(!filter.inspect(excessive, &over_cap) && over_cap);
    excessive.pop_back();
    CHECK(!filter.inspect(excessive, &over_cap) && !over_cap);
    CHECK(!filter.inspect(Bytes(3)));
    auto binding=stun(1,19);
    auto bound=stun(0x101,19);
    attribute(bound,0x20,{std::byte{0},std::byte{1},std::byte{0},std::byte{1},std::byte{127},std::byte{0},std::byte{0},std::byte{1}});
    CHECK(!filter.inspect(bound)); // No outstanding Binding transaction.
    filter.observe_request(binding);
    CHECK(filter.inspect(bound)); // Liveness only; never TURN authorization.
    CHECK(!filter.inspect(stun(0x101,19))); // Address attribute required.
    auto forged=bound;forged[8]^=std::byte{1};CHECK(!filter.inspect(forged));
    forged=bound;set16(forged,0,0x103);CHECK(!filter.inspect(forged));
    for (unsigned i = 20; i < 29; ++i)
        filter.observe_request(stun(3, i));
    CHECK(!filter.inspect(success));
}
void policy()
{
    asio::ip::address address;
    for (auto text : { "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "relay.okcdn.ru", "203.0.113.2junk" })
        CHECK(!net::parse_address(text, address, true));
    CHECK(net::parse_address("203.0.113.2", address, true));
    CHECK(!net::parse_address("203.0.113.2", address, false));
    CHECK(net::parse_address("127.0.0.1", address, false));
    CHECK(net::parse_address("0.0.0.0", address, true, true));
    CHECK(!net::parse_address("0.0.0.0", address, false, true));
    runtime::Config cfg;
    cfg.external_network = true;
    cfg.local_bind_port = 31001;
    cfg.wg_peer_port = 31002;
    cfg.server_media_port = 56000;
    provision::RelayCredentials credentials { "fake-user", "fake-password", { { "203.0.113.2", 3478, provision::ControlTransport::udp } } };
    CHECK(runtime::adopt_credentials(cfg, credentials) == runtime::AdoptionError::none);
    CHECK(cfg.turn_host == "203.0.113.2");
    credentials.endpoints.push_back({ "198.51.100.3", 3479, provision::ControlTransport::udp });
    auto indexed_cfg = cfg;
    indexed_cfg.relay_endpoint_index = 1;
    CHECK(runtime::adopt_credentials(indexed_cfg, credentials) == runtime::AdoptionError::none);
    CHECK(indexed_cfg.turn_host == "198.51.100.3" && indexed_cfg.turn_port == 3479);
    credentials.endpoints.pop_back();
    credentials.endpoints[0].host = "relay.okcdn.ru";
    CHECK(runtime::adopt_credentials(cfg, credentials) == runtime::AdoptionError::relay_dns_not_enabled);
    CHECK(cfg.turn_host == "203.0.113.2");
    credentials.endpoints[0].transport = provision::ControlTransport::tls;
    CHECK(runtime::adopt_credentials(cfg, credentials) == runtime::AdoptionError::unsupported_transport);
    // Actual config parser accepts external numeric addressing without making a socket.
    std::string pattern = "/tmp/wgtw-external-config-XXXXXX";
    int fd = ::mkstemp(pattern.data());
    CHECK(fd >= 0);
    std::string text = "cert_pem_path=unopened\nkey_pem_path=unopened\npeer_fingerprint=" + std::string(64, 'a') + "\nlocal_bind_port=31001\nwg_peer_port=31002\nturn_host=198.51.100.2\nturn_port=3478\nturn_username=fake\nturn_password=fake\nserver_media_address=203.0.113.2\nserver_media_port=56000\nnetwork_mode=external\nroute_handshake=on\n";
    CHECK(::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
    CHECK(::close(fd) == 0);
    auto parsed = runtime::parse_config_file(pattern, runtime::Role::client);
    std::filesystem::remove(pattern);
    CHECK(parsed.error == runtime::ParseError::ok && parsed.config.external_network &&
          parsed.config.route_handshake);
}
void probe_feedback()
{
    using Tracker = wgtw::session::ProbeTracker;
    const auto start = Tracker::Clock::now();
    Tracker tracker;
    CHECK(tracker.issue(7, start));
    CHECK(!tracker.issue(8, start + std::chrono::seconds(5)));
    CHECK(!tracker.accept(8, start + std::chrono::seconds(6)));
    CHECK(tracker.outstanding());
    CHECK(tracker.accept(7, start + std::chrono::seconds(7)).has_value());
    CHECK(!tracker.outstanding());
    CHECK(tracker.issue(9, start + std::chrono::seconds(8)));
    CHECK(tracker.expire(start + std::chrono::seconds(24), std::chrono::seconds(15)));
    CHECK(!tracker.accept(9, start + std::chrono::seconds(25)).has_value());
    CHECK(tracker.issue(10, start + std::chrono::seconds(26)));
    CHECK(!tracker.expire(start + std::chrono::seconds(27), std::chrono::seconds(15)));
    CHECK(tracker.accept(10, start + std::chrono::seconds(28)).has_value());
}
std::string route_config(const std::string& host)
{
    return "cert_pem_path=/tmp/missing-cert\nkey_pem_path=/tmp/missing-key\npeer_fingerprint=" +
        std::string(64, 'a') +
        "\nlocal_bind_port=31001\nwg_peer_port=31002\nturn_host=" + host +
        "\nturn_port=3478\nturn_username=fake\nturn_password=fake\nserver_media_address=203.0.113.2\n"
        "server_media_port=56000\nnetwork_mode=external\nroute_handshake=on\n";
}
void route_handshake(const std::filesystem::path& test_executable)
{
    for (const auto& host : {"198.51.100.10", "198.51.100.11"}) {
        std::string pattern = "/tmp/wgtw-route-handshake-XXXXXX";
        const auto fd = ::mkstemp(pattern.data());
        CHECK(fd >= 0);
        const auto config = route_config(host);
        CHECK(::fchmod(fd, 0600) == 0);
        CHECK(::write(fd, config.data(), config.size()) == static_cast<ssize_t>(config.size()));
        CHECK(::close(fd) == 0);
        int input[2], output[2];
        CHECK(::pipe(input) == 0 && ::pipe(output) == 0);
        const auto runtime = test_executable.parent_path() / "wgtw_runtime";
        const auto pid = ::fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            ::dup2(input[0], STDIN_FILENO);
            ::dup2(output[1], STDOUT_FILENO);
            ::close(input[0]); ::close(input[1]); ::close(output[0]); ::close(output[1]);
            ::execl(runtime.c_str(), runtime.c_str(), "client", "--config", pattern.c_str(), nullptr);
            _exit(127);
        }
        ::close(input[0]); ::close(output[1]);
        std::string line;
        pollfd ready{output[0], POLLIN, 0};
        CHECK(::poll(&ready, 1, 2000) == 1);
        char byte = 0;
        while (line.find('\n') == line.npos) {
            CHECK(::read(output[0], &byte, 1) == 1);
            line.push_back(byte);
            CHECK(line.size() < 256);
        }
        CHECK(line == "turn_control " + std::string(host) + "\n");
        ready = {output[0], POLLIN, 0};
        CHECK(::poll(&ready, 1, 100) == 0);
        CHECK(::write(input[1], "route_ready\n", 12) == 12);
        CHECK(::poll(&ready, 1, 2000) >= 0);
        ::close(input[1]); ::close(output[0]);
        CHECK(::kill(pid, SIGTERM) == 0);
        int status = 0;
        CHECK(::waitpid(pid, &status, 0) == pid && (WIFEXITED(status) || WIFSIGNALED(status)));
        CHECK(::unlink(pattern.c_str()) == 0);
    }
}
struct Pair {
    test::Identity client_id = test::generate_identity(), server_id = test::generate_identity();
    std::unique_ptr<media::MediaSession> client, server;
    Pair(unsigned port = 12345)
    {
        media::Config c;
        c.role = media::Role::client;
        c.peer_fingerprint = server_id.fingerprint;
        media::Config s;
        s.role = media::Role::server;
        s.peer_fingerprint = client_id.fingerprint;
        std::swap(s.outbound_ssrc, s.inbound_ssrc);
        s.require_cookie = true;
        s.cookie_peer = { 127, 0, 0, 1, static_cast<std::uint8_t>(port >> 8), static_cast<std::uint8_t>(port & 255) };
        client = std::make_unique<media::MediaSession>(c, client_id.cert.get(), client_id.key.get());
        server = std::make_unique<media::MediaSession>(s, server_id.cert.get(), server_id.key.get());
        CHECK(client->start() && server->start());
    }
    Bytes challenge()
    {
        auto initial = client->retrieve_outgoing();
        CHECK(initial);
        CHECK(server->supply_incoming(*initial) == media::SupplyResult::ok);
        CHECK(server->advance());
        auto response = server->retrieve_outgoing();
        CHECK(response && response->size() >= 60 && response->size() < 256);
        CHECK((*response)[13] == std::byte { 3 });
        CHECK(server->cookies_issued() >= 1 && server->cookies_verified() == 0);
        CHECK(!server->retrieve_outgoing());
        return *response;
    }
};
void cookie()
{
    Pair pair;
    auto challenge = pair.challenge();
    CHECK(pair.client->supply_incoming(challenge) == media::SupplyResult::ok);
    CHECK(pair.client->advance());
    for (unsigned i = 0; i < 100 && (!pair.client->is_ready() || !pair.server->is_ready()); ++i) {
        while (auto p = pair.client->retrieve_outgoing()) {
            CHECK(pair.server->supply_incoming(*p) == media::SupplyResult::ok);
            CHECK(pair.server->advance());
        }
        while (auto p = pair.server->retrieve_outgoing()) {
            CHECK(pair.client->supply_incoming(*p) == media::SupplyResult::ok);
            CHECK(pair.client->advance());
        }
    }
    CHECK(pair.client->is_ready() && pair.server->is_ready());
    CHECK(pair.server->cookies_verified() >= 1);
    Bytes plain { std::byte { 1 }, std::byte { 2 } };
    auto packet = pair.client->protect(plain);
    CHECK(packet);
    CHECK(pair.server->unprotect(*packet) == plain);
    auto bad = Bytes(25, std::byte { 0 });
    bad[0] = std::byte { 22 };
    CHECK(pair.server->supply_incoming(bad) == media::SupplyResult::dropped);
    CHECK(pair.server->is_ready());
    Pair invalid;
    auto tampered = invalid.challenge();
    tampered[28] ^= std::byte { 1 };
    CHECK(invalid.client->supply_incoming(tampered) == media::SupplyResult::ok);
    CHECK(invalid.client->advance());
    auto retry = invalid.client->retrieve_outgoing();
    CHECK(retry);
    invalid.server->supply_incoming(*retry);
    invalid.server->advance();
    CHECK(!invalid.server->is_ready() && invalid.server->cookies_verified() == 0 && invalid.server->cookies_rejected() >= 1);
    Pair other(54321);
    other.challenge();
    other.server->supply_incoming(*retry);
    other.server->advance();
    CHECK(other.server->cookies_verified() == 0 && other.server->cookies_rejected() >= 1 && !other.server->is_ready());
}
void records()
{
    Bytes record(14, std::byte { 0 });
    record[0] = std::byte { 22 };
    record[1] = std::byte { 0xfe };
    record[2] = std::byte { 0xfd };
    record[12] = std::byte { 1 };
    CHECK(media::valid_dtls_datagram(record));
    auto bad = record;
    bad.push_back(std::byte { 0 });
    CHECK(!media::valid_dtls_datagram(bad));
    bad = record;
    bad[1] = std::byte { 3 };
    CHECK(!media::valid_dtls_datagram(bad));
    bad = record;
    bad[12] = std::byte { 2 };
    CHECK(!media::valid_dtls_datagram(bad));
    Bytes many;
    for (int i = 0; i < 16; ++i)
        many.insert(many.end(), record.begin(), record.end());
    CHECK(media::valid_dtls_datagram(many));
    many.insert(many.end(), record.begin(), record.end());
    CHECK(!media::valid_dtls_datagram(many));
    CHECK(!media::valid_dtls_datagram({}));
}
}
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && (std::string_view(argv[1]) == "parse-client" || std::string_view(argv[1]) == "parse-server")) {
            const auto role = std::string_view(argv[1]) == "parse-client" ? runtime::Role::client : runtime::Role::server;
            auto result = runtime::parse_config_file(argv[2], role);
            CHECK(result.error == runtime::ParseError::ok && result.config.external_network);
            std::cout << "PASS protected external config\n";
            return 0;
        }
        CHECK(argc == 2);
        std::string mode = argv[1];
        if (mode == "policy")
            policy();
        else if (mode == "probe")
            probe_feedback();
        else if (mode == "route_handshake")
            route_handshake(std::filesystem::absolute(argv[0]));
        else if (mode == "ingress")
            ingress();
        else if (mode == "cookie")
            cookie();
        else if (mode == "records")
            records();
        else
            CHECK(false);
        std::cout << "PASS external " << mode << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
