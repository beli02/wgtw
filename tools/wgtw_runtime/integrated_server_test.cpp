// Focused coverage for the integrated WG plane on the shared scheduler core
// (server and client roles): exactly-once lane delivery, activation gating,
// expiry, bounded shutdown and uplink forwarding. Blocked-suffix retention and
// charged-once credit remain pinned by mux_paced_test on the same
// implementation.
#include "integrated_server.hpp"

#include <asio/io_context.hpp>
#include <asio/ip/udp.hpp>
#include <nlohmann/json.hpp>

#include <array>
#include <cstring>
#include <cmath>
#include <iostream>
#include <functional>
#include <limits>
#include <thread>
#include <vector>

namespace {

#define CHECK(x) do { if(!(x)) throw std::runtime_error("line "+std::to_string(__LINE__)+": " #x); } while(false)

struct FakeInlet final : wgtw::session::ApplicationInlet {
    std::vector<std::vector<std::byte>> received;
    std::size_t accept_limit = std::numeric_limits<std::size_t>::max();
    std::function<void()> on_accept;
    bool can_deliver_application() const override { return received.size() < accept_limit; }
    bool deliver_application(std::span<const std::byte> packet) override {
        if (received.size() >= accept_limit)
            return false;
        received.emplace_back(packet.begin(), packet.end());
        if (on_accept)
            on_accept();
        return true;
    }
};

struct Plane {
    asio::io_context io;
    asio::ip::udp::socket peer{io, {asio::ip::address_v4::loopback(), 0}};
    IntegratedPlane server;
    FakeInlet lane0, lane1;

    static unsigned short listen_port() { return 39451; }
    static unsigned short lane_port(int index) { return 39453 + index; }

    explicit Plane(const wgtw_mux::Settings& settings = wgtw_mux::deployment_profile())
        : server(io, listen_port(), peer.local_endpoint().port(), settings) {
        server.add_lane(lane_port(0));
        server.add_lane(lane_port(1));
        server.set_lane_target(lane_port(0), &lane0);
        server.set_lane_target(lane_port(1), &lane1);
        server.start();
        peer.non_blocking(true);
    }

    ~Plane() {
        server.stop();
        io.poll();
    }

    void run_for(int milliseconds) {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (std::chrono::steady_clock::now() < until) {
            io.poll();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    void offer(unsigned first, unsigned count, std::size_t size = 64) {
        std::vector<char> data(size);
        for (unsigned n = first; n < first + count; ++n) {
            std::memset(data.data(), static_cast<char>(n), data.size());
            peer.send_to(asio::buffer(data), asio::ip::udp::endpoint(
                asio::ip::address_v4::loopback(), listen_port()));
        }
    }
};

void blocked_suffix_retains_owned_packets()
{
    Plane plane;
    plane.lane0.accept_limit = 1;
    auto& core = plane.server.core();
    for (unsigned value : {11u, 12u, 13u}) {
        std::array<char, 64> packet;
        packet.fill(static_cast<char>(value));
        core.accept_paced(packet.data(), packet.size());
        packet.fill('x');
    }
    plane.server.set_lane_active(Plane::lane_port(0), true);
    // The production drain is bounded by its 500 µs turn budget: on a loaded
    // or instrumented host the activation drain may legitimately yield before
    // the first handoff, keeping all three packets owned (uncharged, no
    // drops) and arming its continuation timer. Exactly-once delivery and the
    // accounting must hold on the real event loop, not necessarily inside the
    // synchronous call — the sanitizer runs exercise the yielded path.
    plane.run_for(20);
    CHECK(plane.lane0.received.size() == 1);
    CHECK(core.pending_size_ == 2 && core.lanes_[0].sent == 1);
    CHECK(std::abs(core.lanes_[0].tokens - (core.burst_bytes() - 94.0)) < 0.000001);
    CHECK(core.drops_[std::size_t(wgtw_mux::Drop::send)].second == 0);
    CHECK(core.pending_[core.pending_head_].data[0] == 12);
    plane.run_for(3);
    CHECK(plane.lane0.received.size() == 1 && core.pending_size_ == 2);
    plane.lane0.accept_limit = 3;
    plane.run_for(20);
    CHECK(core.pending_size_ == 0 && core.lanes_[0].sent == 3);
    for (std::size_t index = 0; index < 3; ++index)
        for (auto value : plane.lane0.received[index])
            CHECK(value == std::byte(11 + index));
    std::cout << "ok: integrated blocked suffix retains owned bytes; prefix delivered once\n";
}

void actual_controller_rejects_unready_handoff()
{
    asio::io_context io;
    wgtw::session::Config config;
    config.role=wgtw::session::Role::server;
    config.integrated_application=true;
    wgtw::session::SessionController lane(io,config);
    const std::array<std::byte,64> packet{};
    CHECK(!lane.can_deliver_application() && !lane.deliver_application(packet));
    CHECK(lane.counters().app_received_from_peer==0);
    CHECK(lane.local_counters().received==0);
    lane.stop();
    CHECK(!lane.deliver_application(packet));
    CHECK(lane.counters().app_received_from_peer==0);
    std::cout << "ok: real integrated controller rejects unready/closed handoffs without charging them\n";
}

void client_controller_rejects_unready_handoff()
{
    // The client lane must behave symmetrically before its TURN allocation is
    // ready: no handoff acceptance, no charged counters, clean failure.
    asio::io_context io;
    wgtw::session::Config config;
    config.role=wgtw::session::Role::client;
    config.integrated_application=true;
    wgtw::session::SessionController lane(io,config);
    const std::array<std::byte,64> packet{};
    CHECK(!lane.can_deliver_application() && !lane.deliver_application(packet));
    CHECK(lane.counters().app_received_from_peer==0);
    CHECK(lane.local_counters().received==0);
    lane.stop();
    CHECK(!lane.deliver_application(packet));
    CHECK(lane.counters().app_received_from_peer==0);
    std::cout << "ok: real integrated client lane rejects unready/closed handoffs without charging them\n";
}

void unpaced_plane_delivers_immediately()
{
    // The client plane's default profile is the standalone client mux's
    // unpaced settings: delivery happens without pacing delays and the FIFO
    // stays empty.
    Plane plane{wgtw_mux::Settings{}};
    CHECK(plane.server.core().rate_bytes() == 0);
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.offer(0, 4);
    plane.run_for(3);
    CHECK(plane.lane0.received.size() == 4);
    CHECK(plane.lane1.received.empty());
    CHECK(plane.server.core().pending_size_ == 0);
    for (const auto& packet : plane.lane0.received)
        CHECK(packet.size() == 64);
    std::cout << "ok: unpaced integrated client profile delivers immediately without a FIFO\n";
}

void batching_path_exercised()
{
    // Receive-path identity of the built integrated socket-I/O layer. Eight
    // datagrams queued before the event loop runs must be observed through
    // one readiness; under the Linux mmsg definitions one receive call
    // carries the whole batch, while non-batching builds always see batches
    // of exactly one. This demonstrates the ON integrated binary actually
    // uses recvmmsg/sendmmsg — the CMake option alone would not.
    Plane plane{wgtw_mux::Settings{}};
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.offer(0, 8);
    plane.run_for(3);
    CHECK(plane.lane0.received.size() == 8);
    const auto status = plane.server.status_json();
    const auto decoded = nlohmann::json::parse(status.substr(11));
    const auto& io = decoded.at("io");
#if defined(WGTW_MUX_USE_MMSG)
    CHECK(io.at("max_receive_batch") == 8);
    CHECK(io.at("receive_calls") < 8);
    std::cout << "ok: integrated plane exercised the Linux mmsg batching path (batch of 8 in "
              << io.at("receive_calls") << " calls)\n";
#else
    CHECK(io.at("max_receive_batch") == 1);
    CHECK(io.at("receive_calls") >= 8);
    std::cout << "ok: integrated plane receive path is one-message per call (non-mmsg build)\n";
#endif
}

void unpaced_busy_lane_leaves_healthy_peer_eligible()
{
    Plane plane{wgtw_mux::Settings{}};
    plane.lane0.accept_limit=0;
    plane.server.set_lane_active(Plane::lane_port(0),true);
    plane.server.set_lane_active(Plane::lane_port(1),true);
    plane.offer(20,4);
    plane.run_for(10);
    CHECK(plane.lane0.received.empty() && plane.lane1.received.size()==4);
    CHECK(plane.server.core().lanes_[0].scheduler_bytes==plane.server.core().burst_bytes());
    std::cout << "ok: unpaced handoffs skip busy lanes without spending their byte budget\n";
}

void busy_lane_does_not_block_healthy_peer()
{
    Plane plane;
    plane.lane0.accept_limit=0;
    plane.server.set_lane_active(Plane::lane_port(0),true);
    plane.server.set_lane_active(Plane::lane_port(1),true);
    plane.offer(70,3);
    plane.run_for(20);
    CHECK(plane.lane0.received.empty() && plane.lane1.received.size()==3);
    CHECK(plane.server.core().lanes_[0].sent==0 && plane.server.core().lanes_[1].sent==3);
    CHECK(plane.server.core().pending_size_==0);
    std::cout << "ok: busy integrated lane leaves healthy peer eligible without charging blocked work\n";
}

void expiry_rechecked_between_handoffs()
{
    Plane plane;
    auto& core = plane.server.core();
    std::array<char, 64> packet{};
    core.accept_paced(packet.data(), packet.size());
    core.accept_paced(packet.data(), packet.size());
    plane.lane0.on_accept = [&] {
        core.pending_[(core.pending_head_ + 1) % core.pending_.size()].expires =
            std::chrono::steady_clock::now() - std::chrono::microseconds(1);
    };
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.run_for(3);
    CHECK(plane.lane0.received.size() == 1 && core.pending_size_ == 0);
    CHECK(core.lanes_[0].sent == 1);
    CHECK(core.drops_[std::size_t(wgtw_mux::Drop::expired)].second == 1);
    std::cout << "ok: integrated suffix expiry rechecked before each handoff\n";
}

void activation_callback_cannot_reenter_drain()
{
    Plane plane;
    auto& core = plane.server.core();
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.lane0.on_accept = [&] {
        plane.server.set_lane_active(Plane::lane_port(0), false);
        plane.server.set_lane_active(Plane::lane_port(1), true);
    };
    std::array<char, 64> packet{};
    core.accept_paced(packet.data(), packet.size());
    core.accept_paced(packet.data(), packet.size());
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.run_for(3);
    CHECK(plane.lane0.received.size() == 1 && plane.lane1.received.size() == 1);
    CHECK(core.pending_size_ == 0);
    std::cout << "ok: callback lane deactivation re-targets suffix without nested drain\n";
}

void charged_once_and_gated()
{
    Plane plane;
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.offer(0, 4);
    plane.run_for(400);
    // The deployment profile paces: all four packets arrive, each exactly once,
    // on the single active lane, and the FIFO drains completely.
    CHECK(plane.lane0.received.size() == 4);
    CHECK(plane.lane1.received.empty());
    CHECK(plane.server.core().pending_size_ == 0);
    for (const auto& packet : plane.lane0.received)
        CHECK(packet.size() == 64);
    // Activating the second lane admits it to the rotation.
    plane.server.set_lane_active(Plane::lane_port(1), true);
    plane.offer(10, 2);
    plane.run_for(400);
    CHECK(plane.lane1.received.size() >= 1);
    CHECK(plane.server.core().pending_size_ == 0);
    std::cout << "ok: integrated delivery charged once, activation-gated, bytes exact\n";
}

void source_and_size_rejection()
{
    Plane plane;
    plane.server.set_lane_active(Plane::lane_port(0), true);
    asio::ip::udp::socket other{plane.io,{asio::ip::address_v4::loopback(),0}};
    const asio::ip::udp::endpoint destination{asio::ip::address_v4::loopback(),Plane::listen_port()};
    const std::array<char, 1179> bytes{};
    other.send_to(asio::buffer(bytes.data(),64),destination);
    plane.peer.send_to(asio::buffer(bytes.data(),0),destination);
    plane.peer.send_to(asio::buffer(bytes),destination);
    plane.run_for(10);
    CHECK(plane.lane0.received.empty());
    CHECK(plane.server.core().drops_[std::size_t(wgtw_mux::Drop::source)].second==1);
    CHECK(plane.server.core().drops_[std::size_t(wgtw_mux::Drop::size)].second==2);
    std::cout << "ok: integrated ingress rejects unknown WG source and invalid sizes\n";
}

void expiry_is_bounded()
{
    Plane plane;
    plane.server.set_lane_active(Plane::lane_port(0), true);
    // Bulk beyond one pacing burst: some deliver, the rest must expire inside
    // their residence window instead of accumulating.
    plane.offer(20, 60, 1178);
    plane.run_for(700);
    CHECK(plane.lane0.received.size() < 60);
    CHECK(plane.server.core().pending_size_ == 0);
    CHECK(plane.server.core().drops_[std::size_t(wgtw_mux::Drop::expired)].second >= 1);
    std::cout << "ok: integrated pending work expires without unbounded accumulation\n";
}

void shutdown_is_bounded()
{
    Plane plane;
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.offer(30, 60, 1178);
    plane.run_for(15);
    plane.server.stop();
    CHECK(plane.server.drained());
    plane.run_for(150);
    CHECK(plane.server.core().pending_size_ == 0);
    CHECK(plane.lane0.received.size() < 60);
    std::cout << "ok: integrated stop discards retained work immediately and stays drained\n";
}

void uplink_forwarding()
{
    Plane plane;
    plane.server.set_lane_active(Plane::lane_port(0), true);
    const std::array<std::byte, 32> payload{};
    CHECK(plane.server.submit_to_peer(Plane::lane_port(0),
        std::span<const std::byte>(payload)));
    // The datagram arrives at the WireGuard-side socket from the stable
    // WG-facing endpoint.
    std::array<char, 64> buffer {};
    asio::ip::udp::endpoint sender;
    asio::error_code error;
    std::size_t size = 0;
    for (int attempt = 0; attempt < 50 && !size; ++attempt) {
        size = plane.peer.receive_from(asio::buffer(buffer), sender, 0, error);
        if (!size)
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    CHECK(!error && size == payload.size());
    CHECK(sender == asio::ip::udp::endpoint(asio::ip::address_v4::loopback(), Plane::listen_port()));
    CHECK(plane.server.core().lanes_[0].received == 1);
    // Inactive or unknown lanes cannot push traffic.
    CHECK(!plane.server.submit_to_peer(Plane::lane_port(1),
        std::span<const std::byte>(payload)));
    CHECK(!plane.server.submit_to_peer(12345, std::span<const std::byte>(payload)));
    std::cout << "ok: integrated uplink forwards from the stable WG endpoint; inactive lanes refused\n";
}

void registration_and_status_bounds()
{
    Plane plane;
    bool duplicate=false;
    try { plane.server.add_lane(Plane::lane_port(0)); }
    catch (const std::invalid_argument&) { duplicate=true; }
    CHECK(duplicate);
    plane.server.set_lane_active(Plane::lane_port(0), true);
    plane.server.core().lanes_[0].sent=1;
    plane.server.core().lanes_[0].received=2;
    const auto status=plane.server.status_json();
    CHECK(status.starts_with("mux_status {") && status.size() <= 4006);
    const auto decoded=nlohmann::json::parse(status.substr(11));
    CHECK(decoded.at("active").at(0)==Plane::lane_port(0));
    CHECK(decoded.at("lanes").at(std::to_string(Plane::lane_port(0))).at(0)==1);
    CHECK(decoded.at("lanes").at(std::to_string(Plane::lane_port(0))).at(1)==2);
    CHECK(decoded.contains("observed") && decoded.contains("scheduler"));
    for(unsigned index=2;index<wgtw_mux_max_lanes;++index)
        plane.server.add_lane(40500+index);
    bool over_limit=false;
    try { plane.server.add_lane(40600); }
    catch(const std::invalid_argument&) { over_limit=true; }
    CHECK(over_limit);
    for(auto& lane:plane.server.core().lanes_)
        lane.sent=lane.received=std::numeric_limits<std::uint64_t>::max();
    const auto bounded=plane.server.status_json();
    CHECK(bounded.size() <= 4006);
    const auto overflow=nlohmann::json::parse(bounded.substr(11));
    CHECK(overflow.at("truncated")==true);
    std::cout << "ok: duplicate lane registration rejected; status record bounded\n";
}
}

int main() {
    try {
        blocked_suffix_retains_owned_packets();
        actual_controller_rejects_unready_handoff();
        client_controller_rejects_unready_handoff();
        unpaced_plane_delivers_immediately();
        batching_path_exercised();
        unpaced_busy_lane_leaves_healthy_peer_eligible();
        busy_lane_does_not_block_healthy_peer();
        expiry_rechecked_between_handoffs();
        activation_callback_cannot_reenter_drain();
        charged_once_and_gated();
        source_and_size_rejection();
        expiry_is_bounded();
        shutdown_is_bounded();
        uplink_forwarding();
        registration_and_status_bounds();
        std::cout << "PASS: integrated plane exactly-once delivery, gating, expiry, bounded stop, uplink, registration\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "integrated_server_test: " << error.what() << '\n';
        return 1;
    }
}
