#include "udp/udp_bridge.hpp"
#include "rtp/rtp_header.hpp"

#include <asio.hpp>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
std::atomic<int> g_failures{0};

void check(bool cond, const char* desc)
{
    if (cond) {
        std::cout << "ok   " << desc << "\n";
    } else {
        ++g_failures;
        std::cerr << "FAIL " << desc << "\n";
    }
}

// Blocking-receive-with-deadline emulated on a non-blocking test socket. Test
// sockets are owned by the test thread only and are never run through an
// io_context loop.
bool receive_dgram(
    asio::ip::udp::socket& sock,
    std::vector<std::byte>& buf,
    asio::ip::udp::endpoint& sender,
    std::chrono::milliseconds timeout
)
{
    asio::error_code ec;
    sock.non_blocking(true, ec);
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        buf.assign(65536, std::byte{});
        std::size_t n = sock.receive_from(asio::buffer(buf), sender, 0, ec);
        if (!ec) {
            buf.resize(n);
            return true;
        }
        if (ec != asio::error::would_block && ec != asio::error::try_again) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

// Expects no datagram within the timeout. Any datagram arriving fails the check.
void expect_no_dgram(
    asio::ip::udp::socket& sock,
    std::chrono::milliseconds timeout
)
{
    std::vector<std::byte> buf(65536);
    asio::ip::udp::endpoint sender;
    asio::error_code ec;
    sock.non_blocking(true, ec);
    auto deadline = std::chrono::steady_clock::now() + timeout;
    bool arrived = false;
    while (std::chrono::steady_clock::now() < deadline && !arrived) {
        sock.receive_from(asio::buffer(buf), sender, 0, ec);
        if (!ec) {
            arrived = true;
        } else if (ec != asio::error::would_block && ec != asio::error::try_again) {
            arrived = true; // treat real socket error as a failure signal
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    check(!arrived, "no unexpected datagram arrived");
}

// Waits until the drop counter reaches expected, up to timeout.
bool wait_for_drops(
    const wgtw::udp::UdpBridge& bridge,
    std::size_t expected,
    std::chrono::milliseconds timeout
)
{
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (bridge.datagrams_dropped() >= expected) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return bridge.datagrams_dropped() >= expected;
}

asio::ip::udp::endpoint make_loopback_endpoint(std::uint16_t port)
{
    return asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), port);
}

// Posts a bridge lifecycle request to the loop's run() thread and waits for it
// to execute there. This serializes all socket lifecycle access on the IO thread
// and keeps the caller (test control thread) free of concurrent socket access.
void post_and_wait(asio::io_context& io, std::function<void()> fn)
{
    std::promise<void> p;
    auto fut = p.get_future();
    asio::post(io, [&] {
        fn();
        p.set_value();
    });
    fut.wait();
}

} // namespace

// Test seam: exposes the protected completion handlers so a test can drive
// existing completion/error logic deterministically without building a mock
// network framework.
class TestBridge : public wgtw::udp::UdpBridge {
public:
    using UdpBridge::UdpBridge;
    using UdpBridge::handle_receive;
    using UdpBridge::handle_send;

    void cancel_pending_for_test() {
        asio::error_code error;
        socket_.cancel(error);
        if (error) throw std::system_error(error);
    }

    bool socket_is_open_for_test() const { return socket_.is_open(); }
};

void test_constructor_validation()
{
    asio::io_context io;

    auto expect_throw = [&](auto&& fn, const char* desc) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        check(threw, desc);
    };

    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "0.0.0.0", 0, "127.0.0.1", 40002, "127.0.0.1", 40001); },
        "validation: wildcard listen address rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "::1", 40002, "127.0.0.1", 40001); },
        "validation: IPv6 local peer (::1) rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "::1", 40001); },
        "validation: IPv6 destination (::1) rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "10.0.0.1", 40002, "127.0.0.1", 40001); },
        "validation: non-loopback local peer address rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "10.0.0.1", 40001); },
        "validation: non-loopback destination address rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 0, "127.0.0.1", 40001); },
        "validation: zero local peer port rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 0); },
        "validation: zero destination port rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 40002); },
        "validation: local peer equals destination rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 40001, 12u); },
        "validation: cap below 13 rejected"
    );
    expect_throw(
        [&] { wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 40001, 65'508u); },
        "validation: cap above 65507 rejected"
    );

    bool ok = false;
    try {
        wgtw::udp::UdpBridge b(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 40001);
        wgtw::udp::UdpBridge b2(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 40001, 13u);
        wgtw::udp::UdpBridge b3(io, "127.0.0.1", 0, "127.0.0.1", 40002, "127.0.0.1", 40001, 65'507u);
        ok = true;
    } catch (...) {
        ok = false;
    }
    check(ok, "validation: valid endpoints and cap bounds accepted");
}

void test_terminal_bind_failure()
{
    asio::io_context io;
    asio::io_context test_io;

    asio::ip::udp::socket helper(test_io, asio::ip::udp::v4());
    helper.bind(make_loopback_endpoint(0));
    const auto occupied_port = helper.local_endpoint().port();

    wgtw::udp::UdpBridge bridge(io, "127.0.0.1", occupied_port, "127.0.0.1", 40002, "127.0.0.1", 40001);

    bool threw = false;
    try {
        bridge.start();
    } catch (const std::system_error&) {
        threw = true;
    } catch (const std::exception&) {
        threw = true;
    }
    check(threw, "terminal: start on an already-bound loopback port fails");
    check(
        bridge.state() == wgtw::udp::UdpBridge::State::error,
        "terminal: state is error after bind failure"
    );
}

void test_bound_address_loopback()
{
    asio::io_context io;
    asio::io_context test_io;

    asio::ip::udp::socket local_peer(test_io, asio::ip::udp::v4());
    local_peer.bind(make_loopback_endpoint(0));
    asio::ip::udp::socket transport(test_io, asio::ip::udp::v4());
    transport.bind(make_loopback_endpoint(0));

    wgtw::udp::UdpBridge bridge(
        io,
        "127.0.0.1", 0,
        "127.0.0.1", local_peer.local_endpoint().port(),
        "127.0.0.1", transport.local_endpoint().port()
    );
    // start() executes on the calling thread while the loop is quiescent.
    bridge.start();

    const auto bound = bridge.listen_endpoint();
    check(bound.address().is_loopback(), "loopback: bound address is loopback");
    check(bound.address().is_v4(), "loopback: bound address is IPv4");
    check(bound.port() != 0, "loopback: bound port assigned");
    check(bound.address().to_string() != "0.0.0.0", "loopback: not wildcard");
    check(
        bridge.state() == wgtw::udp::UdpBridge::State::running,
        "loopback: state running after start"
    );

    bridge.stop();
    check(bridge.state() == wgtw::udp::UdpBridge::State::stopped, "loopback: stopped after stop");
    io.run();
}

void test_shutdown_drains_queued_completions()
{
    // Single-threaded pump: no background run() thread. All socket operations
    // occur on this thread, matching the IO-thread ownership contract.
    asio::io_context io;
    asio::io_context test_io;

    asio::ip::udp::socket local_peer(test_io, asio::ip::udp::v4());
    local_peer.bind(make_loopback_endpoint(0));
    asio::ip::udp::socket transport(test_io, asio::ip::udp::v4());
    transport.bind(make_loopback_endpoint(0));

    wgtw::udp::UdpBridge bridge(
        io,
        "127.0.0.1", 0,
        "127.0.0.1", local_peer.local_endpoint().port(),
        "127.0.0.1", transport.local_endpoint().port()
    );
    bridge.start();
    const auto listen_endpoint = bridge.listen_endpoint();

    // Queue a local datagram so the receive handler arms a send.
    std::vector<std::byte> payload = {std::byte{0x77}};
    local_peer.send_to(asio::buffer(payload), listen_endpoint);

    // run_one processes the receive handler; the successful send completion is
    // now queued behind stop().
    io.run_one();

    const auto before_errors = bridge.receive_errors();
    bridge.stop();
    check(bridge.state() == wgtw::udp::UdpBridge::State::stopped, "shutdown: state stopped");

    // Bounded drain: a late send-completion success must not rearm a closed
    // socket. Work must drain within a small, bounded number of callbacks and
    // counters must stay stable.
    std::size_t callbacks = 0;
    for (; callbacks < 50 && io.poll_one(); ++callbacks) {}
    check(callbacks < 50, "shutdown: drained within bounded callbacks");
    check(callbacks >= 1, "shutdown: late completion was delivered");
    check(
        bridge.receive_errors() == before_errors,
        "shutdown: no new receive errors after stop"
    );
    check(
        bridge.datagrams_dropped() == 0,
        "shutdown: no drops synthesized during drain"
    );
}

void test_round_trip_exact_bytes()
{
    asio::io_context io;
    asio::io_context test_io;
    auto work = asio::make_work_guard(io);
    std::thread runner([&io] { io.run(); });

    asio::ip::udp::socket local_peer(test_io, asio::ip::udp::v4());
    local_peer.bind(make_loopback_endpoint(0));
    const auto peer_port = local_peer.local_endpoint().port();

    asio::ip::udp::socket transport(test_io, asio::ip::udp::v4());
    transport.bind(make_loopback_endpoint(0));
    const auto transport_port = transport.local_endpoint().port();

    wgtw::udp::UdpBridge bridge(
        io,
        "127.0.0.1", 0,
        "127.0.0.1", peer_port,
        "127.0.0.1", transport_port
    );
    post_and_wait(io, [&bridge] { bridge.start(); });

    const auto listen_endpoint = bridge.listen_endpoint();
    check(listen_endpoint.address().to_string() == "127.0.0.1", "round trip: listen endpoint is loopback");

    std::vector<std::byte> payload = {
        std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
        std::byte{0x05}, std::byte{0x06}, std::byte{0x07}, std::byte{0x08},
        std::byte{0x09}, std::byte{0x0a}};
    local_peer.send_to(asio::buffer(payload), listen_endpoint);

    std::vector<std::byte> framed(65536);
    asio::ip::udp::endpoint sender;
    check(
        receive_dgram(transport, framed, sender, std::chrono::seconds(3)),
        "round trip: transport received framed datagram"
    );
    check(sender == listen_endpoint, "round trip: framed datagram from bridge listen endpoint");
    check(framed.size() == 12 + payload.size(), "round trip: framed size is header + payload");
    check(framed[0] == std::byte{0x80}, "round trip: RTP version/padding byte");
    check(
        std::equal(framed.begin() + 12, framed.end(), payload.begin()),
        "round trip: payload bytes identical"
    );

    transport.send_to(asio::buffer(framed), listen_endpoint);

    std::vector<std::byte> outbound(65536);
    asio::ip::udp::endpoint reply_sender;
    check(
        receive_dgram(local_peer, outbound, reply_sender, std::chrono::seconds(3)),
        "round trip: local peer received reply"
    );
    check(reply_sender == listen_endpoint, "round trip: reply from bridge listen endpoint");
    check(outbound == payload, "round trip: recovered payload identical to original");

    post_and_wait(io, [&bridge] { bridge.stop(); });
    work.reset();
    runner.join();
}

bool bound_address_is(const asio::ip::udp::endpoint& ep, const char* addr)
{
    return ep.address().to_string() == addr;
}

void test_peer_theft_before_and_after()
{
    asio::io_context io;
    asio::io_context test_io;
    auto work = asio::make_work_guard(io);
    std::thread runner([&io] { io.run(); });

    asio::ip::udp::socket local_peer(test_io, asio::ip::udp::v4());
    local_peer.bind(make_loopback_endpoint(0));
    const auto peer_port = local_peer.local_endpoint().port();

    asio::ip::udp::socket transport(test_io, asio::ip::udp::v4());
    transport.bind(make_loopback_endpoint(0));
    const auto transport_port = transport.local_endpoint().port();

    asio::ip::udp::socket evil(test_io, asio::ip::udp::v4());
    evil.bind(make_loopback_endpoint(0));
    const auto evil_endpoint = evil.local_endpoint();

    wgtw::udp::UdpBridge bridge(
        io,
        "127.0.0.1", 0,
        "127.0.0.1", peer_port,
        "127.0.0.1", transport_port
    );
    post_and_wait(io, [&bridge] { bridge.start(); });

    const auto listen_endpoint = bridge.listen_endpoint();
    const auto expected_peer = make_loopback_endpoint(peer_port);
    check(
        bridge.local_peer_endpoint() == expected_peer,
        "theft: local peer endpoint is the configured one"
    );
    check(listen_endpoint != evil_endpoint, "theft: competitor is not the listen endpoint");

    // Before legitimate traffic: evil sender is dropped.
    std::vector<std::byte> evil_dgram = {std::byte{0x11}, std::byte{0x12},
                                         std::byte{0x13}, std::byte{0x14}};
    evil.send_to(asio::buffer(evil_dgram), listen_endpoint);
    check(
        wait_for_drops(bridge, 1, std::chrono::seconds(2)),
        "theft: evil datagram dropped before traffic"
    );
    expect_no_dgram(transport, std::chrono::milliseconds(300));
    expect_no_dgram(local_peer, std::chrono::milliseconds(300));

    // Legitimate round trip.
    std::vector<std::byte> payload = {std::byte{0x21}, std::byte{0x22},
                                      std::byte{0x23}};
    local_peer.send_to(asio::buffer(payload), listen_endpoint);
    std::vector<std::byte> framed(65536);
    asio::ip::udp::endpoint sender;
    check(
        receive_dgram(transport, framed, sender, std::chrono::seconds(3)),
        "theft: transport receives legitimate traffic"
    );
    transport.send_to(asio::buffer(framed), listen_endpoint);
    std::vector<std::byte> reply(65536);
    asio::ip::udp::endpoint reply_sender;
    check(
        receive_dgram(local_peer, reply, reply_sender, std::chrono::seconds(3)),
        "theft: local peer receives reply"
    );
    check(reply == payload, "theft: reply payload intact");

    // After legitimate traffic: evil still cannot replace the peer or cause
    // forwarding. Replies reach only the fixed local peer, never the competitor.
    evil.send_to(asio::buffer(evil_dgram), listen_endpoint);
    check(
        wait_for_drops(bridge, 2, std::chrono::seconds(2)),
        "theft: second evil datagram dropped after traffic"
    );
    expect_no_dgram(transport, std::chrono::milliseconds(300));
    expect_no_dgram(evil, std::chrono::milliseconds(300));

    // A fresh legitimate exchange still reaches only the fixed local peer.
    std::vector<std::byte> payload2 = {std::byte{0x31}, std::byte{0x32}};
    local_peer.send_to(asio::buffer(payload2), listen_endpoint);
    std::vector<std::byte> framed2(65536);
    check(
        receive_dgram(transport, framed2, sender, std::chrono::seconds(3)),
        "theft: transport receives after competitor intervenes"
    );
    transport.send_to(asio::buffer(framed2), listen_endpoint);
    std::vector<std::byte> reply2(65536);
    asio::ip::udp::endpoint reply_sender2;
    check(
        receive_dgram(local_peer, reply2, reply_sender2, std::chrono::seconds(3)),
        "theft: local peer receives reply after competitor intervenes"
    );
    check(reply2 == payload2, "theft: reply payload intact after competitor");
    expect_no_dgram(evil, std::chrono::milliseconds(300));

    check(
        bridge.local_peer_endpoint() == expected_peer,
        "theft: local peer endpoint unchanged"
    );

    post_and_wait(io, [&bridge] { bridge.stop(); });
    work.reset();
    runner.join();
}

void test_drops_and_recovery()
{
    asio::io_context io;
    asio::io_context test_io;
    auto work = asio::make_work_guard(io);
    std::thread runner([&io] { io.run(); });

    asio::ip::udp::socket local_peer(test_io, asio::ip::udp::v4());
    local_peer.bind(make_loopback_endpoint(0));
    const auto peer_port = local_peer.local_endpoint().port();

    asio::ip::udp::socket transport(test_io, asio::ip::udp::v4());
    transport.bind(make_loopback_endpoint(0));
    const auto transport_port = transport.local_endpoint().port();

    // Cap of 100: framed 13..100 accepted, local payload 1..88 accepted.
    wgtw::udp::UdpBridge bridge(
        io,
        "127.0.0.1", 0,
        "127.0.0.1", peer_port,
        "127.0.0.1", transport_port,
        100u
    );
    post_and_wait(io, [&bridge] { bridge.start(); });

    const auto listen_endpoint = bridge.listen_endpoint();

    std::vector<std::byte> short_packet(5);
    transport.send_to(asio::buffer(short_packet), listen_endpoint);
    check(wait_for_drops(bridge, 1, std::chrono::seconds(2)),
          "drops: short transport packet rejected");
    std::vector<std::byte> header_only(12);
    header_only[0] = std::byte{0x80};
    transport.send_to(asio::buffer(header_only), listen_endpoint);
    check(wait_for_drops(bridge, 2, std::chrono::seconds(2)),
          "drops: empty recovered payload rejected");

    // Empty local datagram (0 bytes) from local peer -> dropped.
    local_peer.send_to(asio::buffer(std::vector<std::byte>{}), listen_endpoint);
    check(wait_for_drops(bridge, 3, std::chrono::seconds(2)), "drops: empty local datagram dropped");

    // Malformed RTP header (byte[0] != 0x80) with otherwise-valid size (13) from
    // transport -> dropped.
    std::vector<std::byte> malformed(13);
    malformed[0] = std::byte{0x00}; // not an RTP v2 packet
    transport.send_to(asio::buffer(malformed), listen_endpoint);
    check(wait_for_drops(bridge, 4, std::chrono::seconds(2)), "drops: malformed RTP header dropped");

    // Over-budget local payload (89 bytes > cap-12=88) -> dropped.
    std::vector<std::byte> over_budget(89, std::byte{0x41});
    local_peer.send_to(asio::buffer(over_budget), listen_endpoint);
    check(wait_for_drops(bridge, 5, std::chrono::seconds(2)), "drops: over-budget local payload dropped");
    expect_no_dgram(transport, std::chrono::milliseconds(300));

    // Over-cap inbound framed packet (101 bytes > cap=100) from transport -> dropped.
    std::vector<std::byte> over_cap(101, std::byte{0x90});
    over_cap[0] = std::byte{0x80};
    transport.send_to(asio::buffer(over_cap), listen_endpoint);
    check(wait_for_drops(bridge, 6, std::chrono::seconds(2)), "drops: over-cap inbound packet dropped");

    // Inbound boundary acceptance: framed exactly cap=100 bytes (12 header + 88
    // payload) from transport -> unwrapped and delivered to local peer.
    std::vector<std::byte> inbound_boundary(100);
    inbound_boundary[0] = std::byte{0x80};
    std::fill(inbound_boundary.begin() + 12, inbound_boundary.end(), std::byte{0x42});
    transport.send_to(asio::buffer(inbound_boundary), listen_endpoint);
    std::vector<std::byte> inbound_reply(65536);
    asio::ip::udp::endpoint reply_sender;
    check(
        receive_dgram(local_peer, inbound_reply, reply_sender, std::chrono::seconds(3)),
        "drops: inbound boundary packet delivered to local peer"
    );
    check(reply_sender == listen_endpoint, "drops: inbound boundary reply from listen endpoint");
    check(inbound_reply.size() == 88, "drops: inbound boundary payload is cap-12 bytes");

    // Recovery: normal exchange still succeeds after all drops.
    std::vector<std::byte> payload = {std::byte{0x51}, std::byte{0x52}};
    local_peer.send_to(asio::buffer(payload), listen_endpoint);
    std::vector<std::byte> framed2(65536);
    asio::ip::udp::endpoint sender;
    check(
        receive_dgram(transport, framed2, sender, std::chrono::seconds(3)),
        "drops: recovery: transport receives"
    );
    transport.send_to(asio::buffer(framed2), listen_endpoint);
    std::vector<std::byte> reply(65536);
    asio::ip::udp::endpoint reply_sender2;
    check(
        receive_dgram(local_peer, reply, reply_sender2, std::chrono::seconds(3)),
        "drops: recovery: local peer receives"
    );
    check(reply == payload, "drops: recovery: payload identical");

    post_and_wait(io, [&bridge] { bridge.stop(); });
    work.reset();
    runner.join();
}

void test_stop_behavior()
{
    asio::io_context io;
    asio::io_context test_io;

    asio::ip::udp::socket local_peer(test_io, asio::ip::udp::v4());
    local_peer.bind(make_loopback_endpoint(0));
    asio::ip::udp::socket transport(test_io, asio::ip::udp::v4());
    transport.bind(make_loopback_endpoint(0));

    wgtw::udp::UdpBridge bridge(
        io,
        "127.0.0.1", 0,
        "127.0.0.1", local_peer.local_endpoint().port(),
        "127.0.0.1", transport.local_endpoint().port()
    );
    bridge.start();
    check(bridge.state() == wgtw::udp::UdpBridge::State::running, "stop: running after start");

    bridge.stop();
    check(bridge.state() == wgtw::udp::UdpBridge::State::stopped, "stop: stopped after stop");

    bridge.stop(); // idempotent
    check(bridge.state() == wgtw::udp::UdpBridge::State::stopped, "stop: idempotent second stop");

    bool threw = false;
    try {
        bridge.start();
    } catch (const std::runtime_error&) {
        threw = true;
    }
    check(threw, "stop: restart after stop is not allowed");
    io.run();
}

void test_error_injection_recovery_and_terminal()
{
    static_assert(noexcept(std::declval<wgtw::udp::UdpBridge&>().stop()));
    for (bool send_error : {false, true}) {
        asio::io_context io;
        asio::io_context test_io;
        asio::ip::udp::socket local_peer(test_io, make_loopback_endpoint(0));
        asio::ip::udp::socket transport(test_io, make_loopback_endpoint(0));
        TestBridge bridge(io, "127.0.0.1", 0,
                          "127.0.0.1", local_peer.local_endpoint().port(),
                          "127.0.0.1", transport.local_endpoint().port());
        bridge.start();

        // Drain the real pending receive before injecting a completion error.
        // The socket remains open, with no competing receive or invented state.
        bridge.cancel_pending_for_test();
        io.run();
        io.restart();
        if (send_error) bridge.handle_send(asio::error::connection_refused, 0);
        else bridge.handle_receive(asio::error::connection_refused, 0);
        check(bridge.receive_errors() == (send_error ? 0u : 1u),
              "injection: recoverable receive error counted exactly");
        check(bridge.send_errors() == (send_error ? 1u : 0u),
              "injection: recoverable send error counted exactly");

        const std::vector<std::byte> payload{std::byte{0x5a}};
        local_peer.send_to(asio::buffer(payload), bridge.listen_endpoint());
        io.run_one(); // recovered receive processes actual traffic
        io.run_one(); // actual send completion rearms receive
        std::vector<std::byte> framed(65536);
        asio::ip::udp::endpoint sender;
        check(receive_dgram(transport, framed, sender, std::chrono::seconds(2)),
              "injection: actual packet forwarded after recoverable error");
        check(framed.size() == 13 && framed[12] == payload[0],
              "injection: recovered forwarding preserved payload");

        if (send_error) bridge.handle_send(asio::error::bad_descriptor, 0);
        else bridge.handle_receive(asio::error::bad_descriptor, 0);
        check(bridge.state() == wgtw::udp::UdpBridge::State::error,
              "injection: terminal error enters error state");
        check(!bridge.socket_is_open_for_test(),
              "injection: terminal error closed real socket");
        const auto receive_errors = bridge.receive_errors();
        const auto send_errors = bridge.send_errors();
        std::size_t callbacks = 0;
        for (; callbacks < 20 && io.poll_one(); ++callbacks) {}
        check(callbacks < 20 && io.stopped(),
              "injection: cancelled work drains after terminal failure");
        bridge.handle_receive({}, 1); // late success must not use stale payload
        bridge.handle_send({}, 1);
        check(bridge.receive_errors() == receive_errors &&
              bridge.send_errors() == send_errors,
              "injection: late success leaves terminal counters stable");
        bridge.stop(); // safe and non-throwing after error
    }
}

int main()
{
    test_constructor_validation();
    test_terminal_bind_failure();
    test_bound_address_loopback();
    test_shutdown_drains_queued_completions();
    test_round_trip_exact_bytes();
    test_peer_theft_before_and_after();
    test_drops_and_recovery();
    test_stop_behavior();
    test_error_injection_recovery_and_terminal();

    if (g_failures == 0) {
        std::cout << "\nALL TESTS PASSED\n";
        return 0;
    }
    std::cerr << "\n" << g_failures << " TEST(S) FAILED\n";
    return 1;
}
