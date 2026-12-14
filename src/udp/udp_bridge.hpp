#pragma once
#include "../rtp/rtp_header.hpp"
#include <array>
#include <asio.hpp>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <vector>

namespace wgtw::udp {

// A hardened local UDP bridge between one configured WireGuard-like local peer
// and one fixed transport peer, both on IPv4 loopback.
//
// Packet flow (serialized, one socket operation at a time):
//
//   local peer (fixed endpoint)  -->  listen socket  -->  wrap with RTP  -->
//                                     transport peer (fixed endpoint)
//
//   transport peer (fixed endpoint)  -->  listen socket  -->  unwrap RTP  -->
//                                       local peer (fixed endpoint)
//
// Any other sender is dropped without state changes. The local peer endpoint is
// an explicit constructor argument and is never learned or replaced from traffic.
//
// Threading: this is a single-event-loop-thread component. The constructor and
// endpoint/state access happen before the loop runs or while it is quiescent.
// start()/stop() and every socket operation must execute on the loop's run()
// thread (post lifecycle requests to the loop from other threads). Late
// completions that arrive after stop() drain without forwarding, counting, or
// rearming.
//
// Lifetime: async handlers capture `this`. The caller must keep the UdpBridge
// alive until every in-flight completion handler has drained (for example, keep
// it alive until the io_context run returns after stop()).
class UdpBridge {
public:
    enum class State : std::uint8_t { not_started, running, stopped, error };

    UdpBridge(
        asio::io_context& io_context,
        std::string listen_address,
        std::uint16_t listen_port,            // 0 lets the OS pick; see listen_endpoint()
        std::string local_peer_address,
        std::uint16_t local_peer_port,        // nonzero; immutable, IPv4 loopback
        std::string destination_address,
        std::uint16_t destination_port,       // nonzero; immutable, IPv4 loopback
        std::size_t max_datagram_bytes = 65'507u   // 13..65,507 inclusive
    );

    UdpBridge(const UdpBridge&) = delete;
    UdpBridge& operator=(const UdpBridge&) = delete;

    // Bind to the loopback listen endpoint and arm reception. Throws
    // std::system_error on bind failure (terminal startup error).
    void start();

    // Idempotent. Non-throwing. Cancels pending operations and closes the
    // socket. In-flight handlers complete with operation_aborted or observe a
    // non-running state and drain without rearming. Keep the object alive until
    // they drain.
    void stop() noexcept;

    State state() const noexcept;
    asio::ip::udp::endpoint listen_endpoint() const noexcept;   // actual bound endpoint
    asio::ip::udp::endpoint local_peer_endpoint() const noexcept;
    asio::ip::udp::endpoint destination_endpoint() const noexcept;
    std::size_t max_datagram_bytes() const noexcept;

    std::size_t datagrams_dropped() const noexcept;
    std::size_t receive_errors() const noexcept;
    std::size_t send_errors() const noexcept;

protected:
    // Returns true for transient datagram errors that may be retried by
    // rearming reception. Everything else (descriptor/socket failures) is
    // permanent: close and enter the observable error state.
    static bool is_recoverable_datagram_error(std::error_code error) noexcept;

    void receive_next();
    void handle_receive(std::error_code error, std::size_t bytes_received);
    void forward_packet(std::size_t bytes_received);
    void handle_send(std::error_code error, std::size_t bytes_sent);

    wgtw::rtp::RtpHeader outgoing_header_ {};
    std::uint32_t initial_timestamp_ {};
    std::chrono::steady_clock::time_point timestamp_start_ {};
    std::vector<std::byte> outgoing_packet_;

    asio::ip::udp::socket socket_;
    asio::ip::udp::endpoint listen_endpoint_;       // actual bound endpoint after start()
    asio::ip::udp::endpoint local_peer_endpoint_;   // fixed, from constructor
    asio::ip::udp::endpoint destination_endpoint_;  // fixed, from constructor
    std::array<std::byte, 65'507> receive_buffer_;
    asio::ip::udp::endpoint sender_endpoint_;
    std::size_t max_datagram_bytes_;

    std::atomic<State> state_ { State::not_started };
    std::atomic<std::size_t> datagrams_dropped_ { 0 };
    std::atomic<std::size_t> receive_errors_ { 0 };
    std::atomic<std::size_t> send_errors_ { 0 };
};

} // namespace wgtw::udp
