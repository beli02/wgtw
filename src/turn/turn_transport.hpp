#pragma once
#include "../net/packet_queue.hpp"

#include <asio.hpp>
#include <cstddef>
#include <cstdint>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>
#include <reTurn/client/TurnAsyncSocketHandler.hxx>

namespace wgtw::turn {

enum class TransportState { new_, connecting, allocating, channel_binding, ready, failed, closed };
enum class SendResult { ok, not_ready, over_cap, in_flight, failed };
enum class FailureCategory { none, configuration, connect, allocation, channel, refresh, send, receive, expiry };

struct Config {
    bool external_network = false;
    bool binding_keepalive = false; // External VK profile: one Binding transaction every 10s.
    std::string turn_host = "127.0.0.1";
    unsigned short turn_port = 3478;
    std::string username, password;
    unsigned int allocate_lifetime = 60;
    std::size_t payload_cap = 1200; // Entire transported datagram, including SRTP overhead.
    asio::ip::address local_bind_address = asio::ip::make_address("127.0.0.1");
    unsigned short local_bind_port = 0;
    asio::ip::address server_peer_address = asio::ip::make_address("127.0.0.1");
    unsigned short server_peer_port = 0;
};

struct Counters {
    std::uint64_t outer_source_rejects=0, frame_rejects=0;
    std::uint64_t dtls_sent=0, dtls_received=0, srtp_sent=0, srtp_received=0;
    std::uint64_t adapter_rejects=0, inbound_size_rejects=0, other_peer_rejects=0;
    std::uint64_t unknown_type_rejects=0, send_completions=0, send_failures=0, recv_failures=0;
    std::uint64_t refreshes=0, control_send_completions=0, media_writes_started=0;
    std::uint64_t binding_keepalives=0;
    std::size_t queue_peak=0;
};

class TrackedUdpSocket;

// All methods/callbacks on one io_context thread. Caller retains this owner and
// runs the context until owned sockets/timers drain after close, before reuse or
// destruction. pump() services send completions; it does not run the event loop.
class TurnTransport : public reTurn::TurnAsyncSocketHandler {
public:
    using WakeupCallback = std::function<void()>;
    using AllocationLifetimeCallback = std::function<void(unsigned lifetime)>;

    explicit TurnTransport(asio::io_context&, Config);
    ~TurnTransport() override;
    TurnTransport(const TurnTransport&) = delete;
    TurnTransport& operator=(const TurnTransport&) = delete;
    bool start();
    SendResult submit(std::span<const std::byte>);
    void pump();
    bool refresh_allocation();
    void close() noexcept;

    // Wakeup callback: posted by transport when it needs the controller to
    // service completions/timers. Coalesced to avoid reentrant calls from
    // dependency callbacks.
    void set_wakeup_callback(WakeupCallback cb) { wakeup_cb_ = std::move(cb); }
    void set_allocation_lifetime_callback(AllocationLifetimeCallback cb) {
        allocation_lifetime_cb_ = std::move(cb);
    }

    TransportState state() const noexcept { return state_; }
    bool is_ready() const noexcept { return state_==TransportState::ready && (!allocation_expiry_ || std::chrono::steady_clock::now()<*allocation_expiry_); }
    bool is_failed() const noexcept { return state_==TransportState::failed; }
    bool is_closed() const noexcept { return state_==TransportState::closed; }
    bool busy() const noexcept { return !packets_.empty(); }
    std::size_t queue_depth() const noexcept { return packets_.size() - (active_ ? 1 : 0); }
    bool can_submit() const noexcept { return is_ready() && queue_depth() < 64; }
    bool socket_closed() const noexcept { return socket_closed_; }
    bool deallocation_confirmed() const noexcept { return deallocation_confirmed_; }
    bool has_allocation() const noexcept { return allocated_once_; }
    bool authentication_rejected() const noexcept { return auth_rejected_; }
    bool allocation_credentials_rejected() const noexcept { return auth_rejected_ || quota_rejected_; }
    bool allocation_quota_rejected() const noexcept { return quota_rejected_; }
    std::optional<asio::ip::udp::endpoint> relay_endpoint() const { return relay_; }
    asio::ip::udp::endpoint local_endpoint() const { return local_; }
    asio::ip::udp::endpoint server_peer_endpoint() const { return peer_; }
    const Counters& counters() const noexcept { return counters_; }
    FailureCategory failure_category() const noexcept { return failure_category_; }
    int error_value() const noexcept { return error_value_; }
    unsigned short channel_number() const noexcept {return channel_;}

    // Granted allocation lifetime from server (seconds), 0 if not yet allocated
    unsigned int granted_lifetime() const noexcept { return granted_lifetime_; }
    // Time when current allocation expires (steady_clock), valid after allocation
    std::optional<std::chrono::steady_clock::time_point> allocation_expiry() const noexcept { return allocation_expiry_; }

    using ReceiveCallback = std::function<void(std::span<const std::byte>)>;
    void set_receive_callback(ReceiveCallback cb) { receive_=std::move(cb); }

private:
    // reTurn callbacks
    void onConnectSuccess(unsigned int, const asio::ip::address&, unsigned short) override;
    void onConnectFailure(unsigned int, const asio::error_code& e) override;
    void onSharedSecretSuccess(unsigned int, const char*, unsigned int, const char*, unsigned int) override;
    void onSharedSecretFailure(unsigned int, const asio::error_code& e) override;
    void onBindSuccess(unsigned int, const reTurn::StunTuple&, const reTurn::StunTuple&) override;
    void onBindFailure(unsigned int, const asio::error_code& e, const reTurn::StunTuple&) override;
    void onAllocationSuccess(unsigned int, const reTurn::StunTuple&, const reTurn::StunTuple& relay,
                             unsigned int lifetimeSecs, unsigned int, uint64_t) override;
    void onAllocationFailure(unsigned int, const asio::error_code& e) override;
    void onRefreshSuccess(unsigned int, unsigned int) override;
    void onRefreshFailure(unsigned int, const asio::error_code& e) override;
    void onSetActiveDestinationSuccess(unsigned int) override;
    void onSetActiveDestinationFailure(unsigned int, const asio::error_code& e) override;
    void onClearActiveDestinationSuccess(unsigned int) override;
    void onClearActiveDestinationFailure(unsigned int, const asio::error_code& e) override;
    void onChannelBindRequestSent(unsigned int, unsigned short channel) override;
    void onChannelBindSuccess(unsigned int, unsigned short channel) override;
    void onChannelBindFailure(unsigned int, const asio::error_code& e) override;
    void onReceiveSuccess(unsigned int, const asio::ip::address& address, unsigned short port,
                          const std::shared_ptr<reTurn::DataBuffer>& data) override;
    void onReceiveFailure(unsigned int, const asio::error_code& e) override;
    void onSendSuccess(unsigned int) override;
    void onSendFailure(unsigned int, const asio::error_code& e) override;
    void onIncomingBindRequestProcessed(unsigned int, const reTurn::StunTuple&) override;

    void fail(FailureCategory, const asio::error_code& = {});
    void request_close() noexcept;
    void launch();
    void media_send_complete(const asio::error_code&);
    void post_wakeup();
    void arm_expiry();
    void arm_keepalive();

    asio::io_context& io_;
    Config config_;
    asio::steady_timer expiry_timer_;
    asio::steady_timer keepalive_timer_;
    bool keepalive_pending_=false, keepalive_started_=false;
    std::shared_ptr<int> lifetime_guard_=std::make_shared<int>(0);
    std::shared_ptr<TrackedUdpSocket> socket_;
    TransportState state_=TransportState::new_;
    FailureCategory failure_category_=FailureCategory::none;
    int error_value_=0;
    bool quota_rejected_=false;
    bool allocated_once_=false, auth_rejected_=false, closing_=false, socket_closed_=false;
    bool deallocation_confirmed_=false;
    bool completed_=false, refresh_pending_=false;
    unsigned short channel_=0;
    unsigned int granted_lifetime_=0;
    std::optional<std::chrono::steady_clock::time_point> allocation_expiry_;
    asio::ip::udp::endpoint local_, peer_, control_;
    std::optional<asio::ip::udp::endpoint> relay_;
    net::PacketQueue<1200, 65> packets_;
    bool active_ = false;
    ReceiveCallback receive_;
    WakeupCallback wakeup_cb_;
    AllocationLifetimeCallback allocation_lifetime_cb_;
    Counters counters_;
    bool wakeup_posted_=false;
};

} // namespace wgtw::turn
