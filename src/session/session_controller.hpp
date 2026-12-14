#pragma once
#include "../net/packet_queue.hpp"
#include <asio.hpp>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>
#include "media/media_session.hpp"
#include "turn/turn_transport.hpp"
#include "udp/local_datagram_port.hpp"

namespace wgtw::session {
enum class Role { client, server };

enum class ControllerState {
    new_,
    starting,
    turn_ready,        // TURN allocation + ChannelBind confirmed
    media_ready,       // DTLS-SRTP handshake complete, authenticated
    running,           // Forwarding application payloads
    closing,
    closed,
    failed
};

enum class FailureCategory {
    none,
    configuration,
    turn_connect,
    turn_allocation,
    turn_channel,
    turn_refresh,
    turn_send,
    turn_receive,
    turn_expiry,
    media_handshake,
    media_identity,
    media_profile,
    media_deadline,
    media_srtp,
    media_io,
    local_port_bind,
    local_port_io
};

struct Config {
    Role role = Role::client;
    bool external_network = false;
    bool relay_first = false; // Persistent pinned peer, no out-of-band allocation announcement.
    bool route_handshake = false; // Operator must install a changed relay exception before dialing.
    bool integrated_application = false; // Lane inside a shared mux plane; no local hop socket. Never parsed from files.
    std::chrono::seconds idle_timeout{30};

    // Common
    std::string cert_pem_path;
    std::string key_pem_path;
    std::array<std::uint8_t, 32> peer_fingerprint{};
    unsigned short local_bind_port = 0;          // Local UDP port for WG-like peer
    unsigned short wg_peer_port = 0;             // Fixed WG-like peer port

    // Client-only
    std::string turn_host = "127.0.0.1";
    asio::ip::address turn_bind_address = asio::ip::make_address("127.0.0.1");
    unsigned short turn_port = 3478;
    std::string turn_username;
    std::string turn_password;
    unsigned relay_endpoint_index = 0;
    unsigned int allocate_lifetime = 60;
    asio::ip::address server_media_address = asio::ip::make_address("127.0.0.1");
    unsigned short server_media_port = 0;

    // Server-only
    asio::ip::address server_media_bind_address = asio::ip::make_address("127.0.0.1");
    unsigned short server_media_bind_port = 0;
    asio::ip::address expected_relay_address = asio::ip::make_address("127.0.0.1");
    unsigned short expected_relay_port = 0;
};

struct Counters {
    std::uint64_t malformed_dtls_drops=0,dtls_budget_drops=0;
    std::uint64_t app_received_from_peer = 0;
    std::uint64_t app_delivered_to_peer = 0;
    std::uint64_t app_sent_to_relay = 0;
    std::uint64_t app_received_from_relay = 0;
    std::uint64_t pre_ready_drops = 0;
    std::uint64_t oversize_drops = 0;
    std::uint64_t unknown_source_drops = 0;
    std::uint64_t busy_drops = 0;
    std::uint64_t probes_sent = 0;
    std::uint64_t probe_replies = 0;
    std::uint64_t probe_misses = 0;
    std::uint64_t probe_rtt_us = 0;
    std::uint64_t stale_probe_replies = 0;
};

// In-process WG plane for an integrated shared-runtime lane (either role).
// The embedding runtime owns the implementation and all storage: submit_to_peer
// must copy the span before returning, and the pointer must be cleared before
// the owner replaces the lane. The default UDP path never uses this interface.
class ApplicationSink {
public:
    virtual ~ApplicationSink() = default;
    // Uplink: one recovered WireGuard datagram toward the WG-facing socket.
    // False means the packet was dropped under backpressure (busy).
    virtual bool submit_to_peer(std::span<const std::byte>) = 0;
};

class ProbeTracker {
public:
    using Clock = std::chrono::steady_clock;
    using Duration = Clock::duration;

    bool issue(std::uint32_t sequence, Clock::time_point now);
    bool expire(Clock::time_point now, Duration timeout);
    std::optional<Duration> accept(std::uint32_t sequence, Clock::time_point now);
    bool outstanding() const noexcept { return probe_.has_value(); }

private:
    std::optional<std::pair<std::uint32_t, Clock::time_point>> probe_;
};


// Downlink side of the integrated WG plane: the embedded mux delivers WG
// datagrams into a lane through this narrow interface, so focused fixtures can
// stand in for real lanes without sockets.
class ApplicationInlet {
public:
    virtual ~ApplicationInlet() = default;
    virtual bool can_deliver_application() const = 0;
    // One WG datagram handed in from the embedded mux plane. The span is
    // consumed before this returns. False means no acceptance: the caller
    // retains its packet and pacing credit and may retry before expiry.
    virtual bool deliver_application(std::span<const std::byte>) = 0;
};

// Single Asio thread. stop() only cancels; the top-level owner drains the io_context
// and calls finish_shutdown before destroying this controller or its components.
class SessionController : public ApplicationInlet {
public:
    using Clock=std::chrono::steady_clock;
    using StatusCallback=std::function<void(ControllerState,const std::string&)>;
    using AllocationLifetimeCallback=std::function<void(unsigned lifetime)>;
    SessionController(asio::io_context&,Config);
    ~SessionController();
    SessionController(const SessionController&)=delete;
    SessionController& operator=(const SessionController&)=delete;
    bool start();
    void stop() noexcept;
    bool finish_shutdown(bool context_exhausted);
    bool shutdown_drained();
    bool closing() const {return closing_;}
    bool submit_application(std::span<const std::byte>);
    bool handle_command(std::string_view);
    std::optional<asio::ip::udp::endpoint> relay_endpoint() const;
    ControllerState state() const {return state_;}
    bool is_failed() const {return failure_category_!=FailureCategory::none;}
    bool is_closed() const {return state_==ControllerState::closed;}
    bool is_media_ready() const {return state_==ControllerState::running;}
    FailureCategory failure_category() const {return failure_category_;}
    int error_value() const {return error_value_;}
    bool relay_credentials_rejected() const noexcept { return turn_ && turn_->allocation_credentials_rejected(); }
    bool relay_quota_rejected() const noexcept { return turn_ && turn_->allocation_quota_rejected(); }
    const Counters& counters() const {return counters_;}
    // Integrated lanes only: one WG datagram handed in from the embedded mux
    // plane. The span is consumed before this returns.
    bool can_deliver_application() const override;
    bool deliver_application(std::span<const std::byte>) override;
    void set_application_sink(ApplicationSink* sink) {sink_=sink;}
    wgtw::turn::Counters transport_counters() const;
    const wgtw::udp::LocalDatagramPort::Counters& local_counters() const {
        return local_ ? local_->counters() : application_counters_;
    }
    bool pending_write() const;
    std::uint64_t protected_payloads() const {return media_?media_->srtp_sent():0;}
    void set_status_callback(StatusCallback f) {status_=std::move(f);}
    void set_allocation_lifetime_callback(AllocationLifetimeCallback f) {
        allocation_lifetime_=std::move(f);
    }
    bool allocation_deallocation_confirmed() const noexcept {
        return turn_ && turn_->deallocation_confirmed();
    }
    std::string status_line() const;
private:
    bool make_media();
    void reset_listener();
    void arm_liveness();
    void send_control(unsigned);
    void send_probe();
    void request_service();
    void service();
    void receive_media(std::span<const std::byte>);
    void arm_server_receive();
    void launch_server_send();
    std::size_t server_queue_depth() const { return server_packets_.size() - (server_active_ ? 1 : 0); }
    void arm_media_timer();
    void arm_phase_timer(std::chrono::seconds);
    void fail(FailureCategory,int=0);
    void notify(const std::string&);
    FailureCategory transport_failure() const;
    asio::io_context& io_;
    Config config_;
    Clock::time_point last_authenticated_{},next_candidate_{};
    bool resetting_=false;
    std::unique_ptr<wgtw::media::MediaSession> media_;
    std::unique_ptr<wgtw::turn::TurnTransport> turn_;
    std::unique_ptr<wgtw::udp::LocalDatagramPort> local_;
    ApplicationSink* sink_ = nullptr;
    wgtw::udp::LocalDatagramPort::Counters application_counters_{};
    asio::ip::udp::socket server_socket_;
    asio::steady_timer media_timer_,phase_timer_,liveness_timer_;
    std::array<std::byte,1201> server_rx_{};
    asio::ip::udp::endpoint server_from_,relay_;
    net::PacketQueue<1200, 65> server_packets_;
    bool server_active_ = false;
    // Keep normal packet processing on libSRTP's aligned, direct-storage path.
    alignas(std::uint32_t) std::array<std::byte, wgtw::media::MediaSession::kPacketStorage> protect_storage_;
    alignas(std::uint32_t) std::array<std::byte, wgtw::media::MediaSession::kPacketStorage> unprotect_storage_;
    std::size_t server_queue_peak_ = 0;
    std::size_t server_operations_=0;
    std::uint64_t server_writes_started_=0,server_writes_completed_=0;
    Clock::time_point dtls_window_{};
    unsigned dtls_window_count_=0,dtls_handshake_count_=0;
    ControllerState state_=ControllerState::new_;
    FailureCategory failure_category_=FailureCategory::none;
    int error_value_=0;
    bool closing_=false,service_posted_=false,media_started_=false;
    std::uint32_t probe_sequence_=0;
    ProbeTracker probe_;
    std::shared_ptr<int> lifetime_guard_=std::make_shared<int>(0);
    Counters counters_;
    StatusCallback status_;
    AllocationLifetimeCallback allocation_lifetime_;
};
const char* failure_name(FailureCategory);
}
