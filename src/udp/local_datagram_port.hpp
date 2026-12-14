#pragma once
#include <asio.hpp>
#include <array>
#include <cstdint>
#include <functional>
#include <span>

namespace wgtw::udp {
// One event-loop thread. The owner retains this object until cancelled IO drains.
// Payloads are opaque: this port adds no RTP/media framing.
class LocalDatagramPort {
public:
    struct Config { asio::ip::udp::endpoint listen_endpoint, peer_endpoint; std::size_t payload_cap=1178; };
    struct Counters {
        std::uint64_t received=0,delivered=0,sent=0,send_completions=0,send_failures=0;
        std::uint64_t unknown_source_drops=0,empty_drops=0,oversize_drops=0,send_busy_drops=0;
    };
    enum class SendResult { ok,busy,over_cap,failed,closed };
    using ReceiveCallback=std::function<void(std::span<const std::byte>)>;
    LocalDatagramPort(asio::io_context&,Config);
    ~LocalDatagramPort();
    LocalDatagramPort(const LocalDatagramPort&)=delete;
    LocalDatagramPort& operator=(const LocalDatagramPort&)=delete;
    bool start();
    SendResult submit(std::span<const std::byte>);
    void pump();
    void close() noexcept;
    bool is_closed() const {return closed_;}
    bool is_open() const {return socket_.is_open();}
    bool busy() const {return queued_ != 0;}
    bool can_submit() const {return socket_.is_open() && !closed_ && queued_ - (active_ ? 1 : 0) < 64;}
    std::size_t operations() const {return operations_;}
    asio::ip::udp::endpoint local_endpoint() const {return local_;}
    asio::ip::udp::endpoint peer_endpoint() const {return config_.peer_endpoint;}
    const Counters& counters() const {return counters_;}
    void set_receive_callback(ReceiveCallback f) {receive_=std::move(f);}
    void set_wakeup_callback(std::function<void()> f) {wakeup_=std::move(f);}
    void set_failure_callback(std::function<void(asio::error_code)> f) {failure_=std::move(f);}
private:
    void receive_next();
    void launch_send();
    void fail(asio::error_code);
    Config config_;
    asio::ip::udp::socket socket_;
    asio::ip::udp::endpoint local_,sender_;
    std::array<std::byte,1179> receive_buffer_{}; // +1 detects oversized/truncated datagrams.
    // One in-flight send plus the existing 64 pending-packet budget. Keep the
    // active slot alive until its completion, including after cancellation.
    struct Packet { std::array<std::byte,1178> bytes; std::size_t size=0; };
    std::array<Packet,65> packets_;
    std::size_t head_=0,queued_=0;
    bool active_=false;
    ReceiveCallback receive_;
    std::function<void()> wakeup_;
    std::function<void(asio::error_code)> failure_;
    Counters counters_;
    std::size_t operations_=0;
    bool closed_=false;
};
}
