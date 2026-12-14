#include "udp_bridge.hpp"
#include <limits>
#include <random>
#include <stdexcept>

namespace wgtw::udp {

UdpBridge::UdpBridge(
    asio::io_context& io_context,
    std::string listen_address,
    std::uint16_t listen_port,
    std::string local_peer_address,
    std::uint16_t local_peer_port,
    std::string destination_address,
    std::uint16_t destination_port,
    std::size_t max_datagram_bytes
)
    : socket_(io_context),
      listen_endpoint_(asio::ip::make_address(listen_address), listen_port),
      local_peer_endpoint_(
          asio::ip::make_address(local_peer_address), local_peer_port
      ),
      destination_endpoint_(
          asio::ip::make_address(destination_address), destination_port
      ),
      max_datagram_bytes_(max_datagram_bytes)
{
    if (!listen_endpoint_.address().is_v4() || !listen_endpoint_.address().is_loopback()) {
        throw std::invalid_argument("listen address must be an IPv4 loopback address");
    }
    if (!local_peer_endpoint_.address().is_v4() || !local_peer_endpoint_.address().is_loopback()) {
        throw std::invalid_argument("local peer address must be an IPv4 loopback address");
    }
    if (!destination_endpoint_.address().is_v4() || !destination_endpoint_.address().is_loopback()) {
        throw std::invalid_argument("destination address must be an IPv4 loopback address");
    }
    if (local_peer_port == 0) {
        throw std::invalid_argument("local peer port must be nonzero");
    }
    if (destination_port == 0) {
        throw std::invalid_argument("destination port must be nonzero");
    }
    if (local_peer_endpoint_ == destination_endpoint_) {
        throw std::invalid_argument("local peer and destination endpoints must differ");
    }
    if (max_datagram_bytes < 13 || max_datagram_bytes > 65'507u) {
        throw std::invalid_argument("max_datagram_bytes must be in 13..65,507");
    }

    std::random_device random;
    std::uniform_int_distribution<std::uint32_t> pick(
        0,
        std::numeric_limits<std::uint32_t>::max()
    );
    outgoing_header_.payload_type = 111;
    outgoing_header_.sequence_number = static_cast<std::uint16_t>(pick(random));
    outgoing_header_.timestamp = pick(random);
    outgoing_header_.ssrc = pick(random);

    initial_timestamp_ = outgoing_header_.timestamp;
    timestamp_start_ = std::chrono::steady_clock::now();
}

void UdpBridge::start()
{
    State expected = State::not_started;
    if (!state_.compare_exchange_strong(expected, State::running)) {
        throw std::runtime_error("bridge is already started or stopped");
    }

    std::error_code ec;
    socket_.open(asio::ip::udp::v4(), ec);
    if (ec) {
        state_ = State::error;
        throw std::system_error(ec, "udp socket open failed");
    }

    socket_.bind(listen_endpoint_, ec);
    if (ec) {
        socket_.close();
        state_ = State::error;
        throw std::system_error(ec, "udp socket bind failed");
    }

    listen_endpoint_ = socket_.local_endpoint(ec);
    if (ec) {
        socket_.close();
        state_ = State::error;
        throw std::system_error(ec, "failed to query bound endpoint");
    }

    if (listen_endpoint_ == local_peer_endpoint_ ||
        listen_endpoint_ == destination_endpoint_) {
        socket_.close();
        state_ = State::error;
        throw std::runtime_error("listen endpoint collides with a peer endpoint");
    }

    receive_next();
}

void UdpBridge::stop() noexcept
{
    if (state_.load(std::memory_order_relaxed) != State::running) {
        return; // idempotent: never started, already stopped, or in error
    }
    State expected = State::running;
    if (!state_.compare_exchange_strong(expected, State::stopped)) {
        return;
    }

    std::error_code ec;
    socket_.cancel(ec); // cancellation errors must not bypass close()
    socket_.close(ec);
}

UdpBridge::State UdpBridge::state() const noexcept
{
    return state_.load(std::memory_order_relaxed);
}

asio::ip::udp::endpoint UdpBridge::listen_endpoint() const noexcept
{
    return listen_endpoint_;
}

asio::ip::udp::endpoint UdpBridge::local_peer_endpoint() const noexcept
{
    return local_peer_endpoint_;
}

asio::ip::udp::endpoint UdpBridge::destination_endpoint() const noexcept
{
    return destination_endpoint_;
}

std::size_t UdpBridge::max_datagram_bytes() const noexcept
{
    return max_datagram_bytes_;
}

std::size_t UdpBridge::datagrams_dropped() const noexcept
{
    return datagrams_dropped_.load(std::memory_order_relaxed);
}

std::size_t UdpBridge::receive_errors() const noexcept
{
    return receive_errors_.load(std::memory_order_relaxed);
}

std::size_t UdpBridge::send_errors() const noexcept
{
    return send_errors_.load(std::memory_order_relaxed);
}

void UdpBridge::receive_next()
{
    socket_.async_receive_from(
        asio::buffer(receive_buffer_),
        sender_endpoint_,
        [this](std::error_code error, std::size_t bytes_received) {
            handle_receive(error, bytes_received);
        }
    );
}

void UdpBridge::handle_receive(std::error_code error, std::size_t bytes_received)
{
    if (state_.load(std::memory_order_acquire) != State::running) {
        return; // late completion during/after stop: drain, no rearm, no count
    }
    if (error == asio::error::operation_aborted) {
        return; // cancellation from stop()
    }
    if (error) {
        if (is_recoverable_datagram_error(error)) {
            ++receive_errors_;
            receive_next(); // recoverable datagram error: rearm without a busy loop
        } else {
            // Permanent descriptor/socket error: fail closed, observable error state.
            std::error_code ec;
            socket_.close(ec);
            state_ = State::error;
        }
        return;
    }
    forward_packet(bytes_received);
}

void UdpBridge::forward_packet(std::size_t bytes_received)
{
    std::span<const std::byte> packet(receive_buffer_.data(), bytes_received);

    if (sender_endpoint_ == destination_endpoint_) {
        // Inbound reply from the fixed transport peer: unwrap and deliver only
        // to the fixed local peer.
        if (bytes_received < 13 || bytes_received > max_datagram_bytes_) {
            ++datagrams_dropped_;
            receive_next();
            return;
        }
        const auto payload = wgtw::rtp::unwrap_packet(packet);
        if (!payload || payload->empty()) {
            ++datagrams_dropped_;
            receive_next();
            return;
        }
        socket_.async_send_to(
            asio::buffer(payload->data(), payload->size()),
            local_peer_endpoint_,
            [this](std::error_code error, std::size_t) { handle_send(error, 0); }
        );
    } else if (sender_endpoint_ == local_peer_endpoint_) {
        // Outbound from the fixed local peer: wrap and send only to the fixed
        // transport peer. Never learn the local peer from traffic.
        if (bytes_received == 0 || bytes_received > max_datagram_bytes_ - 12) {
            ++datagrams_dropped_;
            receive_next();
            return;
        }

        const auto elapsed = std::chrono::steady_clock::now() - timestamp_start_;
        const auto ticks = std::chrono::duration_cast<
                               std::chrono::duration<std::int64_t, std::ratio<1, 48'000>>>(elapsed)
                               .count();

        outgoing_header_.timestamp = initial_timestamp_ + static_cast<std::uint32_t>(ticks);

        outgoing_packet_ = wgtw::rtp::wrap_packet(outgoing_header_, packet);
        ++outgoing_header_.sequence_number;

        packet = std::span<const std::byte>(outgoing_packet_);
        socket_.async_send_to(
            asio::buffer(packet.data(), packet.size()),
            destination_endpoint_,
            [this](std::error_code error, std::size_t) { handle_send(error, 0); }
        );
    } else {
        // Unknown sender: drop without state changes, replies, or forwarding.
        ++datagrams_dropped_;
        receive_next();
    }
}

void UdpBridge::handle_send(std::error_code error, std::size_t /*bytes_sent*/)
{
    if (state_.load(std::memory_order_acquire) != State::running) {
        return; // late completion during/after stop: drain, no rearm, no count
    }
    if (error == asio::error::operation_aborted) {
        return; // cancellation from stop()
    }
    if (error) {
        if (is_recoverable_datagram_error(error)) {
            ++send_errors_;
            receive_next(); // recoverable: keep listening after a send attempt
        } else {
            // Permanent descriptor/socket error: fail closed, observable error state.
            std::error_code ec;
            socket_.close(ec);
            state_ = State::error;
        }
        return;
    }
    receive_next(); // send succeeded: keep listening
}

bool UdpBridge::is_recoverable_datagram_error(std::error_code error) noexcept
{
    using namespace asio::error;
    return error == connection_refused ||
           error == connection_reset ||
           error == connection_aborted ||
           error == network_reset ||
           error == network_down ||
           error == network_unreachable ||
           error == host_unreachable;
}

} // namespace wgtw::udp
