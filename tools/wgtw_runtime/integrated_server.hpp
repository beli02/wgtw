#pragma once
// Integrated WG plane for the shared runtime, server and client roles alike:
// the mux scheduler core runs inside the shared process, so the per-lane
// localhost hop sockets and the separate mux process disappear. One WG-facing
// UDP socket, one event loop, direct in-process lane delivery. The shared
// runtime remains the sole stdin consumer; this component never reads it.
//
// The server supervisor launches the plane with the deployment pacing profile;
// the client defaults to the standalone client mux's unpaced settings and may
// opt into the same paced profile. Eligibility is role-aware per lane: a
// server lane reports its bounded queue depth, a client lane its actual TURN
// readiness and send capacity, through the lane controller itself.
//
// Delivery spans point into core-owned pending storage and are consumed
// (copied) synchronously by the lane before the core is re-entered; uplink
// packets are copied into this component's batch storage before submit
// returns. Lane targets are cleared by the runtime before a replacement lane
// exists, so queued work can never touch a replacement controller.
#include "mux_core.hpp"
#include "mux_metrics.hpp"
#include "mux_socket_io.hpp"
#include "session/session_controller.hpp"

#include <asio/io_context.hpp>
#include <asio/ip/udp.hpp>
#include <asio/steady_timer.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <sstream>
#include <span>
#include <string>
#include <unistd.h>

class IntegratedPlane {
public:
    IntegratedPlane(asio::io_context& io, unsigned short listen_port, unsigned short peer_port,
                    const wgtw_mux::Settings& settings = wgtw_mux::deployment_profile())
        : socket_(io, asio::ip::udp::endpoint(asio::ip::address_v4::loopback(), listen_port)),
          timer_(io), peer_(asio::ip::address_v4::loopback(), peer_port),
          metrics_(), core_(metrics_, settings) {
        asio::error_code error;
        socket_.non_blocking(true);
        socket_.set_option(asio::socket_base::receive_buffer_size(1024 * 1024), error);
        packet_io_.emplace(socket_.native_handle());
        wgtw_mux::attach_backend(core_, &backend_);
    }

    // Lane identities are the configured (unbound) lane ports; duplicates are
    // rejected exactly like the standalone mux.
    void add_lane(unsigned short lane_port) {
        core_.add_lane(asio::ip::udp::endpoint(asio::ip::address_v4::loopback(), lane_port));
    }

    // The runtime clears a lane's target before stopping or replacing it, so
    // retained work can never reach a replacement controller.
    void set_lane_target(unsigned short lane_port, wgtw::session::ApplicationInlet* inlet) {
        const auto* lane = core_.find_lane(lane_port);
        if (lane)
            targets_[lane->index] = inlet;
    }

    // The real mux up/down semantics plus an immediate re-targeting drain.
    bool set_lane_active(unsigned short lane_port, bool active) {
        if (!core_.set_lane_active(lane_port, active))
            return false;
        backend_.clear_retry();
        if (core_.pending_size_)
            core_.drain(backend_);
        return true;
    }

    // Uplink: one recovered WG datagram from a lane toward the WG socket.
    // The span is copied into owned batch storage before this returns.
    bool submit_to_peer(unsigned short lane_port, std::span<const std::byte> packet) {
        auto* lane = core_.find_lane(lane_port);
        if (!socket_.is_open() || !lane || !lane->active || packet.empty() || packet.size() > MuxSocketIo::packet_cap)
            return false;
        metrics_.ingress(false, packet.size(), wgtw_mux::timestamp(Clock::now()));
        auto& slot = uplink_[0];
        for (std::size_t i = 0; i < packet.size(); ++i)
            slot.data[i] = static_cast<char>(std::to_integer<unsigned char>(packet[i]));
        const MuxSocketIo::Outgoing outgoing{slot.data.data(), packet.size(), &peer_};
        const auto accepted = packet_io_->send(std::span<const MuxSocketIo::Outgoing>(&outgoing, 1));
        if (!accepted[0]) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::send)].second;
            return false;
        }
        ++lane->received;
        lane->received_bytes += packet.size();
        ++metrics_.egress_packets;
        metrics_.egress_bytes += packet.size();
        return true;
    }

    void start() {
        wait_for_packets();
    }

    void stop() noexcept {
        asio::error_code ignored;
        socket_.close(ignored);
        cancel_timer();
        // Bounded immediate discard of retained downlink work.
        core_.discard_pending(std::chrono::steady_clock::now());
    }

    bool drained() const {
        return !socket_.is_open() && core_.pending_size_ == 0;
    }

    // One bounded status record for the shared runtime's mux_status command.
    std::string status_json() const {
        std::string out = "mux_status {\"active\":[";
        const char* separator = "";
        for (const auto& lane : core_.lanes_) {
            if (lane.active) {
                out += separator;
                out += std::to_string(lane.endpoint.port());
                separator = ",";
            }
        }
        out += "],\"pace\":{\"bytes_per_second\":" + std::to_string(static_cast<unsigned>(core_.rate_bytes())) +
               ",\"burst_bytes\":" + std::to_string(core_.burst_bytes()) +
               ",\"overhead_bytes\":" + std::to_string(core_.overhead_bytes()) +
               ",\"budget_waits\":" + std::to_string(core_.budget_waits_) + '}';
        out += ",\"queue\":{\"packets\":" + std::to_string(core_.pending_size_) +
               ",\"bytes\":" + std::to_string(core_.pending_bytes_) +
               ",\"peak_packets\":" + std::to_string(core_.peak_packets_) +
               ",\"peak_bytes\":" + std::to_string(core_.peak_bytes_) +
               ",\"max_residence_us\":" + std::to_string(core_.max_residence_us_) + "}";
        std::ostringstream observations;
        metrics_.print(observations);
        metrics_.print_scheduler(observations);
        out += observations.str();
        out += ",\"lanes\":{";
        separator = "";
        for (const auto& lane : core_.lanes_) {
            if (lane.sent || lane.received) {
                out += std::string(separator) + "\"" + std::to_string(lane.endpoint.port()) + "\":[" +
                       std::to_string(lane.sent) + "," + std::to_string(lane.received) + "]";
                separator = ",";
            }
        }
        out += "},\"drops\":{";
        separator = "";
        for (const auto& [name, count] : core_.drops_) {
            if (count) {
                out += separator;
                out += std::string("\"") + name + "\":" + std::to_string(count);
                separator = ",";
            }
        }
        out += "},\"io\":{\"kernel_drops\":" +
               std::to_string(packet_io_ ? packet_io_->kernel_drops : 0) +
               ",\"send_blocked\":" + std::to_string(packet_io_ ? packet_io_->send_blocked : 0) +
               // Receive-path identity for deployment review: under the Linux
               // batching definitions one receive call carries a whole batch,
               // so max_receive_batch exceeds 1 and receive_calls stays below
               // the delivered packet count. Non-batching builds always
               // observe batches of exactly one.
               ",\"receive_calls\":" + std::to_string(packet_io_ ? packet_io_->receive_calls : 0) +
               ",\"max_receive_batch\":" + std::to_string(max_receive_batch()) + "}}";
        if (out.size() > record_budget)
            return "mux_status {\"truncated\":true,\"queue_packets\":" +
                   std::to_string(core_.pending_size_) + "}";
        return out;
    }

    wgtw_mux::Core& core() { return core_; }

private:
    static constexpr std::size_t record_budget = 4000;
    using Clock = std::chrono::steady_clock;

    wgtw::session::ApplicationInlet* target_for(std::size_t lane_index) const {
        return lane_index < targets_.size() ? targets_[lane_index] : nullptr;
    }

    // Synchronous in-process delivery of one staged packet. The span points at
    // core-owned pending storage; the lane copies it before this returns.
    bool deliver_staged(std::size_t position) {
        auto& core = core_;
        const auto& staged = core.staged_[position];
        auto* target = target_for(staged.lane->index);
        if (!target)
            return false;
        const auto& item = core.pending_[(core.pending_head_ + position) % core.pending_.size()];
        return target->deliver_application(std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(item.data.data()), item.size));
    }

    class Backend final : public wgtw_mux::DrainBackend {
    public:
        explicit Backend(IntegratedPlane& owner) : owner_(owner) {}
        bool lane_sendable(const wgtw_mux::Lane& lane) const override {
            const auto* target=owner_.target_for(lane.index);
            return lane.active && target && target->can_deliver_application();
        }
        Sent send_staged(Clock::time_point started, std::size_t count) override {
            auto& core = owner_.core_;
            MuxSocketIo::SendStatuses statuses;
            statuses.fill(MuxSocketIo::SendStatus::blocked);
            std::size_t delivered = 0;
            auto outcome=Outcome::complete;
            for (; delivered < count; ++delivered) {
                // Bounded work: re-arm instead of running past the shared
                // loop budget; the un-finished suffix stays owned by the core.
                const auto now=Clock::now();
                if (now - started >= wgtw_mux_turn_budget) {
                    outcome=Outcome::time_limited;
                    break;
                }
                const auto& item=core.pending_[(core.pending_head_+delivered)%core.pending_.size()];
                if (now>=item.expires || !core.staged_[delivered].lane->active) {
                    outcome=Outcome::deadline_yield;
                    break;
                }
                if (!owner_.deliver_staged(delivered)) {
                    outcome=Outcome::socket_blocked;
                    retry_due_=Clock::now()+std::chrono::milliseconds(1);
                    break;
                }
                statuses[delivered]=MuxSocketIo::SendStatus::accepted;
            }
            const auto consumed = core.finish_paced(delivered, statuses, Clock::now());
            return {consumed, outcome, retry_due_.value_or(Clock::time_point{})};
        }
        std::optional<Clock::time_point> socket_retry_due() override { return retry_due_; }
        void clear_retry() { retry_due_.reset(); }
        void arm_timer(Clock::time_point when) override { owner_.arm_timer(when); }
        void cancel_timer() override { owner_.cancel_timer(); }

    private:
        IntegratedPlane& owner_;
        std::optional<Clock::time_point> retry_due_;
    };

    void wait_for_packets() {
        socket_.async_wait(asio::ip::udp::socket::wait_read, [this](asio::error_code error) {
            if (error == asio::error::operation_aborted || !socket_.is_open())
                return;
            if (error)
                throw asio::system_error(error);
            if (core_.pending_size_)
                core_.drain(backend_);
            forward();
            wait_for_packets();
        });
    }

    void forward() {
        const wgtw_mux::Measure measured{metrics_.intake};
        const auto started = std::chrono::steady_clock::now();
        std::size_t work = 0;
        while (work < wgtw_mux_io_budget) {
            const auto old_drops=packet_io_->kernel_drops;
            const auto count = packet_io_->receive(wgtw_mux_io_budget - work);
            const auto receive_error=errno;
            if(packet_io_->kernel_drops!=old_drops)
                metrics_.event(wgtw_mux::timestamp(Clock::now()),packet_io_->kernel_drops-old_drops,0);
            if (count < 0)
                throw asio::system_error(asio::error_code(receive_error,asio::error::get_system_category()));
            if (count == 0)
                break;
            {
                const wgtw_mux::Measure forwarded{metrics_.forward};
                for (int i = 0; i < count; ++i) {
                    const auto& item = packet_io_->received[static_cast<std::size_t>(i)];
                    forward_packet(item.data.data(), item.size, item.sender, item.truncated);
                }
            }
            work += static_cast<std::size_t>(count);
            if (core_.pending_size_)
                core_.drain(backend_);
            if (std::chrono::steady_clock::now() - started >= wgtw_mux_turn_budget) {
                ++metrics_.receive_time_limit_hits;
                break;
            }
        }
        if (work == wgtw_mux_io_budget)
            ++metrics_.receive_work_limit_hits;
        if (core_.pending_size_)
            core_.drain(backend_);
    }

    void forward_packet(const char* data, std::size_t size,
                        const asio::ip::udp::endpoint& sender, bool truncated) {
        ++metrics_.socket_packets;
        metrics_.socket_bytes += size;
        // The integrated socket speaks only to the WireGuard endpoint.
        if (sender != peer_) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::source)].second;
            return;
        }
        if (truncated || size == 0 || size > MuxSocketIo::packet_cap) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::size)].second;
            return;
        }
        metrics_.ingress(true, size, wgtw_mux::timestamp(std::chrono::steady_clock::now()));
        if (!core_.schedule_size_) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::unavailable)].second;
            return;
        }
        if (core_.rate_bytes()) {
            core_.accept_paced(data, size);
            if (core_.pending_size_)
                core_.drain(backend_);
            return;
        }
        auto* lane = core_.select_unpaced_lane(size);
        if (!lane) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::unavailable)].second;
            return;
        }
        deliver_direct(*lane, data, size);
    }

    void deliver_direct(wgtw_mux::Lane& lane, const char* data, std::size_t size) {
        auto* target = target_for(lane.index);
        if (!target || !target->deliver_application(std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(data), size))) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::send)].second;
            return;
        }
        ++lane.sent;
        lane.sent_bytes += size;
        ++metrics_.egress_packets;
        metrics_.egress_bytes += size;
    }

    void arm_timer(std::chrono::steady_clock::time_point when) {
        if (timer_due_ && *timer_due_ <= when)
            return;
        timer_due_ = when;
        timer_.expires_at(when);
        timer_.async_wait([this, when](asio::error_code error) {
            if (error==asio::error::operation_aborted || timer_due_ != when)
                return;
            if (error)
                throw asio::system_error(error);
            metrics_.timer_delay.observe(wgtw_mux::micros(Clock::now()-when));
            timer_due_.reset();
            if (core_.pending_size_)
                core_.drain(backend_);
        });
    }

    void cancel_timer() {
        if (timer_due_) {
            timer_due_.reset();
            timer_.cancel();
        }
    }

    std::size_t max_receive_batch() const {
        std::size_t largest = 0;
        if (packet_io_)
            for (std::size_t batch = 1; batch < packet_io_->receive_batch_hist.size(); ++batch)
                if (packet_io_->receive_batch_hist[batch])
                    largest = batch;
        return largest;
    }

    asio::ip::udp::socket socket_;
    asio::steady_timer timer_;
    asio::ip::udp::endpoint peer_;
    MuxMetrics metrics_;
    wgtw_mux::Core core_;
    Backend backend_{*this};
    std::optional<MuxSocketIo> packet_io_;
    std::optional<std::chrono::steady_clock::time_point> timer_due_;
    std::array<wgtw::session::ApplicationInlet*, wgtw_mux_max_lanes> targets_{};
    struct UplinkSlot {
        std::array<char, MuxSocketIo::packet_cap> data;
    };
    std::array<UplinkSlot, 1> uplink_{};
};
