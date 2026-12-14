#pragma once
// Shared mux scheduler core: lanes, weighted/paced selection, the bounded
// pending FIFO, and drain accounting. The standalone wgtw_parallel_mux and the
// integrated shared-server WG plane both drive this one implementation; there
// is no second scheduler. Owners provide the staged-send primitive (socket
// sends versus in-process lane delivery) and the drain timer hooks.
#include "mux_metrics.hpp"
#include "mux_socket_io.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>
#include <asio/ip/udp.hpp>

inline constexpr std::size_t wgtw_mux_max_lanes = 60;
inline constexpr std::size_t wgtw_mux_small_packet_limit = 256;
inline constexpr std::size_t wgtw_mux_io_budget = 64;
inline constexpr std::size_t wgtw_mux_max_weight = 4;
inline constexpr auto wgtw_mux_turn_budget = std::chrono::microseconds(500);

namespace wgtw_mux {
using asio::ip::udp;
using Clock = std::chrono::steady_clock;

inline std::uint64_t micros(Clock::duration duration) {
    return static_cast<std::uint64_t>(std::max<std::int64_t>(0,
        std::chrono::duration_cast<std::chrono::microseconds>(duration).count()));
}
inline std::uint64_t timestamp(Clock::time_point now) { return micros(now.time_since_epoch()); }

struct Measure {
    MuxMetrics::Duration& metric;
    Clock::time_point start=Clock::now();
    ~Measure() { metric.observe(micros(Clock::now()-start)); }
};

struct Settings {
    double rate_bytes = 0;
    unsigned burst_bytes = 16 * 1024;
    unsigned overhead_bytes = 30;
    std::size_t queue_packets = 512;
    std::size_t queue_byte_limit = 512 * 1024;
    Clock::duration queue_age = std::chrono::milliseconds(40);
};

// Integrated server defaults, matching the existing supervisor's standalone
// mux arguments.
inline constexpr Settings deployment_profile() {
    return Settings{247.0 * 1024.0, 16384, 30, 512, 512 * 1024, std::chrono::milliseconds(40)};
}

struct Lane {
    udp::endpoint endpoint;
    bool active = false;
    unsigned weight = wgtw_mux_max_weight;
    std::uint64_t sent = 0;
    std::uint64_t received = 0;
    std::uint64_t sent_bytes = 0;
    std::uint64_t received_bytes = 0;
    std::size_t index = 0;
    double tokens = 0;
    Clock::time_point refilled{};
    std::size_t scheduler_bytes = 0;
};

struct PendingPacket {
    std::array<char, MuxSocketIo::packet_cap> data;
    std::size_t size{};
    Clock::time_point expires{};
};

// One staged FIFO entry: a view into core-owned pending storage plus the
// delivery target. Data must be consumed (copied or sent) before the core is
// re-entered.
struct Staged {
    Lane* lane{};
    std::size_t next_cursor=0;
    bool small=false;
};

enum class Drop { source, size, unavailable, inactive, send, queue_full, expired };

// Owner hooks for one drain pass. All calls happen on the owner's event loop.
class DrainBackend {
public:
    enum class Outcome { complete, time_limited, deadline_yield, socket_blocked };
    struct Sent {
        std::size_t consumed = 0;   // FIFO entries accepted or individually hard-failed
        Outcome kind = Outcome::complete;
        Clock::time_point wake{};   // socket_blocked: the backend's retry deadline
    };
    virtual ~DrainBackend() = default;
    virtual bool lane_sendable(const Lane&) const { return true; }
    // Attempt the staged batch. A blocked suffix stays owned by the core and
    // keeps its FIFO storage; per-packet expiry is checked before every send.
    virtual Sent send_staged(Clock::time_point started, std::size_t count) = 0;
    virtual std::optional<Clock::time_point> socket_retry_due() = 0;
    virtual void arm_timer(Clock::time_point when) = 0;
    virtual void cancel_timer() = 0;
};

class Core {
public:
    Core(MuxMetrics& metrics, Settings settings)
        : pending_(settings.rate_bytes ? settings.queue_packets : 0),
          metrics_(metrics), rate_bytes_(settings.rate_bytes), burst_bytes_(settings.burst_bytes),
          overhead_bytes_(settings.overhead_bytes), queue_byte_limit_(settings.queue_byte_limit),
          queue_age_limit_(settings.queue_age) {
        lanes_.reserve(wgtw_mux_max_lanes);
    }

    // Lane registry. Endpoints are loopback identities; the integrated server
    // uses the configured lane port without binding it.
    void add_lane(const udp::endpoint& endpoint) {
        if (lanes_.size() >= wgtw_mux_max_lanes)
            throw std::invalid_argument("mux requires at most 60 lanes");
        for (const auto& lane : lanes_)
            if (lane.endpoint == endpoint)
                throw std::invalid_argument("mux lane ports must be distinct");
        lane_index_[endpoint.port()] = static_cast<std::uint8_t>(lanes_.size() + 1);
        lanes_.push_back(Lane{endpoint});
        lanes_.back().index = lanes_.size() - 1;
    }

    Lane* find_lane(unsigned short port) {
        const auto index = lane_index_[port];
        return index ? &lanes_[index - 1] : nullptr;
    }

    // The real up/down semantics, including the token and byte-budget reset.
    bool set_lane_active(unsigned short port, bool active) {
        auto* lane = find_lane(port);
        if (!lane)
            return false;
        if (active) {
            if (!lane->active) {
                lane->tokens = burst_bytes_;
                lane->refilled = Clock::now();
                lane->scheduler_bytes = burst_bytes_;
            }
            lane->active = true;
        } else {
            lane->active = false;
            lane->weight = wgtw_mux_max_weight;
            lane->scheduler_bytes = 0;
        }
        rebuild_schedule();
        return true;
    }

    bool set_lane_weight(unsigned short port, unsigned weight) {
        auto* lane = find_lane(port);
        if (!lane || weight < 1 || weight > wgtw_mux_max_weight)
            return false;
        lane->weight = weight;
        rebuild_schedule();
        return true;
    }

    void rebuild_schedule() {
        schedule_size_ = 0;
        for (unsigned tier = 1; tier <= wgtw_mux_max_weight; ++tier) {
            for (auto& lane : lanes_) {
                if (lane.active && lane.weight >= tier)
                    schedule_[schedule_size_++] = &lane;
            }
        }
    }

    // Bounded enqueue with owned storage; the caller's buffer may be reused
    // immediately after this returns.
    void accept_paced(const char* data, std::size_t size) {
        const auto now = Clock::now();
        if (pending_size_ == pending_.size() || size > queue_byte_limit_ - pending_bytes_)
            drain_pending_check();
        if (pending_size_ == pending_.size() || size > queue_byte_limit_ - pending_bytes_) {
            ++drops_[static_cast<std::size_t>(Drop::queue_full)].second;
            return;
        }
        auto& item = pending_[(pending_head_ + pending_size_) % pending_.size()];
        std::copy_n(data, size, item.data.data());
        item.size = size;
        item.expires = now + queue_age_limit_;
        ++pending_size_;
        pending_bytes_ += size;
        peak_packets_ = std::max(peak_packets_, pending_size_);
        peak_bytes_ = std::max(peak_bytes_, pending_bytes_);
    }

    Lane* select_unpaced_lane(std::size_t size) {
        if (!schedule_size_ || size > burst_bytes_)
            return nullptr;
        for (int pass = 0; pass < 2; ++pass) {
            for (std::size_t offset = 0; offset < schedule_size_; ++offset) {
                const auto index = (cursor_ + offset) % schedule_size_;
                auto& lane = *schedule_[index];
                if (backend_ && !backend_->lane_sendable(lane))
                    continue;
                if (lane.scheduler_bytes < size)
                    continue;
                lane.scheduler_bytes -= size;
                cursor_ = (index + 1) % schedule_size_;
                return &lane;
            }
            for (auto& lane : lanes_) {
                if (lane.active)
                    lane.scheduler_bytes = burst_bytes_;
            }
        }
        return nullptr;
    }

    // Reservations are temporary. Only the accepted prefix consumes real
    // credit; blocked packets retain their FIFO storage and may choose any
    // lane on retry.
    std::size_t stage_paced(Clock::time_point now, std::size_t limit,
                            Clock::time_point& wake) {
        std::array<double,wgtw_mux_max_lanes> reserved{};
        auto cursor=cursor_;
        auto small_cursor=small_cursor_;
        std::size_t count=0;
        for(;count<std::min({pending_size_,limit,MuxSocketIo::batch_size});) {
            auto& item=pending_[(pending_head_+count)%pending_.size()];
            if(now>=item.expires) break;
            const auto charge=static_cast<double>(item.size+overhead_bytes_);
            const bool small=item.size<=wgtw_mux_small_packet_limit;
            auto& class_cursor=small?small_cursor:cursor;
            bool found=false;
            auto earliest=Clock::time_point::max();
            for(std::size_t offset=0;offset<schedule_size_;++offset) {
                const auto index=(class_cursor+offset)%schedule_size_;
                auto& lane=*schedule_[index];
                if (backend_ && !backend_->lane_sendable(lane)) {
                    earliest=std::min(earliest,now+std::chrono::milliseconds(1));
                    continue;
                }
                const auto elapsed=std::chrono::duration<double>(now-lane.refilled).count();
                lane.tokens=std::min<double>(burst_bytes_,lane.tokens+elapsed*rate_bytes_);
                lane.refilled=now;
                const auto available=lane.tokens-reserved[lane.index];
                if(available<charge) {
                    const auto delay=std::chrono::duration<double>((charge-available)/rate_bytes_);
                    earliest=std::min(earliest,now+std::chrono::ceil<Clock::duration>(delay));
                    continue;
                }
                class_cursor=(index+1)%schedule_size_;
                staged_[count]={&lane,class_cursor,small};
                paced_outbound_[count]={item.data.data(),item.size,&lane.endpoint};
                reserved[lane.index]+=charge;
                found=true; break;
            }
            bool promoted=false;
            if(!found && !small && small_burst_remaining_) {
                for(std::size_t offset=count+1;offset<std::min(pending_size_,small_scan_limit_);++offset) {
                    auto& candidate=pending_[(pending_head_+offset)%pending_.size()];
                    if(candidate.size<=wgtw_mux_small_packet_limit && now<candidate.expires) {
                        std::swap(item,candidate);
                        promoted=true;
                        break;
                    }
                }
            }
            if(promoted) {
                continue;
            }
            if(!found) { wake=earliest; break; }
            ++count;
        }
        return count;
    }

    std::size_t finish_paced(std::size_t count,const MuxSocketIo::SendStatuses& result,
                             Clock::time_point now) {
        std::size_t consumed=0;
        for(;consumed<count;++consumed) {
            if(result[consumed]==MuxSocketIo::SendStatus::blocked) break;
            const auto& item=pending_[pending_head_];
            auto& lane=*staged_[consumed].lane;
            if(result[consumed]==MuxSocketIo::SendStatus::accepted) {
                lane.tokens-=static_cast<double>(item.size+overhead_bytes_);
                ++lane.sent; lane.sent_bytes+=item.size;
                ++metrics_.egress_packets; metrics_.egress_bytes+=item.size;
            } else ++drops_[static_cast<std::size_t>(Drop::send)].second;
            if (staged_[consumed].small)
                small_burst_remaining_=small_burst_remaining_>0?small_burst_remaining_-1:0;
            else {
                small_burst_remaining_=small_burst_limit_;
                cursor_=staged_[consumed].next_cursor;
            }
            if (staged_[consumed].small)
                small_cursor_=staged_[consumed].next_cursor;
            pop_pending(now);
        }
        return consumed;
    }

    // One bounded drain pass over the shared implementation. The backend owns
    // socket backpressure observation and the drain timer.
    void drain(DrainBackend& backend) {
        // A synchronous lane callback can change admission while a staged
        // prefix is being handed off. Rebuild eligibility now, but let the
        // outer drain finish its prefix before another drain uses the FIFO.
        if (draining_)
            return;
        draining_=true;
        struct Guard { bool& active; ~Guard() { active=false; } } guard{draining_};
        const Measure measured{metrics_.drain};
        const auto started=Clock::now();
        std::size_t work=0;
        while(pending_size_ && work<wgtw_mux_io_budget) {
            const auto now=Clock::now();
            const auto& item=pending_[pending_head_];
            if(now>=item.expires || !schedule_size_) {
                if(now>=item.expires) {
                    ++drops_[static_cast<std::size_t>(Drop::expired)].second;
                    metrics_.event(timestamp(now),0,1);
                } else ++drops_[static_cast<std::size_t>(Drop::unavailable)].second;
                pop_pending(now); ++work;
            } else {
                // Ready intake must not turn a blocked shared socket into a
                // retry loop faster than the timer's backpressure interval.
                const auto retry=backend.socket_retry_due();
                if(retry && now<*retry) {
                    backend.arm_timer(std::min(item.expires,*retry)); return;
                }
                auto wake=Clock::time_point::max();
                const auto count=stage_paced(now,wgtw_mux_io_budget-work,wake);
                if(!count) {
                    ++budget_waits_;
                    backend.arm_timer(std::min(item.expires,wake)); return;
                }
                // Staging does not extend a packet's deadline. Recheck the
                // oldest before submission; FIFO deadlines are nondecreasing.
                if(Clock::now()>=item.expires) continue;
                const auto sent=backend.send_staged(started,count);
                work+=sent.consumed;
                if(sent.consumed<count) {
                    if(sent.kind==DrainBackend::Outcome::time_limited) {
                        ++metrics_.drain_time_limit_hits;
                        backend.arm_timer(Clock::now());
                    } else if(sent.kind==DrainBackend::Outcome::deadline_yield) {
                        backend.arm_timer(Clock::now());
                    } else {
                        backend.arm_timer(std::min(pending_[pending_head_].expires,sent.wake));
                    }
                    return;
                }
            }
            if(Clock::now()-started>=wgtw_mux_turn_budget) { ++metrics_.drain_time_limit_hits; break; }
        }
        if(pending_size_) {
            if(work==wgtw_mux_io_budget) ++metrics_.drain_work_limit_hits;
            backend.arm_timer(Clock::now());
        } else backend.cancel_timer();
    }

    void drop_all_expired(Clock::time_point now) {
        while(pending_size_) {
            if(now<pending_[pending_head_].expires)
                break;
            ++drops_[static_cast<std::size_t>(Drop::expired)].second;
            pop_pending(now);
        }
    }

    // Stop-path helper: bounded immediate discard of retained work.
    void discard_pending(Clock::time_point now) {
        while(pending_size_) {
            ++drops_[static_cast<std::size_t>(Drop::expired)].second;
            pop_pending(now);
        }
    }

    MuxMetrics& metrics() { return metrics_; }
    double rate_bytes() const { return rate_bytes_; }
    unsigned burst_bytes() const { return burst_bytes_; }
    unsigned overhead_bytes() const { return overhead_bytes_; }
    std::size_t queue_byte_limit() const { return queue_byte_limit_; }
    Clock::duration queue_age_limit() const { return queue_age_limit_; }

    // The owners and the focused accounting fixtures inspect these directly.
    std::vector<Lane> lanes_;
    std::array<std::uint8_t, 65536> lane_index_{};
    std::array<Lane*, wgtw_mux_max_lanes * wgtw_mux_max_weight> schedule_{};
    std::size_t schedule_size_ = 0;
    std::size_t cursor_ = 0;
    std::size_t small_cursor_ = 0;
    static constexpr std::size_t small_burst_limit_ = 4;
    static constexpr std::size_t small_scan_limit_ = 16;
    std::size_t small_burst_remaining_ = small_burst_limit_;
    std::vector<PendingPacket> pending_;
    std::size_t pending_head_ = 0;
    std::size_t pending_size_ = 0;
    std::size_t pending_bytes_ = 0;
    std::size_t peak_packets_ = 0;
    std::size_t peak_bytes_ = 0;
    std::uint64_t max_residence_us_ = 0;
    std::uint64_t budget_waits_ = 0;
    std::array<Staged,MuxSocketIo::batch_size> staged_{};
    std::array<MuxSocketIo::Outgoing,MuxSocketIo::batch_size> paced_outbound_{};
    std::array<std::pair<const char*, std::uint64_t>, 7> drops_ {{
        {"source", 0}, {"size", 0}, {"unavailable", 0}, {"inactive", 0}, {"send", 0},
        {"queue_full", 0}, {"expired", 0},
    }};

private:
    void drain_pending_check() {
        // Enqueue-time overflow probe through the owner's backend; without one
        // the bounded FIFO simply overflows into the queue_full drop below.
        if (backend_)
            drain(*backend_);
    }

    void pop_pending(Clock::time_point now) {
        const auto& item = pending_[pending_head_];
        const auto residence = now - (item.expires - queue_age_limit_);
        max_residence_us_ = std::max(max_residence_us_, static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(residence).count()));
        metrics_.residence(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(residence).count()));
        pending_bytes_ -= item.size;
        pending_head_ = (pending_head_ + 1) % pending_.size();
        --pending_size_;
    }

    MuxMetrics& metrics_;
    const double rate_bytes_;
    const unsigned burst_bytes_;
    const unsigned overhead_bytes_;
    const std::size_t queue_byte_limit_;
    const Clock::duration queue_age_limit_;
    DrainBackend* backend_ = nullptr;
    bool draining_ = false;
    friend void attach_backend(Core&, DrainBackend*);
};
inline void attach_backend(Core& core, DrainBackend* backend) { core.backend_ = backend; }
}
