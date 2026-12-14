#include "mux_core.hpp"
#include "mux_metrics.hpp"
#include "mux_socket_io.hpp"
// Distribute encrypted WireGuard datagrams over fixed localhost WGTW lanes.
// The scheduler, pacer and bounded FIFO live in mux_core.hpp; this program
// owns the sockets, the control pipe and the metrics presentation.
#include <asio/io_context.hpp>
#include <asio/ip/udp.hpp>
#include <asio/posix/stream_descriptor.hpp>
#include <asio/steady_timer.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
using asio::ip::udp;
constexpr std::size_t command_cap = 80;
constexpr auto usage =
    "Usage: wgtw_parallel_mux --listen PORT --peer PORT --lane PORT [--lane PORT ...]\n"
    "  [--pace-kib 0..65536] [--burst-bytes 1178..262144] [--overhead-bytes 0..256]\n"
    "  [--queue-packets 1..4096] [--queue-bytes 1178..4194304] [--queue-ms 1..1000]";
const auto loopback = asio::ip::address_v4::loopback();
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

struct MuxIoFailure { const char* operation; int code; };

void report_failure(const char* category,const char* operation,int code) noexcept {
    std::fprintf(stdout,"fatal component=mux category=%s operation=%s code=%d\n",category,operation,code);
    std::fflush(stdout);
}

unsigned number(std::string_view text) {
    unsigned value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size())
        throw std::invalid_argument("expected an unsigned integer");
    return value;
}

unsigned short port(std::string_view text) {
    const auto value = number(text);
    if (value < 1024 || value > 65535)
        throw std::invalid_argument("expected a non-privileged UDP port");
    return static_cast<unsigned short>(value);
}

struct Config {
    unsigned short listen{};
    unsigned short peer{};
    std::vector<unsigned short> lanes;
    unsigned pace_kib = 0;
    unsigned burst_bytes = 16 * 1024;
    unsigned overhead_bytes = 30;
    unsigned queue_packets = 512;
    unsigned queue_bytes = 512 * 1024;
    unsigned queue_ms = 40;
};

Config parse(int argc, char* argv[]) {
    Config config;
    struct Limit {
        std::string_view option;
        unsigned Config::*field;
        unsigned min;
        unsigned max;
        bool seen = false;
    };
    std::array limits{
        Limit{"--pace-kib", &Config::pace_kib, 0, 65536},
        Limit{"--burst-bytes", &Config::burst_bytes, MuxSocketIo::packet_cap, 262144},
        Limit{"--overhead-bytes", &Config::overhead_bytes, 0, 256},
        Limit{"--queue-packets", &Config::queue_packets, 1, 4096},
        Limit{"--queue-bytes", &Config::queue_bytes, MuxSocketIo::packet_cap, 4194304},
        Limit{"--queue-ms", &Config::queue_ms, 1, 1000},
    };
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        const auto separator = arg.find('=');
        const auto option = arg.substr(0, separator);
        if (separator == std::string_view::npos && i + 1 == argc)
            throw std::invalid_argument("missing mux option value");
        const auto operand = separator == std::string_view::npos
                                 ? std::string_view(argv[++i])
                                 : arg.substr(separator + 1);
        auto limit = std::find_if(limits.begin(), limits.end(),
                                  [&](const Limit& field) { return field.option == option; });
        if (limit != limits.end()) {
            const auto value = number(operand);
            if (limit->seen || value < limit->min || value > limit->max)
                throw std::invalid_argument("invalid or repeated mux option");
            config.*(limit->field) = value;
            limit->seen = true;
            continue;
        }
        const auto value = port(operand);
        if (option == "--listen" && !config.listen)
            config.listen = value;
        else if (option == "--peer" && !config.peer)
            config.peer = value;
        else if (option == "--lane" && config.lanes.size() < wgtw_mux_max_lanes)
            config.lanes.push_back(value);
        else
            throw std::invalid_argument("invalid or repeated mux option");
    }
    if (!config.listen || !config.peer || config.lanes.empty())
        throw std::invalid_argument("expected --listen, --peer, and 1–60 --lane options");
    if (config.pace_kib && config.burst_bytes < MuxSocketIo::packet_cap + config.overhead_bytes)
        throw std::invalid_argument("pacing burst must hold a maximum-size packet and overhead");
    auto ports = config.lanes;
    ports.push_back(config.listen);
    ports.push_back(config.peer);
    std::sort(ports.begin(), ports.end());
    if (std::adjacent_find(ports.begin(), ports.end()) != ports.end())
        throw std::invalid_argument("mux ports must be distinct");
    return config;
}

class Multiplexer {
public:
    Multiplexer(asio::io_context& io, const Config& config)
        : metrics_(), socket_(io, udp::endpoint(loopback, config.listen)),
          input_(io), timer_(io), peer_(loopback, config.peer),
          core_(metrics_, wgtw_mux::Settings{
              config.pace_kib * 1024.0, config.burst_bytes, config.overhead_bytes,
              config.queue_packets, config.queue_bytes, std::chrono::milliseconds(config.queue_ms)}),
          backend_(*this) {
        const int stdin_fd = ::dup(STDIN_FILENO);
        if (stdin_fd < 0)
            throw std::runtime_error("could not duplicate mux control pipe");
        asio::error_code error;
        input_.assign(stdin_fd, error);
        if (error) {
            ::close(stdin_fd);
            throw asio::system_error(error);
        }

        socket_.non_blocking(true);
        socket_.set_option(asio::socket_base::receive_buffer_size(1024 * 1024), error);
        packet_io_.emplace(socket_.native_handle());
        for (const auto value : config.lanes)
            core_.add_lane(udp::endpoint(loopback, value));
        wgtw_mux::attach_backend(core_, &backend_);
    }

    void start() {
        read_control();
        wait_for_packets();
        std::cout << "ready" << std::endl;
    }

    // Accounted for the focused fixtures: build the socket view of the staged
    // batch and finish through the core's completion accounting.
    template<typename Call, typename Before = MuxSocketIo::SendAllowed>
    MuxSocketIo::SendStatuses send_staged_using(std::size_t count, Call&& call, Before&& before = {}) {
        return packet_io_->send_detailed_using(count, std::forward<Call>(call),
                                               std::forward<Before>(before));
    }
    std::size_t finish_staged(std::size_t count, const MuxSocketIo::SendStatuses& result,
                              Clock::time_point now) {
        return core_.finish_paced(count, result, now);
    }

    bool command(const std::string& line) {
        std::istringstream words(line);
        std::string verb;
        words >> verb;
        if (verb == "status" || verb == "stop") {
            std::string trailing;
            if (words >> trailing)
                throw std::invalid_argument("invalid mux command");
            if (verb == "stop")
                return false;
            print_status();
            return true;
        }

        std::string lane_text;
        if (!(words >> lane_text))
            throw std::invalid_argument("invalid mux command");
        auto* lane = core_.find_lane(port(lane_text));
        if (!lane)
            throw std::invalid_argument("unknown mux lane");
        if (verb == "weight") {
            std::string weight_text;
            if (!(words >> weight_text))
                throw std::invalid_argument("missing mux weight");
            const auto weight = number(weight_text);
            if (weight < 1 || weight > wgtw_mux_max_weight)
                throw std::invalid_argument("invalid mux weight");
            lane->weight = weight;
            core_.rebuild_schedule();
        } else if (verb == "up" || verb == "down") {
            if (!core_.set_lane_active(lane->endpoint.port(), verb == "up"))
                throw std::invalid_argument("unknown mux lane");
        } else {
            throw std::invalid_argument("invalid mux command");
        }
        std::string trailing;
        if (words >> trailing)
            throw std::invalid_argument("invalid mux command");
        if (core_.pending_size_)
            drain_pending();
        return true;
    }

private:
    // Socket adaptation of the core's staged-send hook: native calls may send
    // a partial prefix; a withheld suffix keeps its core-owned FIFO storage.
    class Backend final : public wgtw_mux::DrainBackend {
    public:
        explicit Backend(Multiplexer& owner) : owner_(owner) {}
        Sent send_staged(Clock::time_point started, std::size_t count) override {
            auto& core = owner_.core_;
            auto& io = *owner_.packet_io_;
            bool yielded=false, time_limited=false;
            const auto calls=io.send_calls;
            const auto result=io.send_detailed(std::span(core.paced_outbound_).first(count),
                [&](std::size_t offset) {
                    const auto checked=Clock::now();
                    // Portable sends and partial Linux retries are separate
                    // syscalls. Every unsent suffix must pass its deadline.
                    time_limited=checked-started>=wgtw_mux_turn_budget;
                    yielded=checked>=core.pending_[(core.pending_head_+offset)%core.pending_.size()].expires || time_limited;
                    return !yielded;
                });
            paced_send_calls_+=io.send_calls-calls;
            const auto consumed=core.finish_paced(count,result,Clock::now());
            if(consumed<count) {
                if(yielded)
                    return {consumed, time_limited ? Outcome::time_limited : Outcome::deadline_yield, {}};
                ++socket_waits_;
                socket_retry_due_=Clock::now()+1ms;
                return {consumed, Outcome::socket_blocked, socket_retry_due_};
            }
            return {consumed, Outcome::complete, {}};
        }
        std::optional<Clock::time_point> socket_retry_due() override {
            if (socket_retry_due_ == Clock::time_point{})
                return std::nullopt;
            return socket_retry_due_;
        }
        void arm_timer(Clock::time_point when) override { owner_.arm_timer(when); }
        void cancel_timer() override { owner_.cancel_timer(); }
        std::uint64_t paced_send_calls_=0, socket_waits_=0;
        Clock::time_point socket_retry_due_{};
    private:
        Multiplexer& owner_;
    };

    void stop() {
        asio::error_code ignored;
        input_.close(ignored);
        socket_.close(ignored);
        cancel_timer();
    }

    template<typename Value>
    void print_lanes(const char* key, Value value) const {
        std::cout << ",\"" << key << "\":{";
        const char* separator = "";
        for (const auto& lane : core_.lanes_) {
            const auto count = value(lane);
            if (count) {
                std::cout << separator << '"' << lane.endpoint.port() << "\":" << count;
                separator = ",";
            }
        }
        std::cout << '}';
    }

    void print_status() const {
        const auto sampled = Clock::now();
        const auto sample_us = std::chrono::duration_cast<std::chrono::microseconds>(
            sampled.time_since_epoch()).count();
        const auto oldest_us = core_.pending_size_ ? std::chrono::duration_cast<std::chrono::microseconds>(
            sampled - (core_.pending_[core_.pending_head_].expires - core_.queue_age_limit())).count() : 0;
        std::cout << "{\"active\":[";
        const char* separator = "";
        for (const auto& lane : core_.lanes_) {
            if (lane.active) {
                std::cout << separator << lane.endpoint.port();
                separator = ",";
            }
        }
        std::cout << ']';
        metrics_.print(std::cout);
        metrics_.print_scheduler(std::cout);
        std::cout << ",\"socket_io\":{\"receive_buffer_bytes\":" << packet_io_->receive_buffer_bytes
                  << ",\"overflow_available\":" << (packet_io_->overflow_available ? "true" : "false")
                  << ",\"kernel_drops\":" << packet_io_->kernel_drops
                  << ",\"receive_calls\":" << packet_io_->receive_calls
                  << ",\"immediate_send_calls\":" << immediate_send_calls_
                  << ",\"paced_send_calls\":" << backend_.paced_send_calls_
                  << ",\"send_blocked\":" << packet_io_->send_blocked
                  << ",\"send_interrupted\":" << packet_io_->send_interrupted
                  << ",\"send_partial\":" << packet_io_->send_partial
                  << ",\"send_hard_errors\":" << packet_io_->send_hard_errors
                  << ",\"receive_batch_limit\":" << MuxSocketIo::receive_batch_size
                  << ",\"receive_batch_hist\":[";
        for(std::size_t i=0;i<packet_io_->receive_batch_hist.size();++i) {
            if(i) std::cout << ',';
            std::cout << packet_io_->receive_batch_hist[i];
        }
        std::cout << "]}";
        print_lanes("sent", [](const wgtw_mux::Lane& lane) { return lane.sent; });
        print_lanes("received", [](const wgtw_mux::Lane& lane) { return lane.received; });
        print_lanes("sent_bytes", [](const wgtw_mux::Lane& lane) { return lane.sent_bytes; });
        print_lanes("received_bytes", [](const wgtw_mux::Lane& lane) { return lane.received_bytes; });
        print_lanes("weights", [](const wgtw_mux::Lane& lane) { return lane.active ? lane.weight : 0; });
        std::cout << ",\"drops\":{";
        separator = "";
        for (const auto& [name, count] : core_.drops_) {
            if (count) {
                std::cout << separator << '"' << name << "\":" << count;
                separator = ",";
            }
        }
        std::cout << "},\"sample_monotonic_us\":" << sample_us
                  << ",\"pace\":{\"bytes_per_second\":" << static_cast<unsigned>(core_.rate_bytes())
                  << ",\"burst_bytes\":" << core_.burst_bytes()
                  << ",\"overhead_bytes\":" << core_.overhead_bytes()
                  << ",\"budget_waits\":" << core_.budget_waits_
                  << ",\"socket_waits\":" << backend_.socket_waits_
                  << "},\"queue\":{\"packets\":" << core_.pending_size_
                  << ",\"bytes\":" << core_.pending_bytes_
                  << ",\"peak_packets\":" << core_.peak_packets_
                  << ",\"peak_bytes\":" << core_.peak_bytes_
                  << ",\"oldest_us\":" << oldest_us
                  << ",\"max_residence_us\":" << core_.max_residence_us_
                  << "}}" << std::endl;
    }

    void wait_for_packets() {
        socket_.async_wait(udp::socket::wait_read, [this](asio::error_code error) {
            if (error == asio::error::operation_aborted || !socket_.is_open())
                return;
            if (error)
                throw MuxIoFailure{"receive_wait",error.value()};
            if (core_.pending_size_)
                drain_pending();
            forward();
            wait_for_packets();
        });
    }

    void forward() {
        const wgtw_mux::Measure measured{metrics_.intake};
        const auto started=Clock::now();
        std::size_t work=0, since_drain=0;
        while (work < wgtw_mux_io_budget) {
            const auto old_drops=packet_io_->kernel_drops;
            const auto count=packet_io_->receive(wgtw_mux_io_budget-work);
            const auto receive_error=errno;
            if(packet_io_->kernel_drops!=old_drops)
                metrics_.event(wgtw_mux::timestamp(Clock::now()),packet_io_->kernel_drops-old_drops,0);
            if(count<0) throw MuxIoFailure{"receive",receive_error};
            if(count==0) break;
            {
                const wgtw_mux::Measure forwarded{metrics_.forward};
                for(int i=0;i<count;++i) {
                    const auto& item=packet_io_->received[static_cast<std::size_t>(i)];
                    forward_packet(item.data.data(),item.size,item.sender,item.truncated);
                }
                // Immediate views must be consumed before reusing receive storage.
                flush_immediate();
            }
            work+=static_cast<std::size_t>(count);
            since_drain+=static_cast<std::size_t>(count);
            if(core_.pending_size_ && since_drain>=MuxSocketIo::batch_size) {
                drain_pending(); since_drain=0;
            }
            if(Clock::now()-started>=wgtw_mux_turn_budget) { ++metrics_.receive_time_limit_hits; break; }
        }
        if(work==wgtw_mux_io_budget) ++metrics_.receive_work_limit_hits;
        if(core_.pending_size_) drain_pending();
    }

    void forward_packet(const char* data, std::size_t size, const udp::endpoint& sender, bool truncated) {
        ++metrics_.socket_packets;
        metrics_.socket_bytes += size;
        auto* lane = core_.find_lane(sender.port());
        if (sender.address() != loopback || (sender != peer_ && !lane)) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::source)].second;
            return;
        }
        if (truncated || size == 0 || size > MuxSocketIo::packet_cap) {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::size)].second;
            return;
        }
        metrics_.ingress(sender == peer_, size, wgtw_mux::timestamp(Clock::now()));
        if (sender == peer_) {
            if (!core_.schedule_size_) {
                ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::unavailable)].second;
                return;
            }
            if (core_.rate_bytes()) {
                core_.accept_paced(data,size);
                return;
            }
            lane = core_.select_unpaced_lane(size);
            if (!lane) {
                ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::unavailable)].second;
                return;
            }
            send_immediate(data,size, lane->endpoint, lane->sent, lane->sent_bytes);
        } else if (lane->active) {
            send_immediate(data,size, peer_, lane->received, lane->received_bytes);
        } else {
            ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::inactive)].second;
        }

    }

    void send_immediate(const char* data, std::size_t size, const udp::endpoint& destination,
                        std::uint64_t& packets, std::uint64_t& bytes) {
        outbound_[outbound_size_]={data,size,&destination};
        outbound_counters_[outbound_size_]={&packets,&bytes};
        if (++outbound_size_==outbound_.size()) flush_immediate();
    }

    void flush_immediate() {
        if (!outbound_size_) return;
        const auto calls=packet_io_->send_calls;
        const auto accepted=packet_io_->send(std::span(outbound_).first(outbound_size_));
        immediate_send_calls_+=packet_io_->send_calls-calls;
        for(std::size_t i=0;i<outbound_size_;++i) {
            if(accepted[i]) {
                ++*outbound_counters_[i].first;
                *outbound_counters_[i].second+=outbound_[i].size;
                ++metrics_.egress_packets;
                metrics_.egress_bytes+=outbound_[i].size;
            } else ++core_.drops_[static_cast<std::size_t>(wgtw_mux::Drop::send)].second;
        }
        outbound_size_=0;
    }

    void drain_pending() { core_.drain(backend_); }

    void arm_timer(Clock::time_point when) {
        if (timer_due_ && *timer_due_ <= when)
            return;
        timer_due_ = when;
        timer_.expires_at(when);
        timer_.async_wait([this, when](asio::error_code error) {
            if (error == asio::error::operation_aborted || timer_due_ != when)
                return;
            if (error)
                throw MuxIoFailure{"timer",error.value()};
            metrics_.timer_delay.observe(wgtw_mux::micros(Clock::now()-when));
            timer_due_.reset();
            drain_pending();
        });
    }

    void cancel_timer() {
        if (timer_due_) {
            timer_due_.reset();
            timer_.cancel();
        }
    }

    friend struct MuxTest;
    MuxMetrics metrics_;
    udp::socket socket_;
    asio::posix::stream_descriptor input_;
    asio::steady_timer timer_;
    udp::endpoint peer_;
    wgtw_mux::Core core_;
    Backend backend_{*this};
    std::optional<MuxSocketIo> packet_io_;
    std::array<MuxSocketIo::Outgoing,MuxSocketIo::batch_size> outbound_{};
    std::array<std::pair<std::uint64_t*,std::uint64_t*>,MuxSocketIo::batch_size> outbound_counters_{};
    std::size_t outbound_size_=0;
    std::uint64_t immediate_send_calls_=0;
    std::optional<Clock::time_point> timer_due_;
    std::array<char, 512> control_read_;
    std::array<char, command_cap> control_line_;
    std::size_t control_size_ = 0;

    void read_control() {
        input_.async_read_some(asio::buffer(control_read_), [this](asio::error_code error, std::size_t size) {
            if (error == asio::error::operation_aborted)
                return;
            if (error == asio::error::eof) {
                stop();
                return;
            }
            if (error)
                throw MuxIoFailure{"control_read",error.value()};

            for (std::size_t i = 0; i < size; ++i) {
                const auto character = control_read_[i];
                if (character == '\n') {
                    if (!command(std::string(control_line_.data(), control_size_))) {
                        stop();
                        return;
                    }
                    control_size_ = 0;
                } else {
                    if (control_size_ == control_line_.size())
                        throw std::invalid_argument("oversized mux command");
                    control_line_[control_size_++] = character;
                }
            }
            read_control();
        });
    }
};
} // namespace

int main(int argc, char* argv[]) {
    if (argc == 2 && (std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h")) {
        std::cout << usage << '\n';
        return 0;
    }
    Config config;
    try {
        config = parse(argc, argv);
    } catch (const std::invalid_argument& error) {
        std::cerr << usage << '\n' << error.what() << '\n';
        return 2;
    }

    try {
        asio::io_context io;
        Multiplexer mux(io, config);
        mux.start();
        io.run();
    } catch (const MuxIoFailure& error) {
        report_failure("system",error.operation,error.code); return 1;
    } catch (const asio::system_error& error) {
        report_failure("system","setup",error.code().value()); return 1;
    } catch (const std::bad_alloc&) {
        report_failure("allocation","event_loop",0); return 1;
    } catch (const std::invalid_argument&) {
        report_failure("configuration","event_loop",0); return 1;
    } catch (const std::exception&) {
        report_failure("internal","event_loop",0); return 1;
    }
    return 0;
}
