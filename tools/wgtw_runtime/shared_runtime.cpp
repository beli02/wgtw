#include "bootstrap_job.hpp"
#include "integrated_server.hpp"
#include "session/session_controller.hpp"

#include <asio/posix/stream_descriptor.hpp>
#include <asio/signal_set.hpp>

#include <array>
#include <charconv>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <rutil/Logger.hxx>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>
#include <utility>

namespace {
using Controller = wgtw::session::SessionController;

// Per-lane uplink adapter: the lane controller hands recovered WG datagrams
// to the embedded mux plane. The plane pointer is cleared before the lane is
// replaced, so a stale sink can never reach a new controller.
struct LaneSink final : wgtw::session::ApplicationSink {
    IntegratedPlane* plane{};
    unsigned short port{};
    bool submit_to_peer(std::span<const std::byte> packet) override {
        return plane && plane->submit_to_peer(port, packet);
    }
};

struct Lane {
    std::size_t index;
    std::string path;
    wgtw::runtime::Config config;
    std::unique_ptr<Controller> controller;
    std::unique_ptr<wgtw::runtime::BootstrapJob> bootstrap;
    std::optional<wgtw::runtime::BootstrapConfig> bootstrap_config;
    std::function<void(bool)> invalidate;
    std::function<void(unsigned)> renew;
    std::function<void(bool)> release;
    unsigned short integrated_port = 0;
    LaneSink sink;
    bool route_ready = false;
    bool control_announced = false;
    bool stopping = false;
    bool closed = false;
    bool repair_waiting = false;
};

// Integrated WG-plane options: the stable WG-facing endpoints plus the
// client's explicit pacing selection. The server keeps its deployment profile,
// so only a client lane plane may run unpaced.
struct IntegratedPlaneOptions {
    unsigned short listen_port;
    unsigned short peer_port;
    bool paced = false;
};

class SharedRuntime {
public:
    SharedRuntime(asio::io_context& io, wgtw::session::Role role, std::vector<std::string> paths,
                  std::optional<IntegratedPlaneOptions> integrated,
                  wgtw::runtime::BootstrapJob::Sender bootstrap_sender)
        : io_(io), role_(role), input_(io), signals_(io, SIGINT, SIGTERM),
          bootstrap_sender_(std::move(bootstrap_sender))
    {
        if (paths.empty() || paths.size() > 60)
            throw std::invalid_argument("shared runtime requires 1..60 configs");
        if (integrated) {
            // The server keeps its supervisor's deployment pacing profile; a
            // client defaults to the standalone client mux's unpaced settings
            // and may opt into the paced profile explicitly.
            const wgtw_mux::Settings settings =
                role == wgtw::session::Role::client && !integrated->paced
                    ? wgtw_mux::Settings{} : wgtw_mux::deployment_profile();
            integrated_.emplace(io, integrated->listen_port, integrated->peer_port, settings);
        }
        const int fd=::dup(STDIN_FILENO);
        if (fd<0)
            throw std::runtime_error("shared runtime control pipe unavailable");
        asio::error_code error;
        input_.assign(fd,error);
        if(error) {
            ::close(fd);
            throw asio::system_error(error);
        }
        for (std::size_t i=0;i<paths.size();++i) {
            auto parsed=wgtw::runtime::parse_config_file(paths[i], role);
            if(parsed.error!=wgtw::runtime::ParseError::ok)
                throw std::invalid_argument("invalid shared runtime config");
            Lane lane;
            lane.index = i;
            lane.path = paths[i];
            lane.config = std::move(parsed.config);
            lane.config.integrated_application = integrated_.has_value();
            // The lane identity for the embedded mux plane stays the
            // configured (unbound) lane port.
            lane.integrated_port = lane.config.local_bind_port;
            lane.bootstrap_config = std::move(parsed.bootstrap);
            lanes_.push_back(std::move(lane));
        }
        if (integrated_) {
            for (const auto& lane : lanes_)
                integrated_->add_lane(lane.integrated_port);
            integrated_->start();
        }
        repair_timers_.resize(lanes_.size());
        for (auto& timer : repair_timers_)
            timer = std::make_unique<asio::steady_timer>(io_);
    }

    void start()
    {
        read_control();
        signals_.async_wait([this](asio::error_code error,int) {
            if(!error) stop();
        });
        for(auto& lane:lanes_)
            start_lane(lane);
    }

private:
    // Shared-runtime record contract, consumed by the relay-first server
    // supervisor and the Mac operator: "lane_<EVENT> index=<INDEX>[ <detail>]".
    // <EVENT> is the first word of the per-process runtime record and <detail>
    // reconstructs that record exactly, so both roles share one contract.
    // Records stay within every consumer's bounded line budget.
    void emit(std::size_t index, const std::string& line) {
        const auto split = line.find(' ');
        const std::string event = split == line.npos ? line : line.substr(0, split);
        if (event.empty() || event.size() > 32 || line.size() > 4096)
            throw std::invalid_argument("invalid shared runtime record");
        std::cout << "lane_" << event << " index=" << index;
        if (split != line.npos)
            std::cout << ' ' << line.substr(split + 1);
        std::cout << '\n' << std::flush;
    }

    // Global (non-lane) record for the embedded plane; the supervisor drains
    // non-lane lines, so this stays within the runtime's own output budget.
    void emit_raw(const std::string& line) {
        std::cout << line << '\n' << std::flush;
    }

    void start_controller(Lane& lane) {
        // Global shutdown must outrank every lane-start path: buffered control
        // lines and pending repair callbacks arrive after stop() has already
        // begun closing controllers, so they may not resurrect lane work.
        if (stopping_ || lane.stopping)
            return;
        if (lane.controller)
            return;
        if (lane.config.external_network && !lane.config.turn_host.empty() && !lane.control_announced) {
            emit(lane.index, "turn_control " + lane.config.turn_host);
            lane.control_announced = true;
        }
        if (lane.config.route_handshake && !lane.route_ready)
            return;
        const unsigned short integrated_port = lane.integrated_port;
        lane.controller = std::make_unique<Controller>(io_, std::move(lane.config));
        lane.controller->set_allocation_lifetime_callback([&lane](unsigned lifetime) {
            if (lane.renew)
                lane.renew(lifetime);
        });
        if (integrated_) {
            lane.sink.plane = &*integrated_;
            lane.sink.port = integrated_port;
            lane.controller->set_application_sink(&lane.sink);
            integrated_->set_lane_target(integrated_port, lane.controller.get());
        }
        // The per-process record contract: the controller's detail already
        // carries the complete event ("relay_ready A P" client-side, "listening"
        // server-side, "media_ready", "failed ...", "status ..."). Emitting it
        // verbatim keeps client and server lanes on one contract; the old
        // state-based reconstruction dropped the server's listening record
        // because relay_endpoint() is a client allocation property.
        lane.controller->set_status_callback([this, &lane, integrated_port](auto, const std::string& detail) {
            if (integrated_ && !lane.stopping) {
                // Server admission follows authenticated readiness. Client
                // admission additionally waits for the operator's explicit
                // mux_up, preserving the WG-start control boundary.
                if (detail == "media_ready" && role_==wgtw::session::Role::server)
                    integrated_->set_lane_active(integrated_port, true);
                else if (detail == "listening" || detail == "closing" || detail.starts_with("failed "))
                    integrated_->set_lane_active(integrated_port, false);
            }
            if (!detail.empty())
                emit(lane.index, detail);
        });
        if (!lane.controller->start())
            emit(lane.index, "failed category=configuration code=0");
    }

    void start_lane(Lane& lane) {
        lane.stopping = false;
        lane.closed = false;
        if (!lane.bootstrap_config) {
            start_controller(lane);
            return;
        }
        emit(lane.index, "bootstrap_started");
        lane.bootstrap = std::make_unique<wgtw::runtime::BootstrapJob>(
            io_, [this, &lane](wgtw::runtime::BootstrapResult result) {
                if (lane.stopping)
                    return;
                if (result.error != wgtw::runtime::BootstrapError::none || !result.credentials) {
                    emit(lane.index, "bootstrap_failed category=" +
                         std::string(wgtw::runtime::bootstrap_error_name(result.error)) +
                         " stage=" + std::string(wgtw::provision::stage_name(result.failure.stage)) +
                         " reason=" + std::string(wgtw::provision::error_name(result.failure.error)) +
                         " code=" + std::to_string(result.failure.code));
                    stop_lane(lane.index);
                    return;
                }
#ifdef WGTW_RUNTIME_BOOTSTRAP_TESTING
                // Only the fixture can map the canned relay to its coturn socket.
                for (auto& endpoint : result.credentials->endpoints)
                    if (endpoint.host == "203.0.113.42")
                        endpoint.host = "127.0.0.1";
#endif
                lane.config.relay_endpoint_index = result.relay_endpoint_index;
                const auto adopted = wgtw::runtime::adopt_credentials(
                    lane.config, std::move(*result.credentials));
                if (adopted != wgtw::runtime::AdoptionError::none) {
                    if (result.release_credential)
                        result.release_credential(true);
                    emit(lane.index, "bootstrap_failed category=" +
                         std::string(wgtw::runtime::adoption_error_name(adopted)) +
                         " stage=complete reason=none code=0");
                    stop_lane(lane.index);
                    return;
                }
                lane.invalidate = std::move(result.invalidate_credential);
                lane.renew = std::move(result.renew_credential);
                lane.release = std::move(result.release_credential);
                if (result.activate_credential)
                    result.activate_credential();
                if (lane.invalidate)
                    emit(lane.index, "credential_pool " +
                         std::string(result.credential_cache_hit ? "hit" : "mint"));
                emit(lane.index, "bootstrap_ready");
                lane.bootstrap.reset();
                lane.bootstrap_config.reset();
                start_controller(lane);
            }, bootstrap_sender_);
        if (!lane.bootstrap->start(std::move(*lane.bootstrap_config)))
            emit(lane.index, "bootstrap_failed category=internal stage=anonymous_token reason=none code=0");
    }

    void stop_lane(std::size_t index) {
        auto& lane = lanes_.at(index);
        lane.stopping = true;
        if (integrated_ && lane.integrated_port) {
            // Deactivate before the controller leaves: retained downlink work
            // re-targets to the remaining active lanes immediately.
            integrated_->set_lane_active(lane.integrated_port, false);
            integrated_->set_lane_target(lane.integrated_port, nullptr);
            lane.sink.plane = nullptr;
        }
        if (lane.bootstrap)
            lane.bootstrap->cancel();
        if (lane.controller)
            lane.controller->stop();
    }

    static void release_seat(Lane& lane) {
        if (lane.release) {
            lane.release(!lane.controller || !lane.controller->allocation_deallocation_confirmed());
            lane.release = {};
        }
    }

    void repair_lane(std::size_t index) {
        // A pending repair timer can fire after global stop(); once the whole
        // runtime is stopping, repairs are abandoned rather than rescheduled.
        if (stopping_)
            return;
        auto& lane = lanes_.at(index);
        lane.repair_waiting = false;
        if (lane.controller && !lane.controller->shutdown_drained()) {
            lane.repair_waiting = true;
            repair_timers_[index]->expires_after(std::chrono::milliseconds(10));
            repair_timers_[index]->async_wait([this, index](asio::error_code error) {
                if (!error)
                    repair_lane(index);
            });
            return;
        }
        release_seat(lane);
        if (integrated_ && lane.integrated_port) {
            integrated_->set_lane_target(lane.integrated_port, nullptr);
            lane.sink.plane = nullptr;
        }
        lane.controller.reset();
        lane.bootstrap.reset();
        auto parsed = wgtw::runtime::parse_config_file(lane.path, wgtw::session::Role::client);
        if (parsed.error != wgtw::runtime::ParseError::ok)
            throw std::invalid_argument("invalid replacement config");
        lane.config = std::move(parsed.config);
        // The parsed file never carries the integrated flag; a replacement
        // lane in an integrated runtime must keep the in-process WG plane
        // instead of silently falling back to the UDP hop-socket path.
        lane.config.integrated_application = integrated_.has_value();
        lane.bootstrap_config = std::move(parsed.bootstrap);
        lane.route_ready = false;
        lane.control_announced = false;
        start_lane(lane);
    }

    void read_control()
    {
        input_.async_read_some(asio::buffer(read_buffer_),[this](asio::error_code error,std::size_t size) {
            if(error==asio::error::operation_aborted) return;
            if(error==asio::error::eof) { stop(); return; }
            if(error) throw asio::system_error(error);
            for(std::size_t i=0;i<size;++i) {
                const char value=read_buffer_[i];
                if(value=='\n') {
                    if(control_line_=="stop") stop();
                    else if(control_line_.starts_with("stop_lane ")) {
                        repair_or_stop(control_line_, false);
                    } else if(control_line_.starts_with("repair ")) {
                        repair_or_stop(control_line_, true);
                    } else if(control_line_.starts_with("start ")) {
                        const auto index = parse_index(control_line_.substr(6));
                        const auto& lane = lanes_.at(index);
                        // A start can race the lane's own relay-first auto-start
                        // or arrive before its controller exists. The
                        // per-process contract records the rejection and keeps
                        // running; one lane's rejected command must not kill
                        // every other lane in the shared process.
                        if (!lane.controller || !lane.controller->handle_command("start"))
                            emit(index, "command_rejected");
                    } else if(control_line_.starts_with("route_ready ")) {
                        const auto index = parse_index(control_line_.substr(12));
                        lanes_.at(index).route_ready = true;
                        start_controller(lanes_.at(index));
                    } else if(control_line_.starts_with("mux_up ") ||
                              control_line_.starts_with("mux_down ")) {
                        if (!integrated_ || role_!=wgtw::session::Role::client)
                            throw std::invalid_argument("client mux control requires integrated mode");
                        const bool up=control_line_.starts_with("mux_up ");
                        const auto index=parse_index(std::string_view(control_line_).substr(up ? 7 : 9));
                        const auto& lane=lanes_.at(index);
                        if (up && (lane.stopping || !lane.controller || !lane.controller->is_media_ready()))
                            emit(index,"command_rejected");
                        else
                            integrated_->set_lane_active(lane.integrated_port,up);
                    } else if(control_line_=="status") {
                        for(const auto& lane:lanes_)
                            if (lane.controller)
                                // status_line() already carries its "status "
                                // prefix; the record must reconstruct the
                                // per-process line exactly.
                                emit(lane.index, lane.controller->status_line());
                    } else if(control_line_=="mux_status") {
                        if (integrated_)
                            emit_raw(integrated_->status_json());
                    } else if(!control_line_.empty()) {
                        throw std::invalid_argument("invalid shared runtime command");
                    }
                    control_line_.clear();
                    // stop() may occur mid-buffer: the remaining buffered
                    // commands (route_ready/start/repair) were queued before
                    // shutdown and must never restart lanes, so parsing of the
                    // current read stops here instead of continuing.
                    if(stopping_) return;
                } else {
                    if(control_line_.size()>=127)
                        throw std::invalid_argument("shared runtime command too long");
                    control_line_+=value;
                }
            }
            if(!stopping_) read_control();
        });
    }

    void stop()
    {
        if(stopping_) return;
        stopping_=true;
        input_.close();
        signals_.cancel();
        for(auto& timer:repair_timers_)
            timer->cancel();
        for(auto& lane:lanes_) stop_lane(lane.index);
        if (integrated_)
            integrated_->stop();
    }

    std::size_t parse_index(std::string_view value) const {
        unsigned index = 0;
        auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), index);
        if (error != std::errc{} || end != value.data() + value.size() || index >= lanes_.size())
            throw std::invalid_argument("invalid shared lane index");
        return index;
    }

    void repair_or_stop(const std::string& command, bool repair) {
        const auto prefix = repair ? std::string_view("repair ") : std::string_view("stop_lane ");
        const auto index = parse_index(std::string_view(command).substr(prefix.size()));
        if (repair)
            repair_lane(index);
        else
            stop_lane(index);
    }

public:
    bool finish_shutdown() {
        bool done=true;
        if (integrated_)
            done = integrated_->drained() && done;
        for(auto& lane:lanes_) {
            const bool worker_joined = !lane.bootstrap || lane.bootstrap->join();
            const bool controller_drained = !lane.controller || lane.controller->finish_shutdown(true);
            const bool lane_drained = worker_joined && controller_drained;
            done = lane_drained && done;
            // A failed controller retains its terminal state after draining.
            if (lane.stopping && !lane.closed && lane_drained) {
                release_seat(lane);
                emit(lane.index, "bootstrap_closed joined=1");
                emit(lane.index, "closed drained=1");
                lane.closed = true;
            }
        }
        return done;
    }

private:
    asio::io_context& io_;
    const wgtw::session::Role role_;
    asio::posix::stream_descriptor input_;
    asio::signal_set signals_;
    wgtw::runtime::BootstrapJob::Sender bootstrap_sender_;
    std::vector<std::unique_ptr<asio::steady_timer>> repair_timers_;
    std::array<char,512> read_buffer_{};
    std::string control_line_;
    std::vector<Lane> lanes_;
    std::optional<IntegratedPlane> integrated_;
    bool stopping_=false;
};
}

int main(int argc,char** argv)
{
    // Stdout is a control protocol, not a dependency log sink. Match the
    // per-process runtime before any TURN work (including bootstrap lanes).
    resip::Log::setLevel(resip::Log::None);
    if(argc<4 || (std::string_view(argv[1])!="server" && std::string_view(argv[1])!="client")) {
        std::cerr<<"Usage: wgtw_shared_runtime client|server --config FILE [--config FILE ...] "
                   "[--integrated LISTEN:PEER [client: --integrated-pacing paced|unpaced]]\n";
        return 2;
    }
    const auto role = std::string_view(argv[1]) == "client" ? wgtw::session::Role::client :
                                                              wgtw::session::Role::server;
    std::vector<std::string> paths;
    std::optional<IntegratedPlaneOptions> integrated;
    std::optional<bool> integrated_pacing;
    const auto port_value=[](std::string_view text) -> std::optional<unsigned short> {
        unsigned long long value=0;
        const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),value);
        if(text.empty() || text.size()>5 || error!=std::errc{} ||
           end!=text.data()+text.size() || value<1024 || value>65535)
            return std::nullopt;
        return static_cast<unsigned short>(value);
    };
    int first_option = 2;
    wgtw::runtime::BootstrapJob::Sender sender = wgtw::provision::send_https;
#ifdef WGTW_RUNTIME_BOOTSTRAP_TESTING
    // Both flags are required in the fixture binary. The production binary's
    // option parser rejects them.
    if (argc < 8 || role != wgtw::session::Role::client ||
        std::string_view(argv[2]) != "--fixture-port" ||
        std::string_view(argv[4]) != "--fixture-ca")
        return 2;
    const auto fixture_port = port_value(argv[3]);
    if (!fixture_port || !*argv[5])
        return 2;
    wgtw::provision::TlsFixture fixture{*fixture_port, argv[5]};
    sender = [fixture](const auto& request, const auto& cancelled) {
        return wgtw::provision::send_fixture_https(request, cancelled, fixture);
    };
    first_option = 6;
#endif
    for(int i=first_option;i<argc;++i) {
        if(std::string_view(argv[i])=="--config" && i+1<argc) {
            paths.emplace_back(argv[++i]);
            continue;
        }
        if(std::string_view(argv[i])=="--integrated" && i+1<argc && !integrated) {
            const std::string_view value=argv[++i];
            const auto colon=value.find(':');
            if(colon==value.npos)
                return 2;
            const auto listen=port_value(value.substr(0,colon));
            const auto peer=port_value(value.substr(colon+1));
            if(!listen || !peer || *listen==*peer)
                return 2;
            integrated=IntegratedPlaneOptions{*listen,*peer,false};
            continue;
        }
        if(std::string_view(argv[i])=="--integrated-pacing" && i+1<argc && !integrated_pacing) {
            const std::string_view value=argv[++i];
            if(value=="paced")
                integrated_pacing=true;
            else if(value=="unpaced")
                integrated_pacing=false;
            else
                return 2;
            continue;
        }
        return 2;
    }
    if(integrated_pacing && !integrated)
        return 2;
    if(integrated) {
        // Only an embedded client plane selects its pacing; the server keeps
        // its supervisor's deployment profile in every mode.
        if(integrated_pacing && role!=wgtw::session::Role::client)
            return 2;
        integrated->paced=integrated_pacing.value_or(false);
    }
    try {
        asio::io_context io;
        SharedRuntime runtime(io, role, std::move(paths), integrated, std::move(sender));
        runtime.start();
        do {
            io.run();
            if(runtime.finish_shutdown())
                break;
            io.restart();
        } while(true);
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<"shared_runtime_failed: "<<error.what()<<'\n';
        return 1;
    }
}
