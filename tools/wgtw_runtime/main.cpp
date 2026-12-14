#include "bootstrap_job.hpp"
#include <asio/posix/stream_descriptor.hpp>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <rutil/Logger.hxx>
#include <unistd.h>
#ifdef WGTW_RUNTIME_BOOTSTRAP_TESTING
#include <charconv>
#endif

int main(int argc, char** argv)
{
    resip::Log::setLevel(resip::Log::None);
    using namespace wgtw;
    runtime::BootstrapJob::Sender sender = provision::send_https;
#ifdef WGTW_RUNTIME_BOOTSTRAP_TESTING
    // No equivalent flags/environment overrides exist in the production binary.
    if ((argc != 8 && argc != 9) || std::string_view(argv[4]) != "--fixture-port" || std::string_view(argv[6]) != "--fixture-ca" || (argc == 9 && std::string_view(argv[8]) != "--keep-external-relay"))
        return 2;
    unsigned port = 0;
    const auto value = std::string_view(argv[5]);
    auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), port);
    if (error != std::errc {} || end != value.data() + value.size() || !port || port > 65535)
        return 2;
    provision::TlsFixture fixture { static_cast<unsigned short>(port), argv[7] };
    sender = [fixture](const auto& request, const auto& cancelled) { return provision::send_fixture_https(request, cancelled, fixture); };
    const bool map_relay = argc == 8;
    argc = 4;
#endif
    if (argc != 4 || std::string_view(argv[2]) != "--config" || (std::string_view(argv[1]) != "client" && std::string_view(argv[1]) != "server")) {
        std::cerr << "usage: wgtw_runtime client|server --config PATH\n";
        return 2;
    }
    const auto role = std::string_view(argv[1]) == "client" ? runtime::Role::client : runtime::Role::server;
    auto parsed = runtime::parse_config_file(argv[3], role);
    if (parsed.error != runtime::ParseError::ok) {
        std::cerr << "config_error code=" << static_cast<int>(parsed.error) << "\n";
        return 2;
    }
    try {
        asio::io_context io;
        std::unique_ptr<session::SessionController> controller;
        std::unique_ptr<runtime::BootstrapJob> bootstrap;
        std::function<void(bool)> invalidate_credential;
        std::function<void()> activate_credential;
        std::function<void(unsigned)> renew_credential;
        std::function<void(bool)> release_credential;
        asio::posix::stream_descriptor input(io, ::dup(STDIN_FILENO));
        asio::signal_set signals(io, SIGINT, SIGTERM);
        std::string commands;
        bool stopping = false, bootstrap_failed = false;
        bool route_announced = false, route_ready = false;
        auto cancel_control = [&] {asio::error_code e;input.close(e);signals.cancel(e); };
        std::function<void()> stop = [&] {
            if (stopping)
                return;
            stopping = true;
            if (bootstrap)
                bootstrap->cancel();
            if (controller)
                controller->stop();
            else
                std::cout << "closing\n"
                          << std::flush;
            cancel_control();
        };
        auto start_session = [&] {
            if (parsed.config.role == session::Role::client && parsed.config.external_network && !route_announced) {
                std::cout << "turn_control " << parsed.config.turn_host << '\n' << std::flush;
                route_announced = true;
            }
            if (parsed.config.route_handshake && !route_ready)
                return;
            controller = std::make_unique<session::SessionController>(io, std::move(parsed.config));
            controller->set_allocation_lifetime_callback([&](unsigned lifetime) {
                if (renew_credential)
                    renew_credential(lifetime);
            });
            controller->set_status_callback([&](auto, const std::string& detail) {
                if (!detail.empty())
                    std::cout << detail << '\n'
                              << std::flush;
                if (controller->closing())
                    stop();
            });
            if (!controller->start())
                stop();
        };
        std::function<void()> read_command;
        read_command = [&] {
            if (stopping)
                return;
            asio::async_read_until(input, asio::dynamic_buffer(commands, 256), '\n', [&](asio::error_code ec, std::size_t n) {
                if (stopping)
                    return;
                if (ec) {
                    stop();
                    return;
                }
                auto command = commands.substr(0, n - 1);
                commands.erase(0, n);
                if (!command.empty() && command.back() == '\r')
                    command.pop_back();
                if (command == "stop")
                    stop();
                else if (!controller && command == "route_ready" && parsed.config.route_handshake) {
                    route_ready = true;
                    start_session();
                }
                else if (!controller && command == "status")
                    std::cout << "status state=provisioning\n"
                              << std::flush;
                else if (!controller || !controller->handle_command(command))
                    std::cout << "command_rejected\n"
                              << std::flush;
                if (!stopping)
                    read_command();
            });
        };
        signals.async_wait([&](asio::error_code ec, int) {if(!ec)stop(); });
        read_command();
        if (parsed.bootstrap) {
            bootstrap = std::make_unique<runtime::BootstrapJob>(io, [&](runtime::BootstrapResult result) {
                if(stopping)return;
                if(result.error!=runtime::BootstrapError::none || !result.credentials) {
                    bootstrap_failed=true;
                    std::cout<<"bootstrap_failed category="<<runtime::bootstrap_error_name(result.error)
                        <<" stage="<<provision::stage_name(result.failure.stage)
                        <<" reason="<<provision::error_name(result.failure.error)<<" code="<<result.failure.code<<'\n'<<std::flush;
                    stop();return;
                }
#ifdef WGTW_RUNTIME_BOOTSTRAP_TESTING
                if(map_relay)for(auto& endpoint:result.credentials->endpoints)
                    if(endpoint.host=="203.0.113.42")endpoint.host="127.0.0.1";
#endif
                parsed.config.relay_endpoint_index = result.relay_endpoint_index;
                const auto adopted=runtime::adopt_credentials(parsed.config,std::move(*result.credentials));
                if(adopted!=runtime::AdoptionError::none) {
                    if (result.release_credential) result.release_credential(true);
                    bootstrap_failed=true;
                    std::cout<<"bootstrap_failed category="<<runtime::adoption_error_name(adopted)<<" stage=complete reason=none code=0\n"<<std::flush;
                    stop();return;
                }
                invalidate_credential = std::move(result.invalidate_credential);
                activate_credential = std::move(result.activate_credential);
                renew_credential = std::move(result.renew_credential);
                release_credential = std::move(result.release_credential);
                if (activate_credential) {
                    try {
                        activate_credential();
                    } catch (...) {
                        if (release_credential)
                            release_credential(true);
                        throw;
                    }
                }
                if (invalidate_credential)
                    std::cout << "credential_pool " << (result.credential_cache_hit ? "hit" : "mint") << '\n';
                std::cout<<"bootstrap_ready\n"<<std::flush;
                start_session(); }, std::move(sender));
            std::cout << "bootstrap_started\n"
                      << std::flush;
            if (!bootstrap->start(std::move(*parsed.bootstrap))) {
                bootstrap_failed = true;
                std::cout << "bootstrap_failed category=internal stage=anonymous_token reason=none code=0\n"
                          << std::flush;
                stop();
            }
        } else
            start_session();
        while (!stopping) {
            if (io.run_one() == 0) {
                stop();
                break;
            }
        }
        stop();
        cancel_control();
        if (io.stopped())
            io.restart();
        io.run_until(std::chrono::steady_clock::now() + std::chrono::seconds(20));
        const bool exhausted = io.stopped();
        const bool bootstrap_drained = !bootstrap || (exhausted && bootstrap->drained() && bootstrap->join());
        const bool session_drained = !controller || controller->finish_shutdown(exhausted);
        if (release_credential)
            release_credential(!session_drained || !controller ||
                               !controller->allocation_deallocation_confirmed());
        if (!bootstrap_drained || !session_drained || !exhausted) {
            std::cerr << "shutdown_deadline_exceeded\n"
                      << std::flush;
            std::_Exit(3);
        }
        if (bootstrap)
            std::cout << "bootstrap_closed joined=1\n"
                      << std::flush;
        if (!controller)
            std::cout << "closed drained=1 category=" << (bootstrap_failed ? "bootstrap" : "none") << " code=0 bootstrap_joined=1\n"
                      << std::flush;
        if (invalidate_credential && controller && controller->relay_credentials_rejected())
            invalidate_credential(controller->relay_quota_rejected());
        return bootstrap_failed || (controller && controller->is_failed()) ? 3 : 0;
    } catch (const std::exception&) {
        std::cerr << "runtime_error\n";
        return 3;
    }
}
