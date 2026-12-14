#pragma once
#include "provision/https_transport.hpp"
#include "runtime_config.hpp"
#include <functional>
#include <memory>
#include <thread>
#include <cstdint>

namespace wgtw::runtime {
enum class BootstrapError { none,
                            input_file,
                            input_permission,
                            input_limit,
                            invalid_link,
                            identity,
                            provision,
                            credential_cooldown,
                            seat_unavailable,
                            cancelled,
                            internal };
struct BootstrapResult {
    BootstrapError error = BootstrapError::none;
    provision::Failure failure;
    std::optional<provision::RelayCredentials> credentials;
    bool credential_cache_hit = false;
    std::function<void(bool quota)> invalidate_credential{};
    std::function<void()> activate_credential{};
    std::function<void(unsigned lifetime)> renew_credential{};
    std::function<void(bool uncertain)> release_credential{};
    unsigned relay_endpoint_index = 0;
};
enum class AdoptionError { none,
                           unsupported_transport,
                           external_relay_not_enabled,
                           relay_dns_not_enabled,
                           invalid_relay };
AdoptionError adopt_credentials(Config&, provision::RelayCredentials);
void set_ledger_clock_for_testing(std::function<std::int64_t()>);
void reset_ledger_clock_for_testing();
const char* bootstrap_error_name(BootstrapError) noexcept;
const char* adoption_error_name(AdoptionError) noexcept;

// Start/cancel/completion/drain on the single io_context owner thread. HTTP and
// bounded file IO run on one worker. Retain owner/io until completion drains;
// join only after drained(), outside callbacks. No restart or detached thread.
class BootstrapJob {
public:
    using Completion = std::function<void(BootstrapResult)>;
    using Sender = std::function<provision::HttpResult(const provision::Request&, const std::atomic_bool&)>;
    BootstrapJob(asio::io_context&, Completion, Sender = provision::send_https);
    ~BootstrapJob();
    BootstrapJob(const BootstrapJob&) = delete;
    BootstrapJob& operator=(const BootstrapJob&) = delete;
    bool start(BootstrapConfig);
    void cancel() noexcept;
    bool drained() const noexcept;
    // Result computation finished; its owner-thread delivery may still be queued.
    bool result_ready() const noexcept;
    bool join();

private:
    struct State;
    asio::io_context& io_;
    std::shared_ptr<State> state_;
    Sender sender_;
    std::thread worker_;
    bool started_ = false;
};
}
