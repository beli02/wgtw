#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wgtw::provision {

using Clock = std::chrono::steady_clock;
enum class Stage { anonymous_token,
                   preview,
                   call_token,
                   login,
                   join,
                   workspace_guest_token,
                   workspace_guest_session,
                   workspace_call_grant,
                   workspace_call_login,
                   workspace_call_join,
                   complete,
                   failed };
enum class Error {
    none,
    invalid_input,
    timeout,
    cancelled,
    http,
    captcha_required,
    provider_rejected,
    malformed_response,
    join_missing_turn_server,
    join_invalid_turn_fields,
    invalid_relay,
    network,
    tls,
    response_limit,
    transport_configuration
};
enum class ControlTransport { udp,
                              tcp,
                              tls };

struct RelayEndpoint {
    std::string host;
    unsigned short port = 0;
    ControlTransport transport = ControlTransport::udp;
    bool operator==(const RelayEndpoint&) const = default;
};

// Sensitive setup data. Do not stream, log, or put these values in CLI arguments.
// No provider lifetime is guessed from credential text.
struct RelayCredentials {
    std::string username, password;
    std::vector<RelayEndpoint> endpoints;
};
struct Identity {
    std::string device_id, login_device_id;
};
struct Request {
    Stage stage;
    std::string form_body;
    Clock::time_point deadline;
    std::string content_type = "application/x-www-form-urlencoded";
};

// VK WorkSpace guest invite: exactly https://calls.myteam.mail.ru/join/<code>
// (https, that host case-insensitively, no userinfo, /join/ prefix, code of
// [A-Za-z0-9_-]). Behavioral references: FreeTurn v5.1.0 (f254ba7),
// internal/provider/workspace,
// anton48/vk-turn-proxy-ios v1.0-build508 pkg/proxy/creds_workspace*.go.
bool is_workspace_invite(std::string_view link) noexcept;
struct Failure {
    Error error = Error::none;
    Stage stage = Stage::anonymous_token;
    int code = 0;
};

inline constexpr std::size_t response_cap = 64 * 1024;
inline constexpr std::size_t request_cap = 32 * 1024;

// Small, caller-driven setup component; no sockets/threads/timers/logging.
// One owner/thread, one outstanding request, one run, no implicit retry.
class VkProvisioner {
public:
    VkProvisioner(std::string_view call_link, Identity, Clock::time_point now, std::chrono::milliseconds budget = std::chrono::seconds(60));
    VkProvisioner(const VkProvisioner&) = delete;
    VkProvisioner& operator=(const VkProvisioner&) = delete;

    std::optional<Request> request(Clock::time_point now);
    bool accept(Stage, int http_status, std::string_view body, Clock::time_point now);
    void abort(Error) noexcept;
    Stage stage() const noexcept { return stage_; }
    const Failure& failure() const noexcept { return failure_; }
    const std::optional<RelayCredentials>& credentials() const noexcept { return credentials_; }

private:
    bool expired(Clock::time_point);
    void fail(Error, int code = 0) noexcept;
    void clear_intermediates() noexcept;
    Stage stage_ = Stage::anonymous_token;
    Failure failure_;
    Clock::time_point deadline_;
    Clock::time_point request_deadline_ {};
    bool awaiting_ = false;
    Identity identity_;
    std::string link_id_, anonymous_token_, preview_secret_, user_id_, call_token_, session_key_;
    std::optional<RelayCredentials> credentials_;
};

// Narrow IPv4/DNS profile of RFC 7065, with transport retained, never stripped.
// This only parses; it neither resolves nor connects. A future runtime consumer
// must validate resolved addresses before admitting an external relay.
std::optional<RelayEndpoint> parse_relay_uri(std::string_view);
std::string_view stage_name(Stage) noexcept;
std::string_view error_name(Error) noexcept;

} // namespace wgtw::provision
