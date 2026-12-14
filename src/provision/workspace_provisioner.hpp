#pragma once

#include "vk_provisioner.hpp"

#include <chrono>
#include <string_view>

namespace wgtw::provision {

// VK WorkSpace guest provisioning: an independently written C++ state
// machine for the manually supplied guest invite
// (https://calls.myteam.mail.ru/join/<code>). Behavioral references,
// inspected read-only and re-expressed here:
//   hackdiaz-dev/free-turn-proxy v5.1.0 (f254ba7; WorkSpace change b68f554),
//   internal/provider/workspace/{guest,protocol,workspace}.go;
//   anton48/vk-turn-proxy-ios v1.0-build508,
//   pkg/proxy/creds_workspace*.go.
// The public web-client identifiers below are the WorkSpace web client's
// own published protocol constants, not credentials of ours.
//
// Same contract as VkProvisioner: small, caller-driven; no sockets, threads,
// timers or logging; one owner/thread, one outstanding request, one run, no
// implicit retry. Request/response bounds and the sanitized failure taxonomy
// are shared with the VK core.
class WorkspaceProvisioner {
public:
    WorkspaceProvisioner(std::string_view invite, Identity, Clock::time_point now,
                         std::chrono::milliseconds budget = std::chrono::seconds(60));
    WorkspaceProvisioner(const WorkspaceProvisioner&) = delete;
    WorkspaceProvisioner& operator=(const WorkspaceProvisioner&) = delete;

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
    std::string request_id() const;
    Stage stage_ = Stage::workspace_guest_token;
    Failure failure_;
    Clock::time_point deadline_;
    Clock::time_point request_deadline_ {};
    bool awaiting_ = false;
    Identity identity_;
    std::string invite_code_;
    std::string device_; // The WorkSpace device identity: uuid without dashes.
    std::string guest_token_, guest_sn_, guest_session_, guest_session_key_;
    std::int64_t guest_ts_ = 0;
    std::optional<RelayCredentials> credentials_;
};

} // namespace wgtw::provision
