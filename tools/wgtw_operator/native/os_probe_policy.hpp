// SPDX-License-Identifier: MIT
// Probe supervision policy for the native Mac operator.
//
// The operator verifies the tunnel by running an os-probe child (route,
// ping, transfer, and — in internet mode — the public exit). Startup
// verification is strict: one failed startup probe tears the session down.
// After the tunnel is verified, the policy decides between teardown and a
// short bounded retry so that one transient miss (a lost ping under load)
// does not kill a working session while traffic keeps flowing.
//
// Confirmed mismatches are never retried: if the tunnel route or the public
// exit no longer match the operator's expectation, the session tears down
// immediately.
#pragma once

#include <chrono>
#include <string>
#include <string_view>

namespace wgtw::diagnostics {

enum class ProbePhase { startup, periodic };

// Stages whose failure is a confirmed mismatch, not a transient condition:
// the owned tunnel route is gone, or the public exit is not the VPS.
inline bool confirmed_probe_stage(std::string_view stage) noexcept
{
    return stage == "peer_route" || stage == "public_route" || stage == "public_address";
}

struct ProbeDecision {
    enum class Kind { teardown, retry };
    Kind kind;
    int attempt;        // 1-based consecutive failure count
    std::string reason; // logged verbatim with the failure record
};

struct ProbeRecovery {
    int attempts;       // consecutive failures the session just recovered from
    std::string stage;  // the stage that was failing
};

class OsProbePolicy {
public:
    OsProbePolicy(std::chrono::milliseconds retry_delay =
                      std::chrono::milliseconds{10'000},
                  int max_consecutive_failures = 3)
        : retry_delay_(retry_delay), max_consecutive_failures_(max_consecutive_failures)
    {
    }

    std::chrono::milliseconds retry_delay() const noexcept { return retry_delay_; }

    // One failed os-probe outcome.
    ProbeDecision failed(ProbePhase phase, std::string_view stage)
    {
        ++failures_;
        last_stage_ = std::string(stage);
        if (phase == ProbePhase::startup)
            return {ProbeDecision::Kind::teardown, failures_,
                    "startup check failed at " + last_stage_};
        if (confirmed_probe_stage(stage))
            return {ProbeDecision::Kind::teardown, failures_,
                    "confirmed " + last_stage_ + " mismatch"};
        if (failures_ < max_consecutive_failures_)
            return {ProbeDecision::Kind::retry, failures_,
                    "transient " + last_stage_};
        return {ProbeDecision::Kind::teardown, failures_,
                "unrecovered after " + std::to_string(failures_) + " attempts at " + last_stage_};
    }

    // One successful os-probe outcome. Returns the recovery it just made
    // (attempts > 0) so the caller can log that the session recovered.
    ProbeRecovery passed()
    {
        const ProbeRecovery recovery{failures_, last_stage_};
        failures_ = 0;
        last_stage_.clear();
        return recovery;
    }

    bool degraded() const noexcept { return failures_ != 0; }

private:
    std::chrono::milliseconds retry_delay_;
    int max_consecutive_failures_;
    int failures_ = 0;
    std::string last_stage_;
};

}
