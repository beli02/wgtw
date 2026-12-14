// SPDX-License-Identifier: MIT
// Fixtures for the os-probe supervision policy.
//
// The cases mirror the live incident: a working session lost one periodic
// probe under load and the operator tore the tunnel down. The policy must
// keep such a session up through a short bounded retry window, recover when
// a probe passes again, tear down only after repeated failures, and tear
// down immediately for confirmed route/exit mismatches. Startup stays
// strict. Between probes the session simply keeps running — the policy is
// consulted only on probe outcomes, so "test traffic keeps flowing" is the
// observe/retry decisions, asserted here.
#include "os_probe_policy.hpp"

#include <cstdio>
#include <string>

int failures = 0;
void expect(bool condition, const std::string& label)
{
    if (!condition) {
        std::printf("FAIL: %s\n", label.c_str());
        ++failures;
    }
}

using wgtw::diagnostics::OsProbePolicy;
using wgtw::diagnostics::ProbeDecision;
using wgtw::diagnostics::ProbePhase;

int main()
{
    using Kind = ProbeDecision::Kind;

    // One transient miss must not tear the session down: retry decision,
    // session keeps flowing.
    {
        OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
        const auto decision = policy.failed(ProbePhase::periodic, "peer_ping");
        expect(decision.kind == Kind::retry, "one transient miss stays connected");
        expect(decision.attempt == 1, "first transient miss is attempt 1");
        expect(decision.reason.find("peer_ping") != std::string::npos,
               "transient decision names the failed stage");
        expect(policy.degraded(), "policy reports the degraded window");
    }

    // Recovery: the next probe passes, the window resets, and a later miss
    // starts counting from one again.
    {
        OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
        policy.failed(ProbePhase::periodic, "peer_ping");
        const auto recovery = policy.passed();
        expect(recovery.attempts == 1 && recovery.stage == "peer_ping",
               "recovery reports the attempts and failed stage");
        expect(!policy.degraded(), "recovery clears the degraded window");
        const auto next = policy.failed(ProbePhase::periodic, "public_request");
        expect(next.kind == Kind::retry && next.attempt == 1,
               "window reset: a later miss counts from one");
    }

    // Repeated failures exhaust the bounded window and tear down, naming the
    // stage and the attempts.
    {
        OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
        expect(policy.failed(ProbePhase::periodic, "peer_ping").kind == Kind::retry,
               "attempt 1 retries");
        expect(policy.failed(ProbePhase::periodic, "peer_ping").kind == Kind::retry,
               "attempt 2 retries");
        const auto third = policy.failed(ProbePhase::periodic, "peer_ping");
        expect(third.kind == Kind::teardown, "attempt 3 tears down");
        expect(third.reason.find("3 attempts") != std::string::npos &&
                   third.reason.find("peer_ping") != std::string::npos,
               "teardown names attempts and stage");
    }

    // Confirmed mismatches tear down on the first failure, inside the window
    // or not.
    {
        for (const std::string stage : {"peer_route", "public_route", "public_address"}) {
            OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
            const auto decision = policy.failed(ProbePhase::periodic, stage);
            expect(decision.kind == Kind::teardown,
                   "confirmed " + stage + " mismatch tears down immediately");
            expect(decision.reason.find("confirmed") != std::string::npos,
                   "confirmed decision says so");
        }
        // A confirmed stage also tears down when the window is already open.
        OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
        policy.failed(ProbePhase::periodic, "peer_ping");
        expect(policy.failed(ProbePhase::periodic, "public_address").kind == Kind::teardown,
               "confirmed exit mismatch inside the window tears down");
    }

    // Startup verification stays strict: even a transient-looking stage tears
    // the session down on the first startup failure.
    {
        OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
        const auto decision = policy.failed(ProbePhase::startup, "peer_ping");
        expect(decision.kind == Kind::teardown, "startup failure is strict");
        expect(decision.reason.find("startup") != std::string::npos,
               "startup teardown names the phase");
    }

    // An unrecognized stage is treated as transient, not confirmed.
    {
        OsProbePolicy policy(std::chrono::milliseconds{10'000}, 3);
        expect(policy.failed(ProbePhase::periodic, "unknown").kind == Kind::retry,
               "unknown stage defaults to transient");
    }

    if (failures == 0) {
        std::printf("ok: os-probe policy (transient retry, recovery, bounds, confirmed mismatches, strict startup)\n");
        return 0;
    }
    return 1;
}
