#include "bootstrap_job.hpp"
#include <array>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

using namespace wgtw;
using namespace std::chrono_literals;
#define CHECK(x)                                                                          \
    do {                                                                                  \
        if (!(x))                                                                         \
            throw std::runtime_error("check failed at line " + std::to_string(__LINE__)); \
    } while (false)
namespace {
const std::array<std::string, 5> bodies = {
    R"({"response":{"token":"fake-anonymous"}})",
    R"({"response":{"user_id":-123,"secret":"fake-preview"}})",
    R"({"response":{"token":"fake-call-token"}})",
    R"({"session_key":"fake-session"})",
    R"({"turn_server":{"username":"fake-user","credential":"fake-password","urls":["turn:203.0.113.42:3478?transport=tcp","turn:198.51.100.42:3478?transport=udp","turn:203.0.113.43:3479?transport=udp"]}})"
};
struct Temporary {
    std::string path;
    Temporary()
    {
        std::array<char, 64> pattern {};
        const std::string base = "/tmp/wgtw-bootstrap-job-XXXXXX";
        std::copy(base.begin(), base.end(), pattern.begin());
        char* dir = ::mkdtemp(pattern.data());
        CHECK(dir);
        path = dir;
        const auto file = path + "/call-link";
        int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
        CHECK(fd >= 0);
        std::string data = "https://vk.ru/call/join/fake-worker-race\n";
        CHECK(::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()));
        CHECK(::close(fd) == 0);
    }
    ~Temporary() { std::filesystem::remove_all(path); }
};
void await_result(runtime::BootstrapJob& job)
{
    auto until = provision::Clock::now() + 3s;
    while (!job.result_ready() && provision::Clock::now() < until)
        std::this_thread::yield();
    CHECK(job.result_ready());
}
runtime::BootstrapJob::Sender sender(std::atomic_int& count)
{
    return [&count](const provision::Request& request, const std::atomic_bool&) {
        const int i = static_cast<int>(request.stage);
        CHECK(i >= 0 && i < 5);
        CHECK(count.fetch_add(1) == i);
        return provision::HttpResult { provision::Error::none, 200, bodies[i] };
    };
}
runtime::BootstrapResult pooled_start(const runtime::BootstrapConfig& config, int expected_requests)
{
    asio::io_context io;
    std::atomic_int requests = 0;
    std::optional<runtime::BootstrapResult> result;
    runtime::BootstrapJob job(io, [&](auto value) { result = std::move(value); }, sender(requests));
    CHECK(job.start(config));
    io.run_until(provision::Clock::now() + 3s);
    CHECK(job.join() && result && requests == expected_requests);
    return std::move(*result);
}

void check_credential_pool(const Temporary& temp, runtime::BootstrapConfig config)
{
    config.credential_pool_dir = temp.path;
    auto first = pooled_start(config, 5);
    CHECK(first.credentials && !first.credential_cache_hit && first.invalidate_credential);
    auto reused = pooled_start(config, 0);
    CHECK(reused.credentials && reused.credential_cache_hit && reused.invalidate_credential);
    first.invalidate_credential(false);
    auto replacement = pooled_start(config, 5);
    CHECK(replacement.credentials && !replacement.credential_cache_hit && replacement.invalidate_credential);

    reused.invalidate_credential(true);
    auto warm = pooled_start(config, 0);
    CHECK(warm.credential_cache_hit);
    replacement.invalidate_credential(true);
    const auto parked = pooled_start(config, 0);
    CHECK(!parked.credentials && parked.error == runtime::BootstrapError::credential_cooldown && parked.failure.code == 486);
    if (first.release_credential) first.release_credential(false);
    if (reused.release_credential) reused.release_credential(true);
    if (replacement.release_credential) replacement.release_credential(true);
    if (warm.release_credential) warm.release_credential(false);

    Temporary failover_temp;
    config.credential_pool_dir = failover_temp.path;
    config.credential_pool_slot = 0;
    auto minted = pooled_start(config, 5);
    CHECK(minted.credentials && minted.relay_endpoint_index == 1);
    std::array<runtime::BootstrapResult, 3> held;
    for (auto& result : held) {
        result = pooled_start(config, 0);
        CHECK(result.credentials && result.relay_endpoint_index == 1);
    }
    auto failed_over = pooled_start(config, 0);
    CHECK(failed_over.credentials && failed_over.relay_endpoint_index == 2);
    if (minted.release_credential) minted.release_credential(false);
    for (auto& result : held)
        if (result.release_credential) result.release_credential(false);
    if (failed_over.release_credential) failed_over.release_credential(false);

    runtime::Config mixed;
    mixed.external_network = true;
    mixed.local_bind_port = 10000;
    mixed.wg_peer_port = 10001;
    mixed.server_media_port = 10002;
    mixed.relay_endpoint_index = 1;
    auto mixed_credentials = *minted.credentials;
    CHECK(runtime::adopt_credentials(mixed, mixed_credentials) == runtime::AdoptionError::none &&
          mixed.turn_host == "198.51.100.42" && mixed.turn_port == 3478);
    mixed.relay_endpoint_index = 2;
    provision::RelayCredentials rejected{
        "new-user", "new-password",
        {{"203.0.113.42", 3478, provision::ControlTransport::tcp},
         {"198.51.100.42", 3478, provision::ControlTransport::udp},
         {"203.0.113.44", 10000, provision::ControlTransport::udp},
         {"203.0.113.43", 3479, provision::ControlTransport::udp}}};
    CHECK(runtime::adopt_credentials(mixed, rejected) == runtime::AdoptionError::invalid_relay);
    mixed.relay_endpoint_index = 3;
    CHECK(runtime::adopt_credentials(mixed, rejected) == runtime::AdoptionError::none &&
          mixed.turn_host == "203.0.113.43");

    std::int64_t ledger_now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    runtime::set_ledger_clock_for_testing([&] { return ledger_now; });
    auto renewed = pooled_start(config, 0);
    CHECK(renewed.credentials && renewed.activate_credential && renewed.renew_credential);
    renewed.activate_credential();
    renewed.renew_credential(120);
    ledger_now += 110;
    auto after_refresh = pooled_start(config, 0);
    CHECK(after_refresh.credentials && after_refresh.credential_cache_hit);
    if (after_refresh.release_credential) after_refresh.release_credential(false);
    if (renewed.release_credential) renewed.release_credential(false);
    runtime::reset_ledger_clock_for_testing();

    Temporary capacity_temp;
    config.credential_pool_dir = capacity_temp.path;
    std::string seats;
    for (int i = 0; i < 68; ++i)
        seats += "seat1 seed-key-" + std::to_string(i) + " generation-" + std::to_string(i) +
                 " token-" + std::to_string(i) + " uncertain 9999999999\n";
    const auto seats_path = capacity_temp.path + "/seats";
    const int seats_fd = ::open(seats_path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(seats_fd >= 0);
    CHECK(::write(seats_fd, seats.data(), seats.size()) == static_cast<ssize_t>(seats.size()));
    CHECK(::close(seats_fd) == 0);
    auto capacity = pooled_start(config, 5);
    CHECK(capacity.credentials);
    const int read_fd = ::open(seats_path.c_str(), O_RDONLY);
    CHECK(read_fd >= 0);
    std::array<char, 32768> saved{};
    const auto saved_size = ::read(read_fd, saved.data(), saved.size());
    CHECK(saved_size > 0 && std::string_view(saved.data(), static_cast<std::size_t>(saved_size)).find("seed-key-0") != std::string_view::npos);
    CHECK(::close(read_fd) == 0);
    if (capacity.release_credential) capacity.release_credential(true);
}

}
int main()
{
    try {
        Temporary temp;
        runtime::BootstrapConfig config { temp.path + "/call-link" };
        asio::io_context io;
        int callbacks = 0;
        std::atomic_int requests = 0;
        runtime::BootstrapJob job(io, [&](runtime::BootstrapResult result) {
            ++callbacks;CHECK(result.error==runtime::BootstrapError::cancelled);CHECK(!result.credentials); }, sender(requests));
        CHECK(job.start(config));
        CHECK(!job.start(config));
        CHECK(!job.join());
        await_result(job);
        CHECK(requests == 5 && callbacks == 0 && !job.drained());
        // Real result computed on worker; completion cannot run until io runs.
        job.cancel();
        job.cancel();
        io.run_until(provision::Clock::now() + 2s);
        CHECK(io.stopped() && callbacks == 1 && job.drained() && job.join());
        CHECK(!job.start(config));
        CHECK(job.join());
        asio::io_context owner_io;
        std::atomic_int owner_requests = 0;
        int stale_callbacks = 0;
        {
            runtime::BootstrapJob owner(owner_io, [&](auto) { ++stale_callbacks; }, sender(owner_requests));
            CHECK(owner.start(config));
            await_result(owner);
            CHECK(owner_requests == 5);
        }
        owner_io.run_until(provision::Clock::now() + 2s);
        CHECK(owner_io.stopped() && stale_callbacks == 0);

        asio::io_context release_io;
        std::atomic_int release_requests = 0;
        bool released_in_callback = false;
        std::unique_ptr<runtime::BootstrapJob> releasing_job;
        // Keep a heap-backed closure alive after releasing the job, as the
        // shared client does before starting its controller.
        releasing_job = std::make_unique<runtime::BootstrapJob>(
            release_io, [&, canary = std::string(128, 'x')](runtime::BootstrapResult result) {
                CHECK(result.credentials);
                releasing_job.reset();
                CHECK(canary == std::string(128, 'x'));
                released_in_callback = true;
            }, sender(release_requests));
        CHECK(releasing_job->start(config));
        release_io.run_until(provision::Clock::now() + 2s);
        CHECK(released_in_callback && !releasing_job && release_requests == 5);

        runtime::Config cfg;
        cfg.turn_host = "127.0.0.1";
        cfg.turn_username = "old";
        provision::RelayCredentials external { "new", "new", { { "203.0.113.42", 3478, provision::ControlTransport::udp } } };
        CHECK(runtime::adopt_credentials(cfg, external) == runtime::AdoptionError::external_relay_not_enabled);
        CHECK(cfg.turn_username == "old");
        external.endpoints[0].transport = provision::ControlTransport::tls;
        CHECK(runtime::adopt_credentials(cfg, external) == runtime::AdoptionError::unsupported_transport);
        CHECK(cfg.turn_username == "old");
        check_credential_pool(temp, config);
        std::cout << "PASS: worker lifecycle, endpoint admission, credential reuse and generation-bound quota cooldown\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
