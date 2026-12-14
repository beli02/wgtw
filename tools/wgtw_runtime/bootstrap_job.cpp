#include "bootstrap_job.hpp"
#include "protected_file.hpp"
#include "net/endpoint_policy.hpp"
#include "provision/workspace_provisioner.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <sstream>
#include <stdexcept>
#include <sys/file.h>
#include <cstdlib>
#include <sys/stat.h>
#include <utility>
#include <unistd.h>

namespace wgtw::runtime {
namespace {
    bool new_uuid(std::string& result)
    {
        std::array<unsigned char, 16> bytes {};
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
            return false;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        constexpr char hex[] = "0123456789abcdef";
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            if (i == 4 || i == 6 || i == 8 || i == 10)
                result += '-';
            result += hex[bytes[i] >> 4];
            result += hex[bytes[i] & 15];
        }
        return true;
    }
    // One provisioning loop shared by both invite types: the WorkSpace guest
    // flow and the existing VK call flow expose the same caller-driven
    // contract, so the transport, cancellation and failure mapping are
    // written once.
    template <typename Flow>
    BootstrapResult run_flow(Flow& flow, const std::atomic_bool& cancelled, const BootstrapJob::Sender& sender)
    {
        auto stopped = [&] { return cancelled.load(std::memory_order_relaxed); };
        while (auto request = flow.request(provision::Clock::now())) {
            if (stopped()) {
                flow.abort(provision::Error::cancelled);
                break;
            }
            auto response = sender(*request, cancelled);
            if (stopped()) {
                flow.abort(provision::Error::cancelled);
                break;
            }
            if (response.error != provision::Error::none) {
                if (response.error == provision::Error::http)
                    flow.accept(request->stage, response.status, {}, provision::Clock::now());
                else
                    flow.abort(response.error);
                break;
            }
            flow.accept(request->stage, response.status, response.body, provision::Clock::now());
        }
        if (flow.credentials())
            return { BootstrapError::none, {}, *flow.credentials() };
        const auto failure = flow.failure();
        const auto error = failure.error == provision::Error::cancelled ? BootstrapError::cancelled : failure.error == provision::Error::invalid_input ? BootstrapError::invalid_link
                                                                                                                                                       : BootstrapError::provision;
        return { error, failure, {} };
    }
    BootstrapResult mint_credentials(std::string_view link, provision::Clock::time_point begin,
        std::chrono::milliseconds budget, const std::atomic_bool& cancelled, const BootstrapJob::Sender& sender)
    {
        auto stopped = [&] { return cancelled.load(std::memory_order_relaxed); };
        if (stopped())
            return { BootstrapError::cancelled, {}, {} };
        provision::Identity identity;
        if (!new_uuid(identity.device_id) || !new_uuid(identity.login_device_id))
            return { BootstrapError::identity, {}, {} };
        // Dispatch by validated invite type: a WorkSpace guest invite takes
        // the guest flow; everything else keeps the VK call-link contract.
        if (provision::is_workspace_invite(link)) {
            provision::WorkspaceProvisioner flow(link, std::move(identity), begin, budget);
            return run_flow(flow, cancelled, sender);
        }
        provision::VkProvisioner flow(link, std::move(identity), begin, budget);
        return run_flow(flow, cancelled, sender);
    }
    constexpr std::chrono::seconds opaque_cache_age = std::chrono::minutes(10);
    constexpr std::chrono::seconds expiry_headroom = std::chrono::minutes(30);
    constexpr std::chrono::seconds max_cache_age = std::chrono::hours(24);
    constexpr std::chrono::seconds flood_cooldown = std::chrono::minutes(2);
    constexpr std::size_t cache_cap = 8192;
    constexpr std::size_t seat_cache_cap = 32768;
    constexpr std::size_t seat_record_limit = 128;
    constexpr unsigned slot_limit = 15;

    struct Fd {
        explicit Fd(int fd) : value(fd) {}
        ~Fd() { if (value >= 0) ::close(value); }
        Fd(const Fd&) = delete;
        Fd& operator=(const Fd&) = delete;
        int value;
    };

    [[noreturn]] void pool_error() { throw std::runtime_error("credential_pool_io"); }

    void check_owner(int fd, bool directory)
    {
        struct stat info {};
        if (fd < 0 || ::fstat(fd, &info) != 0 || info.st_uid != ::geteuid() ||
            (info.st_mode & 0077) ||
            (directory ? !S_ISDIR(info.st_mode) : (!S_ISREG(info.st_mode) || info.st_nlink != 1)))
            pool_error();
    }

    int open_pool_directory(const std::string& path)
    {
        Fd fd(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        check_owner(fd.value, true);
        return std::exchange(fd.value, -1);
    }

    int open_pool_lock(int dir, const std::string& name)
    {
        constexpr int flags = O_RDWR | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
        for (int attempt = 0; attempt < 5; ++attempt) {
            Fd fd(::openat(dir, name.c_str(), flags, 0600));
            // Darwin can report ENOENT during simultaneous O_CREAT calls.
            if (fd.value < 0 && (errno == ENOENT || errno == EINTR)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            check_owner(fd.value, false);
            return std::exchange(fd.value, -1);
        }
        pool_error();
    }

    bool lock_before(int fd, provision::Clock::time_point deadline, const std::atomic_bool& cancelled)
    {
        while (!cancelled.load(std::memory_order_relaxed) && provision::Clock::now() < deadline) {
            if (::flock(fd, LOCK_EX | LOCK_NB) == 0)
                return true;
            if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR)
                pool_error();
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    }

    std::string read_pool_file(int dir, const std::string& name, std::size_t cap = cache_cap)
    {
        Fd fd(::openat(dir, name.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
        if (fd.value < 0 && errno == ENOENT)
            return {};
        check_owner(fd.value, false);
        std::string contents;
        std::array<char, 1024> buffer{};
        for (;;) {
            const auto n = ::read(fd.value, buffer.data(), buffer.size());
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0)
                pool_error();
            if (n == 0)
                return contents;
            if (static_cast<std::size_t>(n) > cap - contents.size())
                pool_error();
            contents.append(buffer.data(), static_cast<std::size_t>(n));
        }
    }

    void write_pool_file(int dir, const std::string& name, std::string_view contents,
                         std::size_t cap = cache_cap)
    {
        if (contents.size() > cap)
            pool_error();
        const auto temporary = "." + name + ".pending";
        // The caller holds this record's lock. Reclaim any interrupted write.
        if (::unlinkat(dir, temporary.c_str(), 0) != 0 && errno != ENOENT)
            pool_error();
        Fd fd(::openat(dir, temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (fd.value < 0)
            pool_error();
        while (!contents.empty()) {
            const auto n = ::write(fd.value, contents.data(), contents.size());
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            contents.remove_prefix(static_cast<std::size_t>(n));
        }
        if (contents.empty() && ::renameat(dir, temporary.c_str(), dir, name.c_str()) == 0)
            return;
        ::unlinkat(dir, temporary.c_str(), 0);
        pool_error();
    }

    std::string link_digest(std::string_view link)
    {
        // Both accepted hostnames refer to the same call. Keep the full URI
        // shape in the digest so malformed input cannot match a valid link.
        constexpr std::string_view alternative = "https://vk.com/call/join/";
        std::string canonical;
        if (link.starts_with(alternative)) {
            canonical = "https://vk.ru/call/join/";
            canonical += link.substr(alternative.size());
            link = canonical;
        }
        std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
        if (!SHA256(reinterpret_cast<const unsigned char*>(link.data()), link.size(), digest.data()))
            pool_error();
        constexpr char hex[] = "0123456789abcdef";
        std::string result;
        for (const auto byte : digest) {
            result += hex[byte >> 4];
            result += hex[byte & 15];
        }
        return result;
    }

    struct SeatRecord {
        std::string key, generation, token, state;
        std::int64_t expiry = 0;
    };
    struct SeatReservation {
        std::string directory, key, generation, token;
        unsigned endpoint_index = 0;
    };
    constexpr std::size_t seat_limit = 4;
    constexpr std::chrono::seconds seat_ttl = std::chrono::minutes(10);
    std::string relay_uri(const provision::RelayEndpoint&);
    std::int64_t real_wall_seconds()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
    std::function<std::int64_t()> ledger_clock = real_wall_seconds;
    std::int64_t wall_seconds() { return ledger_clock(); }

    std::vector<SeatRecord> read_ledger(int dir)
    {
        std::vector<SeatRecord> records;
        std::istringstream input(read_pool_file(dir, "seats", seat_cache_cap));
        SeatRecord record;
        std::string version;
        while (input >> version >> record.key >> record.generation >> record.token >> record.state >> record.expiry) {
            if (version != "seat1" || record.key.empty() || record.generation.empty() ||
                record.token.empty() || (record.state != "pending" && record.state != "active" &&
                                         record.state != "uncertain" && record.state != "released") ||
                records.size() == seat_record_limit)
                pool_error();
            records.push_back(std::move(record));
            record = {};
        }
        return records;
    }

    void write_ledger(int dir, const std::vector<SeatRecord>& records)
    {
        std::ostringstream output;
        for (const auto& record : records)
            output << "seat1 " << record.key << ' ' << record.generation << ' ' << record.token << ' '
                   << record.state << ' ' << record.expiry << '\n';
        const auto serialized = output.str();
        if (records.size() > seat_record_limit || serialized.size() > seat_cache_cap)
            pool_error();
        write_pool_file(dir, "seats", serialized, seat_cache_cap);
    }

    std::string seat_key(const std::string& identity, const provision::RelayEndpoint& endpoint)
    {
        return link_digest(identity + "|" + relay_uri(endpoint));
    }

    std::optional<SeatReservation> reserve_seat(const std::string& directory,
        const provision::RelayCredentials& credentials, std::string_view generation,
        unsigned preferred_endpoint)
    {
        Fd dir(open_pool_directory(directory));
        Fd lock(open_pool_lock(dir.value, "seats.lock"));
        const std::atomic_bool cancelled{false};
        if (!lock_before(lock.value, provision::Clock::now() + std::chrono::milliseconds(200), cancelled))
            return {};
        auto records = read_ledger(dir.value);
        const auto now = wall_seconds();
        records.erase(std::remove_if(records.begin(), records.end(), [&](const SeatRecord& record) {
            return record.expiry <= now;
        }), records.end());
        std::vector<unsigned> candidates;
        for (unsigned offset = 0; offset < credentials.endpoints.size(); ++offset) {
            const auto index = (preferred_endpoint + offset) % credentials.endpoints.size();
            if (credentials.endpoints[index].transport == provision::ControlTransport::udp)
                candidates.push_back(index);
        }
        for (const auto index : candidates) {
            const auto key = seat_key(credentials.username, credentials.endpoints[index]);
            const auto seats = std::count_if(records.begin(), records.end(), [&](const SeatRecord& record) {
                return record.key == key && record.state != "released";
            });
            if (seats >= static_cast<std::ptrdiff_t>(seat_limit))
                continue;
            std::string token;
            if (!new_uuid(token))
                pool_error();
            if (records.size() >= seat_record_limit)
                return {};
            SeatRecord pending{key, std::string(generation), token, "pending", now + seat_ttl.count()};
            std::ostringstream serialized;
            for (const auto& record : records)
                serialized << "seat1 " << record.key << ' ' << record.generation << ' ' << record.token << ' '
                           << record.state << ' ' << record.expiry << '\n';
            serialized << "seat1 " << pending.key << ' ' << pending.generation << ' ' << pending.token << ' '
                       << pending.state << ' ' << pending.expiry << '\n';
            if (serialized.str().size() > seat_cache_cap)
                return {};
            records.push_back(std::move(pending));
            write_ledger(dir.value, records);
            return SeatReservation{directory, key, std::string(generation), token, index};
        }
        write_ledger(dir.value, records);
        return {};
    }

    void activate_seat(const SeatReservation& reservation)
    {
        Fd dir(open_pool_directory(reservation.directory));
        Fd lock(open_pool_lock(dir.value, "seats.lock"));
        const std::atomic_bool cancelled{false};
        if (!lock_before(lock.value, provision::Clock::now() + std::chrono::milliseconds(200), cancelled))
            pool_error();
        auto records = read_ledger(dir.value);
        bool found = false;
        for (auto& record : records) {
            if (record.token == reservation.token && record.generation == reservation.generation) {
                record.state = "active";
                found = true;
                break;
            }
        }
        if (!found)
            pool_error();
        write_ledger(dir.value, records);
    }

    void renew_seat(const SeatReservation& reservation, unsigned lifetime)
    {
        if (!lifetime)
            return;
        Fd dir(open_pool_directory(reservation.directory));
        Fd lock(open_pool_lock(dir.value, "seats.lock"));
        const std::atomic_bool cancelled{false};
        if (!lock_before(lock.value, provision::Clock::now() + std::chrono::milliseconds(200), cancelled))
            pool_error();
        auto records = read_ledger(dir.value);
        bool found = false;
        for (auto& record : records) {
            if (record.token == reservation.token && record.generation == reservation.generation) {
                if (record.state != "active")
                    pool_error();
                record.expiry = wall_seconds() + lifetime;
                found = true;
                break;
            }
        }
        if (!found)
            pool_error();
        write_ledger(dir.value, records);
    }

    void release_seat(const SeatReservation& reservation, bool uncertain) noexcept
    {
        try {
            Fd dir(open_pool_directory(reservation.directory));
            Fd lock(open_pool_lock(dir.value, "seats.lock"));
            const std::atomic_bool cancelled{false};
            if (!lock_before(lock.value, provision::Clock::now() + std::chrono::milliseconds(200), cancelled))
                return;
            auto records = read_ledger(dir.value);
            bool found = false;
            for (auto& record : records) {
                if (record.token == reservation.token) {
                    if (record.generation != reservation.generation)
                        return;
                    found = true;
                    record.state = uncertain ? "uncertain" : "released";
                    record.expiry = wall_seconds() + (uncertain ? seat_ttl.count() : 1);
                    break;
                }
            }
            if (found)
                write_ledger(dir.value, records);
        } catch (...) {
        }
    }

    bool fresh(std::int64_t issued, std::chrono::seconds max_age)
    {
        const auto now = wall_seconds();
        return issued > 0 && issued <= now && now - issued < max_age.count();
    }

    bool usable_record(std::string_view username, std::int64_t issued)
    {
        if (!fresh(issued, max_cache_age))
            return false;
        const auto colon = username.find(':');
        if (colon == username.npos || colon == 0 || colon + 1 == username.size())
            return fresh(issued, opaque_cache_age);
        const auto prefix = username.substr(0, colon);
        if (!std::all_of(prefix.begin(), prefix.end(), [](char c) { return c >= '0' && c <= '9'; }))
            return fresh(issued, opaque_cache_age);

        std::int64_t expiry = 0;
        const auto parsed = std::from_chars(prefix.data(), prefix.data() + prefix.size(), expiry);
        return parsed.ec == std::errc{} && expiry > wall_seconds() + expiry_headroom.count();
    }

    std::string relay_uri(const provision::RelayEndpoint& endpoint)
    {
        using Transport = provision::ControlTransport;
        const auto scheme = endpoint.transport == Transport::tls ? "turns:" : "turn:";
        const auto query = endpoint.transport == Transport::tcp ? "?transport=tcp" : "";
        return scheme + endpoint.host + ":" + std::to_string(endpoint.port) + query;
    }

    std::optional<provision::RelayCredentials> decode_record(const std::string& body, const std::string& digest,
        std::string& generation)
    {
        std::istringstream input(body);
        std::string version, record_digest;
        std::int64_t issued = 0;
        provision::RelayCredentials credentials;
        if (!(input >> version >> record_digest >> generation >> issued >> credentials.username >> credentials.password) ||
            version != "wgtw1" || record_digest != digest || generation.size() != 36 ||
            !usable_record(credentials.username, issued))
            return {};
        std::string uri;
        while (input >> uri) {
            auto endpoint = provision::parse_relay_uri(uri);
            if (!endpoint || credentials.endpoints.size() == 8)
                return {};
            credentials.endpoints.push_back(std::move(*endpoint));
        }
        if (credentials.endpoints.empty())
            return {};
        return credentials;
    }

    void invalidate_record(const std::string& directory, const std::string& slot, const std::string& generation,
        bool quota) noexcept
    {
        try {
            Fd dir(open_pool_directory(directory));
            Fd lock(open_pool_lock(dir.value, slot + ".lock"));
            const std::atomic_bool cancelled{false};
            if (!lock_before(lock.value, provision::Clock::now() + std::chrono::milliseconds(100), cancelled))
                return;
            std::istringstream input(read_pool_file(dir.value, slot));
            std::string version, digest, recorded_generation;
            if (!(input >> version >> digest >> recorded_generation) || version != "wgtw1" ||
                recorded_generation != generation)
                return;
            if (quota)
                write_pool_file(dir.value, slot, "park1 " + digest + " " + std::to_string(wall_seconds()) + "\n");
            else
                ::unlinkat(dir.value, slot.c_str(), 0);
        } catch (...) {
        } // Teardown must remain safe if the private cache has disappeared.
    }

    BootstrapResult pooled_credentials(const BootstrapConfig& config, std::string_view link, provision::Clock::time_point begin,
        const std::atomic_bool& cancelled, const BootstrapJob::Sender& sender)
    {
        if (config.credential_pool_slot >= slot_limit)
            pool_error();
        const auto deadline = begin + config.budget;
        const auto lock_failed = [&]() -> BootstrapResult {
            if (cancelled.load(std::memory_order_relaxed))
                return { BootstrapError::cancelled, {}, {} };
            return { BootstrapError::provision, {provision::Error::timeout, provision::Stage::anonymous_token, 0}, {} };
        };
        const auto slot = "slot-" + std::to_string(config.credential_pool_slot);
        const auto digest = link_digest(link);
        Fd dir(open_pool_directory(config.credential_pool_dir));
        Fd slot_lock(open_pool_lock(dir.value, slot + ".lock"));
        if (!lock_before(slot_lock.value, deadline, cancelled))
            return lock_failed();
        const auto invalidator = [&](const std::string& generation) {
            return [directory = config.credential_pool_dir, slot, generation](bool quota) noexcept {
                invalidate_record(directory, slot, generation, quota);
            };
        };
        const auto cooling_down = [](int code) -> BootstrapResult {
            return { BootstrapError::credential_cooldown, {provision::Error::provider_rejected, provision::Stage::failed, code}, {} };
        };
        const auto record_body = read_pool_file(dir.value, slot);
        std::string generation;
        if (auto credentials = decode_record(record_body, digest, generation)) {
            auto reservation = reserve_seat(config.credential_pool_dir, *credentials, generation,
                                           config.credential_pool_slot);
            if (!reservation)
                // Local seat exhaustion: no provider request failed here, so the
                // record must not read as a provider rejection (stage=complete,
                // reason=none, code=0 matches other local-failure records).
                return { BootstrapError::seat_unavailable,
                    {provision::Error::none, provision::Stage::complete, 0}, {} };
            BootstrapResult result{BootstrapError::none, {}, std::move(credentials), true, invalidator(generation)};
            result.relay_endpoint_index = reservation->endpoint_index;
            result.activate_credential = [reservation = *reservation] { activate_seat(reservation); };
            result.renew_credential = [reservation = *reservation](unsigned lifetime) {
                renew_seat(reservation, lifetime);
            };
            result.release_credential = [reservation = *reservation](bool uncertain) noexcept {
                release_seat(reservation, uncertain);
            };
            return result;
        }
        std::istringstream parked_slot(record_body);
        std::string marker, parked_link;
        std::int64_t parked_at = 0;
        if (parked_slot >> marker >> parked_link >> parked_at && marker == "park1" &&
            parked_link == digest && fresh(parked_at, flood_cooldown))
            return cooling_down(486);

        // Serialize the cold request path independently of warm cache hits.
        Fd mint_lock(open_pool_lock(dir.value, "mint.lock"));
        if (!lock_before(mint_lock.value, deadline, cancelled))
            return lock_failed();
        std::istringstream cooldown(read_pool_file(dir.value, "cooldown"));
        std::int64_t rejected_at = 0;
        std::string rejected_link;
        if (cooldown >> rejected_at >> rejected_link && rejected_link == digest && fresh(rejected_at, flood_cooldown))
            return cooling_down(9);

        auto result = mint_credentials(link, begin, config.budget, cancelled, sender);
        if (result.failure.error == provision::Error::provider_rejected && result.failure.code == 9)
            write_pool_file(dir.value, "cooldown", std::to_string(wall_seconds()) + " " + digest + "\n");
        if (!result.credentials)
            return result;

        generation.clear();
        if (!new_uuid(generation))
            pool_error();
        const auto& credential = *result.credentials;
        std::ostringstream record;
        record << "wgtw1 " << digest << ' ' << generation << ' ' << wall_seconds() << '\n'
               << credential.username << '\n' << credential.password << '\n';
        for (const auto& endpoint : credential.endpoints)
            record << relay_uri(endpoint) << '\n';
        write_pool_file(dir.value, slot, record.str());
        result.invalidate_credential = invalidator(generation);
        if (auto reservation = reserve_seat(config.credential_pool_dir, *result.credentials, generation,
                                            config.credential_pool_slot)) {
            result.relay_endpoint_index = reservation->endpoint_index;
            result.activate_credential = [reservation = *reservation] { activate_seat(reservation); };
            result.renew_credential = [reservation = *reservation](unsigned lifetime) {
                renew_seat(reservation, lifetime);
            };
            result.release_credential = [reservation = *reservation](bool uncertain) noexcept {
                release_seat(reservation, uncertain);
            };
        } else {
            // Minted credentials exist but no seat could be reserved: a local
            // pool condition, not a provider rejection.
            result.error = BootstrapError::seat_unavailable;
            result.failure = {provision::Error::none, provision::Stage::complete, 0};
            result.credentials.reset();
        }
        return result;
    }

    BootstrapResult provision_link(const BootstrapConfig& config, const std::atomic_bool& cancelled, const BootstrapJob::Sender& sender)
    {
        const auto begin = provision::Clock::now();
        if (cancelled.load(std::memory_order_relaxed))
            return { BootstrapError::cancelled, {}, {} };
        auto file = read_private_file(config.call_link_file, 2048);
        if (file.error != FileError::none) {
            const auto error = file.error == FileError::permission ? BootstrapError::input_permission : file.error == FileError::limit ? BootstrapError::input_limit : BootstrapError::input_file;
            return { error, {}, {} };
        }
        if (file.data.ends_with("\r\n"))
            file.data.resize(file.data.size() - 2);
        else if (file.data.ends_with('\n'))
            file.data.pop_back();
        if (config.credential_pool_dir.empty())
            return mint_credentials(file.data, begin, config.budget, cancelled, sender);
        return pooled_credentials(config, file.data, begin, cancelled, sender);
    }

}
struct BootstrapJob::State {
    std::atomic_bool cancelled = false, finished = false;
    bool active = true, delivered = false;
    Completion completion;
};
BootstrapJob::BootstrapJob(asio::io_context& io, Completion completion, Sender sender)
    : io_(io),
      state_(std::make_shared<State>()),
      sender_(std::move(sender))
{
    state_->completion = std::move(completion);
}
BootstrapJob::~BootstrapJob()
{
    cancel();
    if (worker_.joinable())
        worker_.join();
    state_->active = false;
    state_->completion = {};
}
bool BootstrapJob::start(BootstrapConfig config)
{
    if (started_ || state_->cancelled.load())
        return false;
    started_ = true;
    auto work = asio::make_work_guard(io_);
    try {
        worker_ = std::thread([state = state_, sender = std::move(sender_), config = std::move(config), executor = io_.get_executor(), work = std::move(work)]() mutable {
            BootstrapResult result;
            try {
                result = provision_link(config, state->cancelled, sender);
            } catch (...) {
                result.error = BootstrapError::internal;
                result.credentials.reset();
            }
            state->finished.store(true, std::memory_order_release);
            try {
                asio::post(executor, [state, result = std::move(result), work = std::move(work)]() mutable {
                    state->delivered = true;
                    if (state->cancelled.load()) {
                        result.error = BootstrapError::cancelled;
                        result.credentials.reset();
                    }
                    // The owner may release the job in this callback.
                    auto completion = std::move(state->completion);
                    if (state->active && completion)
                        completion(std::move(result));
                    work.reset();
                });
            } catch (...) {
            } // Lost completion makes drained() fail; never report success.
        });
    } catch (...) {
        state_->finished = true;
        state_->delivered = true;
        return false;
    }
    return true;
}
void BootstrapJob::cancel() noexcept { state_->cancelled.store(true, std::memory_order_relaxed); }
bool BootstrapJob::drained() const noexcept { return state_->finished.load(std::memory_order_acquire) && state_->delivered; }
bool BootstrapJob::result_ready() const noexcept { return state_->finished.load(std::memory_order_acquire); }
bool BootstrapJob::join()
{
    if (!drained())
        return false;
    if (worker_.joinable())
        worker_.join();
    return true;
}
AdoptionError adopt_credentials(Config& config, provision::RelayCredentials credentials)
{
    std::vector<std::pair<unsigned, const provision::RelayEndpoint*>> eligible;
    bool saw_udp=false, saw_dns=false, saw_policy=false;
    for (const auto& candidate : credentials.endpoints) {
        if (candidate.transport != provision::ControlTransport::udp)
            continue;
        saw_udp=true;
        if (!config.external_network && candidate.host!="127.0.0.1")
            continue;
        asio::error_code address_error;
        const auto address=asio::ip::make_address(candidate.host,address_error);
        if (address_error) {
            saw_dns=true;
            continue;
        }
        if (!net::peer_allowed(address,config.external_network))
            continue;
        if (!candidate.port || candidate.port == config.local_bind_port ||
            candidate.port == config.wg_peer_port || candidate.port == config.server_media_port)
            continue;
        eligible.push_back({static_cast<unsigned>(&candidate - credentials.endpoints.data()), &candidate});
        saw_policy=true;
    }
    if (eligible.empty() && !saw_udp)
        return AdoptionError::unsupported_transport;
    if (eligible.empty()) {
        if (!config.external_network && !saw_policy)
            return AdoptionError::external_relay_not_enabled;
        if (saw_dns)
            return AdoptionError::relay_dns_not_enabled;
        return AdoptionError::invalid_relay;
    }
    const auto selected = std::find_if(eligible.begin(), eligible.end(),
        [&](const auto& candidate) { return candidate.first == config.relay_endpoint_index; });
    if (selected == eligible.end())
        return AdoptionError::invalid_relay;
    const auto* endpoint=selected->second;
    auto valid_text = [](const std::string& s) { return !s.empty() && s.size() <= 1024 && std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 33 && c <= 126; }); };
    if (!endpoint->port || endpoint->port == config.local_bind_port || endpoint->port == config.wg_peer_port || endpoint->port == config.server_media_port || !valid_text(credentials.username) || !valid_text(credentials.password))
        return AdoptionError::invalid_relay;
    config.turn_host = endpoint->host;
    config.turn_port = endpoint->port;
    config.turn_username = std::move(credentials.username);
    config.turn_password = std::move(credentials.password);
    return AdoptionError::none;
}
void set_ledger_clock_for_testing(std::function<std::int64_t()> clock)
{
    ledger_clock = std::move(clock);
}
void reset_ledger_clock_for_testing()
{
    ledger_clock = real_wall_seconds;
}
const char* bootstrap_error_name(BootstrapError error) noexcept
{
    switch (error) {
#define E(n)                \
    case BootstrapError::n: \
        return #n
        E(none);
        E(input_file);
        E(input_permission);
        E(input_limit);
        E(invalid_link);
        E(identity);
        E(provision);
        E(credential_cooldown);
        E(seat_unavailable);
        E(cancelled);
        E(internal);
#undef E
    }
    return "invalid";
}
const char* adoption_error_name(AdoptionError error) noexcept
{
    switch (error) {
#define E(n)               \
    case AdoptionError::n: \
        return #n
        E(none);
        E(unsupported_transport);
        E(external_relay_not_enabled);
        E(relay_dns_not_enabled);
        E(invalid_relay);
#undef E
    }
    return "invalid";
}
}
