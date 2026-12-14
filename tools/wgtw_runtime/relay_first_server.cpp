// Unprivileged native supervisor for the relay-first shared server: it starts,
// activates and drains the owned wgtw_parallel_mux and wgtw_shared_runtime
// children directly, with no shell, interpreter or privileged helper.
//
// Behavior parity with tools/wgtw_operator/relay_first_server.py (kept as
// rollback): protected base profile, 1..60 lanes, fixed port mapping and
// pacing, public readiness/admission records on stdout, mux lanes activated
// only on authenticated media_ready and deactivated on listening, bounded
// record buffers, child-failure reporting with full child drain, bounded
// SIGINT/SIGTERM shutdown that releases ports and removes owned temporary
// configuration. Shared-engine mode only; an empty profile is rejected before
// any child is launched.
//
// With --integrated the supervisor launches a single wgtw_shared_runtime
// child whose embedded mux plane owns the WG-facing socket; no separate mux
// process is launched and no per-lane localhost hop sockets exist. The same
// readiness/admission records are derived from the child's records; lane
// activation itself happens inside the child.
#include "protected_file.hpp"
#include "relay_first_records.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace {

constexpr unsigned short mux_listen_port = 39211;
constexpr unsigned short mux_peer_port = 39212;
constexpr unsigned media_base_port = 56671;
constexpr std::size_t profile_budget = 16384;
constexpr std::size_t output_chunk = 4096;
constexpr std::size_t pending_budget = 16384;
constexpr long shutdown_millis = 25000;
constexpr long terminate_millis = 2000;
constexpr long kill_millis = 5000;

unsigned lane_port(const unsigned index)
{
    return index < 2 ? 39213u + index : 39400u + index;
}

unsigned media_port(const unsigned index)
{
    return media_base_port + index;
}

std::optional<long> monotonic_millis()
{
    timespec now {};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return std::nullopt;
    return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void emit_line(const std::string& line)
{
    std::fwrite(line.data(), 1, line.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

bool stdout_broken()
{
    return std::ferror(stdout) != 0;
}

class Descriptor {
public:
    Descriptor() = default;
    explicit Descriptor(int value) : value_(value) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    ~Descriptor()
    {
        if (value_ >= 0)
            ::close(value_);
    }
    int get() const { return value_; }
    void reset(int value)
    {
        if (value_ >= 0)
            ::close(value_);
        value_ = value;
    }
    void close()
    {
        if (value_ >= 0) {
            ::close(value_);
            value_ = -1;
        }
    }

private:
    int value_ = -1;
};

volatile std::sig_atomic_t stop_requested = 0;

extern "C" void request_stop(int)
{
    stop_requested = 1;
}

// One owned child process: fork/execv of a single native binary with control
// stdin and record stdout. Supervisor-local; not a process-management
// framework — no restarts, pools or shell invocation.
class Child {
public:
    Child(const std::string& path, const std::vector<std::string>& arguments)
    {
        std::array<int, 2> in {-1, -1}, out {-1, -1};
        if (::pipe(in.data()) != 0 || ::pipe(out.data()) != 0) {
            for (const int fd : in)
                if (fd >= 0)
                    ::close(fd);
            for (const int fd : out)
                if (fd >= 0)
                    ::close(fd);
            spawn_error_ = "pipe";
            return;
        }
        for (const int fd : {in[0], in[1], out[0], out[1]})
            ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        ::fcntl(in[1], F_SETFL, O_NONBLOCK);
        ::fcntl(out[0], F_SETFL, O_NONBLOCK);
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(path.c_str()));
        for (const auto& argument : arguments)
            argv.push_back(const_cast<char*>(argument.c_str()));
        argv.push_back(nullptr);
        const pid_t pid = ::fork();
        if (pid < 0) {
            spawn_error_ = "fork";
            for (const int fd : {in[0], in[1], out[0], out[1]})
                ::close(fd);
            return;
        }
        if (pid == 0) {
            ::setpgid(0, 0);
            for (const int signal_number : {SIGPIPE, SIGINT, SIGTERM, SIGHUP})
                ::signal(signal_number, SIG_DFL);
            const int null_fd = ::open("/dev/null", O_WRONLY);
            if (null_fd < 0 || ::dup2(in[0], STDIN_FILENO) < 0 ||
                ::dup2(out[1], STDOUT_FILENO) < 0 || ::dup2(null_fd, STDERR_FILENO) < 0)
                _exit(126);
            if (null_fd > STDERR_FILENO)
                ::close(null_fd);
            ::execv(path.c_str(), argv.data());
            _exit(127);
        }
        ::setpgid(pid, pid);
        pid_ = pid;
        // Parent keeps the control write end and the record read end; the
        // child-side ends close on exec (FD_CLOEXEC), so no child inherits a
        // sibling's pipes.
        ::close(in[0]);
        ::close(out[1]);
        input_.reset(in[1]);
        output_.reset(out[0]);
    }

    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child()
    {
        // Safety net for exceptional paths; the supervisor's bounded drain
        // normally reaps explicitly.
        if (pid_ <= 0 || reaped_)
            return;
        signal_process(SIGKILL);
        const auto started = monotonic_millis();
        while (started && monotonic_millis().value_or(*started + 251) < *started + 250) {
            if (reap())
                return;
            ::usleep(10000);
        }
    }

    bool ok() const { return spawn_error_.empty(); }
    std::string_view spawn_error() const { return spawn_error_; }
    int output_fd() const { return output_.get(); }

    // One command line; false when the child cannot currently accept it
    // (lost child, full or closed control pipe — broken pipes included).
    // Callers treat false as a child-failure signal or ignore it during
    // shutdown.
    bool send_line(std::string_view line)
    {
        if (input_.get() < 0)
            return false;
        std::string packet_text(line);
        packet_text.push_back('\n');
        std::string_view packet(packet_text);
        while (!packet.empty()) {
            const auto size = ::write(input_.get(), packet.data(), packet.size());
            if (size < 0 && errno == EINTR)
                continue;
            if (size <= 0)
                return false;
            packet.remove_prefix(static_cast<std::size_t>(size));
        }
        return true;
    }

    void signal_process(int signal_number) const
    {
        if (pid_ > 0 && !reaped_) {
            if (::kill(-pid_, signal_number) < 0 && errno == ESRCH)
                ::kill(pid_, signal_number);
        }
    }

    // True once nothing is left to wait for; exit code recorded on first reap.
    bool reap()
    {
        if (pid_ <= 0 || reaped_)
            return true;
        int status = 0;
        const auto result = ::waitpid(pid_, &status, WNOHANG);
        if (result == pid_) {
            if (WIFEXITED(status))
                exit_code_ = WEXITSTATUS(status);
            else if (WIFSIGNALED(status))
                exit_code_ = 128 + WTERMSIG(status);
            reaped_ = true;
        } else if (result < 0 && errno != EINTR) {
            reaped_ = true;
            exit_code_ = -1;
        }
        return reaped_;
    }

    std::optional<int> exit_code() const { return exit_code_; }

private:
    pid_t pid_ = -1;
    Descriptor input_;
    Descriptor output_;
    bool reaped_ = false;
    std::optional<int> exit_code_;
    std::string spawn_error_;
};

std::string_view trimmed(std::string_view line)
{
    const auto begin = line.find_first_not_of(" \t\r");
    if (begin == line.npos)
        return {};
    const auto end = line.find_last_not_of(" \t\r");
    return line.substr(begin, end - begin + 1);
}

// Protected key=value profile, matching the retired Python supervisor: blank
// and '#' lines skipped, first '=' splits, duplicate keys rejected. Values are
// never copied into diagnostics.
std::optional<std::vector<std::pair<std::string, std::string>>> parse_profile(const std::string& data)
{
    std::vector<std::pair<std::string, std::string>> entries;
    std::size_t position = 0;
    while (position <= data.size()) {
        const auto end = data.find('\n', position);
        const std::string_view line = trimmed(std::string_view(data).substr(
            position, end == data.npos ? data.size() - position : end - position));
        if (!line.empty() && line.front() != '#') {
            const auto split = line.find('=');
            if (split == line.npos || split == 0)
                return std::nullopt;
            const std::string key(line.substr(0, split));
            for (const auto& existing : entries)
                if (existing.first == key)
                    return std::nullopt;
            entries.emplace_back(key, std::string(line.substr(split + 1)));
        }
        if (end == data.npos)
            break;
        position = end + 1;
    }
    if (entries.empty())
        return std::nullopt;
    return entries;
}

bool write_lane_config(const std::string& directory, unsigned index,
                       const std::vector<std::pair<std::string, std::string>>& entries)
{
    const std::string path = directory + "/lane-" + std::to_string(index) + ".cfg";
    const Descriptor fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (fd.get() < 0)
        return false;
    std::string text;
    for (const auto& [key, value] : entries) {
        text += key;
        text += '=';
        text += value;
        text += '\n';
    }
    std::size_t written = 0;
    while (written < text.size()) {
        const auto size = ::write(fd.get(), text.data() + written, text.size() - written);
        if (size < 0 && errno == EINTR)
            continue;
        if (size <= 0)
            return false;
        written += static_cast<std::size_t>(size);
    }
    return true;
}

class TemporaryConfiguration {
public:
    bool create(const std::string& parent)
    {
        std::string pattern = parent;
        while (pattern.size() > 1 && pattern.back() == '/')
            pattern.pop_back();
        pattern += "/wgtw-relay-first-XXXXXX";
        std::vector<char> buffer(pattern.begin(), pattern.end());
        buffer.push_back('\0');
        const char* made = ::mkdtemp(buffer.data());
        if (!made)
            return false;
        directory_ = made;
        return true;
    }

    const std::string& directory() const { return directory_; }

    void track(std::string path) { files_.push_back(std::move(path)); }

    // Removes owned lane configuration files and the owned directory.
    bool remove()
    {
        bool clean = true;
        for (const auto& path : files_)
            if (::unlink(path.c_str()) != 0 && errno != ENOENT)
                clean = false;
        files_.clear();
        if (!directory_.empty() && ::rmdir(directory_.c_str()) != 0)
            clean = false;
        directory_.clear();
        return clean;
    }

private:
    std::string directory_;
    std::vector<std::string> files_;
};

std::optional<std::string> resolved_native_binary(const std::string& path)
{
    if (path.empty())
        return std::nullopt;
    char* canonical = ::realpath(path.c_str(), nullptr);
    if (!canonical)
        return std::nullopt;
    std::string result(canonical);
    ::free(canonical);
    struct stat info {};
    if (::stat(result.c_str(), &info) != 0 || !S_ISREG(info.st_mode) || !(info.st_mode & S_IXUSR))
        return std::nullopt;
    return result;
}

class Supervisor {
public:
    Supervisor(unsigned lanes, std::vector<std::pair<std::string, std::string>> profile,
               std::string runtime_path, std::string mux_path, std::string state_parent,
               bool integrated)
        : lanes_(lanes), profile_(std::move(profile)), runtime_path_(std::move(runtime_path)),
          mux_path_(std::move(mux_path)), state_parent_(std::move(state_parent)),
          integrated_(integrated), active_(lanes, 0)
    {
        for (auto& poller : output_fds_) {
            poller = pollfd {};
            poller.fd = -1;
        }
    }

    int run()
    {
        install_signals();
        if (!prepare_configuration() || stdout_broken())
            return finish();
        // The service supervisor launches only native binaries; the integrated
        // mode launches exactly one shared-server child.
        if (!integrated_)
            children_.push_back(std::make_unique<Child>(mux_path_, mux_arguments()));
        children_.push_back(std::make_unique<Child>(runtime_path_, runtime_arguments()));
        runtime_child_ = integrated_ ? 0 : 1;
        for (const auto& child : children_) {
            if (!child->ok()) {
                fail("child_spawn " + std::string(child->spawn_error()));
                return finish();
            }
        }
        for (std::size_t which = 0; which < children_.size(); ++which)
            output_fds_[which].fd = children_[which]->output_fd();
        emit_line("relay_first_listeners_started");
        supervise_loop();
        return finish();
    }

private:
    // Fixed pacing and port mapping, identical to the retired Python
    // supervisor; the integrated runtime receives the same profile through
    // wgtw_mux::deployment_profile.
    std::vector<std::string> mux_arguments() const
    {
        std::vector<std::string> arguments {"--listen", std::to_string(mux_listen_port),
            "--peer", std::to_string(mux_peer_port), "--pace-kib", "247",
            "--burst-bytes", "16384", "--overhead-bytes", "30",
            "--queue-packets", "512", "--queue-bytes", "524288", "--queue-ms", "40"};
        for (unsigned index = 0; index < lanes_; ++index) {
            arguments.push_back("--lane");
            arguments.push_back(std::to_string(lane_port(index)));
        }
        return arguments;
    }

    std::vector<std::string> runtime_arguments() const
    {
        std::vector<std::string> arguments {"server"};
        if (integrated_) {
            arguments.push_back("--integrated");
            arguments.push_back(std::to_string(mux_listen_port) + ":" + std::to_string(mux_peer_port));
        }
        for (const auto& path : config_paths_) {
            arguments.push_back("--config");
            arguments.push_back(path);
        }
        return arguments;
    }

    bool prepare_configuration()
    {
        auto temporary = std::make_unique<TemporaryConfiguration>();
        if (!temporary->create(state_parent_)) {
            fail("temporary_configuration");
            return false;
        }
        state_ = std::move(temporary);
        for (unsigned index = 0; index < lanes_; ++index) {
            const auto entries = lane_entries(index);
            // Ownership is claimed before the write: a failed or partial write
            // must still remove the created file, and remove() tolerates the
            // ENOENT of a file that was never created.
            const std::string path = state_->directory() + "/lane-" + std::to_string(index) + ".cfg";
            state_->track(path);
            if (!write_lane_config(state_->directory(), index, entries)) {
                fail("lane_configuration");
                return false;
            }
            config_paths_.push_back(std::move(path));
        }
        return true;
    }

    // Base profile minus expected_relay_* plus the fixed per-lane overrides,
    // mirroring the retired Python supervisor exactly.
    std::vector<std::pair<std::string, std::string>> lane_entries(unsigned index) const
    {
        std::vector<std::pair<std::string, std::string>> entries;
        const auto assign = [&entries](const std::string& key, const std::string& value) {
            for (auto& existing : entries) {
                if (existing.first == key) {
                    existing.second = value;
                    return;
                }
            }
            entries.emplace_back(key, value);
        };
        for (const auto& [key, value] : profile_) {
            if (key.rfind("expected_relay_", 0) == 0)
                continue;
            entries.emplace_back(key, value);
        }
        assign("relay_first", "on");
        assign("local_bind_port", std::to_string(lane_port(index)));
        assign("wg_peer_port", std::to_string(mux_listen_port));
        assign("server_media_bind_port", std::to_string(media_port(index)));
        return entries;
    }

    void install_signals()
    {
        struct sigaction ignore_pipe {};
        ignore_pipe.sa_handler = SIG_IGN;
        ::sigaction(SIGPIPE, &ignore_pipe, nullptr);
        struct sigaction stop_action {};
        stop_action.sa_handler = request_stop;
        sigemptyset(&stop_action.sa_mask);
        ::sigaction(SIGINT, &stop_action, &previous_[0]);
        ::sigaction(SIGTERM, &stop_action, &previous_[1]);
    }

    void restore_signals() const
    {
        ::sigaction(SIGINT, &previous_[0], nullptr);
        ::sigaction(SIGTERM, &previous_[1], nullptr);
    }

    void supervise_loop()
    {
        std::array<std::string, 2> pending;
        while (!stop_requested && failure_.empty()) {
            for (std::size_t which = 0; which < children_.size(); ++which) {
                if (children_[which]->reap()) {
                    const auto code = children_[which]->exit_code();
                    fail((which == runtime_child_ ? "runtime_exit " : "mux_exit ") +
                         (code ? "code=" + std::to_string(*code) : "code=unknown"));
                    return;
                }
            }
            for (auto& poller : output_fds_) {
                poller.events = POLLIN;
                poller.revents = 0;
            }
            const int ready = ::poll(output_fds_.data(), output_fds_.size(), 200);
            if (ready < 0) {
                if (errno == EINTR)
                    continue;
                fail("output_poll");
                return;
            }
            for (std::size_t which = 0; which < children_.size(); ++which) {
                if (output_fds_[which].fd < 0 || !(output_fds_[which].revents & (POLLIN | POLLHUP)))
                    continue;
                if (!consume_output(which, pending[which],
                                    [this, which](std::string_view line) { dispatch(which, line); }) ||
                    stdout_broken())
                    return;
            }
        }
    }

    // Bounded nonblocking drain: at most 16 chunks per poll event, bounded
    // pending buffer, complete lines handed to the consumer.
    template<typename Sink>
    bool consume_output(std::size_t which, std::string& pending, Sink sink)
    {
        std::array<char, output_chunk> chunk {};
        for (int rounds = 0; rounds < 16; ++rounds) {
            const auto size = ::read(output_fds_[which].fd, chunk.data(), chunk.size());
            if (size < 0 && errno == EINTR)
                continue;
            if (size < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return true;
            if (size < 0) {
                fail("child_output");
                return false;
            }
            if (size == 0) {
                output_fds_[which].fd = -1;
                return true;
            }
            pending.append(chunk.data(), static_cast<std::size_t>(size));
            if (pending.size() > pending_budget) {
                fail("bounded_output");
                return false;
            }
            std::size_t start = 0;
            while (true) {
                const auto end = pending.find('\n', start);
                if (end == pending.npos)
                    break;
                sink(std::string_view(pending).substr(start, end - start));
                if (!failure_.empty())
                    return false;
                start = end + 1;
            }
            pending.erase(0, start);
        }
        return true;
    }

    void dispatch(std::size_t which, std::string_view line)
    {
        // Mux output is drained and bounded but carries no records.
        if (which != runtime_child_)
            return;
        const auto decoded = wgtw::runtime::decode_supervisor_record(line, lanes_);
        switch (decoded.status) {
        case wgtw::runtime::RecordDecode::ignore:
            return;
        case wgtw::runtime::RecordDecode::invalid:
            fail("invalid_record");
            return;
        case wgtw::runtime::RecordDecode::valid:
            break;
        }
        if (decoded.event == "media_ready") {
            if (!send_mux_command(decoded.lane, true))
                return;
            if (!active_[decoded.lane]) {
                active_[decoded.lane] = 1;
                ++active_count_;
            }
            emit_line("lane_admitted index=" + std::to_string(decoded.lane) +
                      " active=" + std::to_string(active_count_));
        } else if (decoded.event == "listening") {
            if (!send_mux_command(decoded.lane, false))
                return;
            if (active_[decoded.lane]) {
                active_[decoded.lane] = 0;
                --active_count_;
            }
            emit_line("listener_ready index=" + std::to_string(decoded.lane));
        } else if (decoded.event == "failed") {
            fail("runtime_failure");
        }
    }

    bool send_mux_command(unsigned lane, bool up)
    {
        // Integrated lanes activate inside the shared runtime; the supervisor
        // still derives its public records from the same events.
        if (integrated_)
            return true;
        const std::string command =
            std::string(up ? "up " : "down ") + std::to_string(lane_port(lane));
        if (!children_[0]->send_line(command)) {
            fail("mux_control_write");
            return false;
        }
        return true;
    }

    void fail(std::string_view reason)
    {
        if (failure_.empty())
            failure_ = std::string(reason);
    }

    int finish()
    {
        drain_children();
        const bool removed = state_ ? state_->remove() : true;
        restore_signals();
        if (!failure_.empty()) {
            std::fprintf(stderr, "relay_first_server_failed reason=%s%s\n", failure_.c_str(),
                         removed ? "" : " cleanup=incomplete");
            std::fflush(stderr);
            return 1;
        }
        if (!removed) {
            std::fprintf(stderr, "relay_first_server_failed reason=temporary_cleanup\n");
            std::fflush(stderr);
            return 1;
        }
        return 0;
    }

    // Stops, drains and reaps both owned children within a bounded deadline:
    // graceful "stop" commands first, then SIGTERM, then SIGKILL. Output is
    // drained (and discarded) throughout so stopping children cannot block on
    // a full record pipe.
    void drain_children()
    {
        for (const auto& child : children_) {
            if (!child->reap())
                child->send_line("stop");
        }
        const auto started = monotonic_millis();
        if (!started) {
            hard_stop_children();
            return;
        }
        const long graceful_end = *started + shutdown_millis;
        const long terminate_end = graceful_end + terminate_millis;
        std::array<char, output_chunk> chunk {};
        while (monotonic_millis().value_or(graceful_end) < graceful_end) {
            if (all_reaped())
                return;
            for (auto& poller : output_fds_) {
                poller.events = POLLIN;
                poller.revents = 0;
            }
            if (::poll(output_fds_.data(), output_fds_.size(), 100) > 0) {
                for (std::size_t which = 0; which < children_.size(); ++which) {
                    if (output_fds_[which].fd >= 0 &&
                        (output_fds_[which].revents & (POLLIN | POLLHUP))) {
                        for (int rounds = 0; rounds < 16; ++rounds) {
                            const auto size =
                                ::read(output_fds_[which].fd, chunk.data(), chunk.size());
                            if (size > 0)
                                continue;
                            if (size == 0)
                                output_fds_[which].fd = -1;
                            break;
                        }
                    }
                }
            }
        }
        for (const auto& child : children_)
            child->signal_process(SIGTERM);
        while (monotonic_millis().value_or(terminate_end) < terminate_end) {
            if (all_reaped())
                return;
            ::usleep(20000);
        }
        hard_stop_children();
    }

    bool all_reaped()
    {
        bool done = true;
        for (const auto& child : children_)
            done = child->reap() && done;
        return done;
    }

    void hard_stop_children()
    {
        for (const auto& child : children_)
            child->signal_process(SIGKILL);
        const auto started = monotonic_millis();
        while (started && monotonic_millis().value_or(kill_millis) < *started + kill_millis) {
            if (all_reaped())
                return;
            ::usleep(10000);
        }
        if (!all_reaped())
            fail("child_reap");
    }

    unsigned lanes_;
    std::vector<std::pair<std::string, std::string>> profile_;
    std::string runtime_path_;
    std::string mux_path_;
    std::string state_parent_;
    bool integrated_ = false;
    std::size_t runtime_child_ = 1;
    std::unique_ptr<TemporaryConfiguration> state_;
    std::vector<std::string> config_paths_;
    std::vector<std::unique_ptr<Child>> children_;
    std::vector<char> active_;
    std::size_t active_count_ = 0;
    std::array<pollfd, 2> output_fds_ {};
    std::array<struct sigaction, 2> previous_ {};
    std::string failure_;
};

void usage()
{
    std::fputs("Usage: wgtw_relay_first_server --config FILE --runtime BIN [--mux BIN] "
               "[--lanes N] [--state-dir DIR] [--integrated]\n",
               stderr);
}

}

int main(int argc, char** argv)
{
    std::optional<std::string> config, runtime, mux, state_dir;
    std::optional<unsigned> lanes;
    bool integrated = false;
    for (int i = 1; i < argc;) {
        const std::string_view option = argv[i];
        if (option == "--integrated" && !integrated) {
            integrated = true;
            ++i;
            continue;
        }
        if (i + 1 >= argc) {
            usage();
            return 2;
        }
        const std::string_view value = argv[i + 1];
        if (value.empty() || value.substr(0, 2) == "--") {
            usage();
            return 2;
        }
        if (option == "--config" && !config)
            config = std::string(value);
        else if (option == "--runtime" && !runtime)
            runtime = std::string(value);
        else if (option == "--mux" && !mux)
            mux = std::string(value);
        else if (option == "--state-dir" && !state_dir)
            state_dir = std::string(value);
        else if (option == "--lanes" && !lanes) {
            if (value.size() > 3 || value.find_first_not_of("0123456789") != value.npos) {
                usage();
                return 2;
            }
            unsigned parsed = 0;
            for (const char c : value)
                parsed = parsed * 10 + static_cast<unsigned>(c - '0');
            if (parsed < 1 || parsed > 60) {
                usage();
                return 2;
            }
            lanes = parsed;
        } else {
            usage();
            return 2;
        }
        i += 2;
    }
    if (!config || !runtime || (!integrated && !mux)) {
        usage();
        return 2;
    }
    if (integrated && mux) {
        usage();
        return 2;
    }
    if (::geteuid() == 0) {
        std::fputs("wgtw_relay_first_server: run under the dedicated unprivileged transport account\n",
                   stderr);
        return 2;
    }
    const auto runtime_path = resolved_native_binary(*runtime);
    if (!runtime_path) {
        std::fputs("wgtw_relay_first_server: native runtime and mux binaries required\n", stderr);
        return 2;
    }
    const auto mux_path = integrated ? std::optional<std::string>() : resolved_native_binary(*mux);
    if (!integrated && !mux_path) {
        std::fputs("wgtw_relay_first_server: native runtime and mux binaries required\n", stderr);
        return 2;
    }
    const auto profile_data = wgtw::runtime::read_private_file(*config, profile_budget);
    if (profile_data.error != wgtw::runtime::FileError::none) {
        std::fprintf(stderr, "relay_first_server_failed reason=protected_profile\n");
        std::fflush(stderr);
        return 1;
    }
    auto profile = parse_profile(profile_data.data);
    if (!profile) {
        std::fprintf(stderr, "relay_first_server_failed reason=profile_syntax\n");
        std::fflush(stderr);
        return 1;
    }
    const std::string state_parent = state_dir ? *state_dir : [] {
        const char* from_environment = ::getenv("TMPDIR");
        return std::string(from_environment && *from_environment ? from_environment : "/tmp");
    }();
    struct stat state_info {};
    if (::stat(state_parent.c_str(), &state_info) != 0 || !S_ISDIR(state_info.st_mode)) {
        std::fprintf(stderr, "relay_first_server_failed reason=state_directory\n");
        std::fflush(stderr);
        return 1;
    }
    Supervisor supervisor(lanes.value_or(40), std::move(*profile), *runtime_path,
                          mux_path ? *mux_path : std::string(), state_parent, integrated);
    return supervisor.run();
}
