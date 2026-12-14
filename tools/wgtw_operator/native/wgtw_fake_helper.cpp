// Test double for the wgtw_mac_helper socket protocol: same wire format,
// scripted outcomes, no privileged behavior. Local fixtures only.
//   wgtw_fake_helper --socket PATH --log PATH [--mode success|error|timeout|garbage]
//                     [--peer-uid UID] [--delay-ms N]
// Logs every accepted request line for fixture assertions.
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>

#include "mac_helper_protocol.hpp"

int main(int argc, char** argv) {
    std::string socket_path, log_path, mode = "success";
    uid_t required_uid = static_cast<uid_t>(-1);
    int delay_ms = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "--socket" && i + 1 < argc) socket_path = argv[++i];
        else if (arg == "--log" && i + 1 < argc) log_path = argv[++i];
        else if (arg == "--mode" && i + 1 < argc) mode = argv[++i];
        else if (arg == "--peer-uid" && i + 1 < argc) required_uid = static_cast<uid_t>(std::stoi(argv[++i]));
        else if (arg == "--delay-ms" && i + 1 < argc) delay_ms = std::stoi(argv[++i]);
        else return 2;
    }
    if (socket_path.empty()) return 2;
    signal(SIGPIPE, SIG_IGN);
    const int server = socket(AF_UNIX, SOCK_STREAM, 0);
    if (server < 0) return 1;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socket_path.size() >= sizeof(address.sun_path)) return 1;
    std::strncpy(address.sun_path, socket_path.c_str(), sizeof(address.sun_path) - 1);
    unlink(socket_path.c_str());
    if (bind(server, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) return 1;
    chmod(socket_path.c_str(), 0600);
    if (listen(server, 4) != 0) return 1;
    std::ofstream log(log_path, std::ios::app);
    for (;;) {
        const int connection = accept(server, nullptr, nullptr);
        if (connection < 0) continue;
        uid_t peer_uid = 0, peer_gid = 0;
        const bool identified = getpeereid(connection, &peer_uid, &peer_gid) == 0;
        std::string line;
        char buffer[512];
        for (;;) {
            const auto size = read(connection, buffer, sizeof(buffer));
            if (size <= 0) break;
            line.append(buffer, static_cast<std::size_t>(size));
            if (line.find('\n') != std::string::npos) break;
            if (line.size() > wgtw::mac_helper::kLineLimit) break;
        }
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
        log << peer_uid << ' ' << line << std::endl;
        std::string response = R"({"interface":"utun9","pid":4242,"fake":true})";
        if (mode == "error") response = R"({"error":"activation_failed","reason":"fake_error"})";
        else if (mode == "garbage") response = "not-json-at-all";
        else if (!identified || (required_uid != static_cast<uid_t>(-1) && peer_uid != required_uid))
            response = R"({"error":"unauthorized_caller"})";
        if (delay_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        if (mode != "timeout") {
            response += "\n";
            std::size_t offset = 0;
            while (offset < response.size()) {
                const auto size = write(connection, response.data() + offset, response.size() - offset);
                if (size <= 0) break;
                offset += static_cast<std::size_t>(size);
            }
        }
        close(connection);
    }
}
