// Wire protocol between the desktop operator (app mode) and the root-owned
// wgtw_mac_helper launchd daemon. One bounded request per connection; the
// helper closes after answering. The socket lives in a root-owned directory
// and is chmod'ed 0600 + chown'ed to the admin-approved desktop uid, so the
// OS enforces caller identity before any protocol runs; the helper
// re-checks the peer uid with getpeereid().
#pragma once
#include <chrono>
#include <string>

namespace wgtw::mac_helper {

inline constexpr char kInstallDirectory[] = "/Library/Application Support/WGTWMacApp";
inline constexpr char kDefaultSocket[] = "/Library/Application Support/WGTWMacApp/helper.sock";

constexpr std::size_t kLineLimit = 4096;
constexpr std::chrono::seconds kClientTimeout{45};
constexpr std::chrono::seconds kHelperDeadline{40};

inline bool valid_request_line(const std::string& line) {
    if (line.empty() || line.size() > kLineLimit || line.find('\n') != std::string::npos ||
        line.find('\r') != std::string::npos)
        return false;
    const auto space = line.find(' ');
    const auto verb = line.substr(0, space);
    if (verb == "status") return space == std::string::npos;
    if (verb == "activate") {
        // Exactly three tokens: verb, manifest path, 64-hex digest.
        const auto first = line.find(' ');
        if (first == std::string::npos) return false;
        const auto second = line.find(' ', first + 1);
        if (second == std::string::npos) return false;
        const auto third = line.find(' ', second + 1);
        if (third != std::string::npos) return false;
        const auto manifest = line.substr(first + 1, second - first - 1);
        const auto digest = line.substr(second + 1);
        if (manifest.empty() || manifest.size() > 1024 || manifest.find('\0') != std::string::npos)
            return false;
        if (digest.size() != 64) return false;
        for (const auto ch : digest)
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
        return true;
    }
    return false;
}

}
