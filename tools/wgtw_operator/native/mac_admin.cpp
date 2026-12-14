// Root-owned macOS entry point (one-shot AppleScript elevation path). The
// desktop operator supplies a protected, digest-bound manifest. The leased
// WireGuard helper owns interface cleanup. The activation implementation is
// shared with the wgtw_mac_helper launchd daemon through mac_admin_core.hpp
// so the app mode admits exactly what this CLI admitted.
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <exception>
#include <iostream>
#include <string>

#include "mac_admin_core.hpp"

int main(int argc, char** argv) {
    using namespace wgtw::mac_admin;
    try {
        require(geteuid() == 0 && argc == 3, "administrator_required");
        umask(0077);
        const fs::path base = "/Library/Application Support/WGTW";
        const auto validated = validate_activation(argv[1], argv[2], base);
        std::cout << perform_activation(validated, base).dump() << '\n';
        return 0;
    } catch (const SetupError& error) {
        std::cout << Json{{"error", "Mac_interface_setup_failed"}, {"reason", error.what()}}.dump() << '\n';
        return 1;
    } catch (const std::exception&) {
        std::cout << R"({"error":"Mac_interface_setup_failed"})" << '\n';
        return 1;
    }
}
