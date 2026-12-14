#include "udp/udp_bridge.hpp"
#include <asio.hpp>
#include <iostream>

int main()
{
    asio::io_context io_context;

    wgtw::udp::UdpBridge bridge(
        io_context,
        "127.0.0.1", 40'000,   // WGTW listener (local WireGuard-facing socket)
        "127.0.0.1", 40'002,   // configured local WireGuard peer (immutable)
        "127.0.0.1", 40'001    // fixed transport peer
    );

    try {
        bridge.start();
    } catch (const std::exception& e) {
        std::cerr << "wgtw: failed to start bridge: " << e.what() << "\n";
        return 1;
    }

    io_context.run();
    return 0;
}
