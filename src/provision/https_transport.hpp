#pragma once
#include "vk_provisioner.hpp"
#include <atomic>

namespace wgtw::provision {
struct HttpResult {
    Error error = Error::none;
    int status = 0;
    std::string body;
};

// Blocking SETUP operation. Run outside the packet IO loop; caller owns and
// joins that work before destroying cancellation storage. No logging, retries,
// redirects, environment proxy, cookies, arbitrary URLs or insecure TLS option.
HttpResult send_https(const Request&, const std::atomic_bool& cancelled);

#ifdef WGTW_PROVISION_TESTING
// Compiled only into the separate local-test library. Original HTTPS hostname
// and certificate verification stay intact; both targets map to IPv4 loopback.
struct TlsFixture {
    unsigned short port;
    std::string ca_file;
};
HttpResult send_fixture_https(const Request&, const std::atomic_bool&, const TlsFixture&);
#endif
} // namespace wgtw::provision
