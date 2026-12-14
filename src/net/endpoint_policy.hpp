#pragma once
#include <asio.hpp>
#include <string>

namespace wgtw::net {
// Operator-selected IPv4 only. This is address policy, never authentication.
// Private/loopback destinations are permitted only when explicitly configured;
// a provider response still passes its own stricter URI validation first.
inline bool unicast_v4(const asio::ip::address& address)
{
    if (!address.is_v4())
        return false;
    const auto first = address.to_v4().to_bytes()[0];
    return first != 0 && first < 224;
}
inline bool peer_allowed(const asio::ip::address& address, bool external)
{
    return external ? unicast_v4(address) : address == asio::ip::make_address("127.0.0.1");
}
inline bool bind_allowed(const asio::ip::address& address, bool external)
{
    return external ? (address.is_v4() && (address.is_unspecified() || unicast_v4(address))) : peer_allowed(address, false);
}
inline bool parse_address(const std::string& text, asio::ip::address& address, bool external, bool bind = false)
{
    asio::error_code error;
    address = asio::ip::make_address(text, error);
    return !error && address.to_string() == text && (bind ? bind_allowed(address, external) : peer_allowed(address, external));
}
}
