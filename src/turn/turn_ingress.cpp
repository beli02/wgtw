#include "turn_ingress.hpp"
#include <algorithm>

namespace wgtw::turn {
namespace {
    unsigned u8(std::byte b) { return std::to_integer<unsigned>(b); }
    std::uint16_t u16(std::span<const std::byte> p, std::size_t i) { return static_cast<std::uint16_t>((u8(p[i]) << 8) | u8(p[i + 1])); }
    std::uint16_t method(std::uint16_t type) { return (type & 15) | ((type & 0xe0) >> 1) | ((type & 0x3e00) >> 2); }
    unsigned message_class(std::uint16_t type) { return ((type & 0x10) >> 4) | ((type & 0x100) >> 7); }
    bool stun_header(std::span<const std::byte> p)
    {
        return p.size() >= 20 && p.size() <= 4096 && u8(p[0]) <= 3 && p[4] == std::byte { 0x21 } && p[5] == std::byte { 0x12 } && p[6] == std::byte { 0xa4 } && p[7] == std::byte { 0x42 } && (u16(p, 2) % 4) == 0 && p.size() == 20 + static_cast<std::size_t>(u16(p, 2));
    }
}
void TurnIngress::observe_request(std::span<const std::byte> packet)
{
    if (!stun_header(packet) || message_class(u16(packet, 0)) != 0)
        return;
    const auto m = method(u16(packet, 0));
    for (const auto& request : requests_)
        if (request.valid && request.method == m && std::equal(request.id.begin(), request.id.end(), packet.begin() + 8))
            return;
    auto& entry = requests_[next_++ % requests_.size()];
    entry.valid = true;
    entry.method = m;
    std::copy_n(packet.begin() + 8, 12, entry.id.begin());
}
std::optional<std::size_t> TurnIngress::inspect(std::span<const std::byte> packet, bool* over_cap) const
{
    if (over_cap)
        *over_cap = false;
    if (packet.size() < 4 || packet.size() > 4096)
        return {};
    const auto type = u16(packet, 0);
    if (type >= 0x4000 && type <= 0x4fff) {
        const auto size = static_cast<std::size_t>(u16(packet, 2));
        const auto total = 4 + size;
        if (!channel_ || type != channel_ || size == 0 || total > packet.size())
            return {};
        const auto padded = (total + 3) & ~std::size_t(3);
        if (packet.size() != total && packet.size() != padded)
            return {};
        if (size > 1200) {
            if (over_cap)
                *over_cap = true;
            return {};
        }
        return total;
    }
    if (!stun_header(packet))
        return {};
    const auto kind = message_class(type);
    const auto m = method(type);
    if (kind == 2 || kind == 3) {
        if (!std::any_of(requests_.begin(), requests_.end(), [&](const auto& r) { return r.valid && r.method == m && std::equal(r.id.begin(), r.id.end(), packet.begin() + 8); }))
            return {};
    } else if (kind != 1 || m != 7)
        return {};
    bool integrity = false, peer = false, data = false;
    unsigned error_code = 0, seen = 0, count = 0;
    for (std::size_t offset = 20; offset < packet.size();) {
        if (++count > 128 || packet.size() - offset < 4)
            return {};
        const auto attribute = u16(packet, offset), length = u16(packet, offset + 2);
        const auto end = offset + 4 + length, padded = (end + 3) & ~std::size_t(3);
        if (end > packet.size() || padded > packet.size())
            return {};
        if (integrity && attribute != 0x8028)
            return {}; // No unauthenticated suffix attributes.
        unsigned unique = 0;
        switch (attribute) {
        case 0x0008:
            unique = 1;
            integrity = true;
            if (length != 20)
                return {};
            break;
        case 0x0009:
            unique = 2;
            if (length < 4)
                return {};
            error_code = (u8(packet[offset + 6]) & 7) * 100 + u8(packet[offset + 7]);
            if (error_code < 300 || error_code > 699)
                return {};
            break;
        case 0x000d:
            unique = 4;
            if (length != 4)
                return {};
            break;
        case 0x0012:
        case 0x0016:
        case 0x0020:
            unique = attribute == 0x0012 ? 8 : attribute == 0x0016 ? 16
                                                                   : 32;
            if (length != 8 || packet[offset + 4] != std::byte { 0 } || packet[offset + 5] != std::byte { 1 })
                return {};
            if (attribute == 0x0012)
                peer = true;
            break;
        case 0x0013:
            unique = 64;
            data = true;
            if (length > 1200) {
                if (over_cap)
                    *over_cap = true;
                return {};
            }
            if (length == 0)
                return {};
            break;
        case 0x0014:
            unique = 128;
            if (length == 0 || length > 512)
                return {};
            break;
        case 0x0015:
            unique = 256;
            if (length == 0 || length > 1024)
                return {};
            break;
        case 0x8028:
            unique = 512;
            if (length != 4 || padded != packet.size())
                return {};
            break;
        default:
            break;
        }
        if (unique && (seen & unique))
            return {};
        seen |= unique;
        offset = padded;
    }
    // STUN Binding can return an unauthenticated reflexive address. Only an
    // observed Binding transaction with a bounded IPv4 XOR-MAPPED-ADDRESS may
    // pass this exception; it cannot allocate, renew, admit or route a peer.
    if (kind == 2 && !integrity && !(m == 1 && (seen & 32)))
        return {};
    // Refresh success must explicitly acknowledge the allocation lifetime.
    if (kind == 2 && m == 4 && !(seen & 4))
        return {};
    if (kind == 3 && (!error_code || (!integrity && error_code != 401 && error_code != 438)))
        return {};
    if (kind == 1 && (!peer || !data))
        return {};
    return packet.size();
}
}
