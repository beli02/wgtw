#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace wgtw::turn {
// Bounds/shape/observed-transaction checks before reTurn. The dependency still
// owns HMAC verification and active-request state; SRTP/DTLS own media auth.
class TurnIngress {
public:
    void observe_request(std::span<const std::byte>);
    void set_channel(std::uint16_t channel) noexcept { channel_ = channel; }
    // Accepted frame length, excluding optional UDP ChannelData padding.
    std::optional<std::size_t> inspect(std::span<const std::byte>, bool* over_cap = nullptr) const;

private:
    struct Request {
        std::array<std::byte, 12> id {};
        std::uint16_t method = 0;
        bool valid = false;
    };
    std::array<Request, 8> requests_ {};
    std::size_t next_ = 0;
    std::uint16_t channel_ = 0;
};
}
