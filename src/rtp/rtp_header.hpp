#pragma once

#include <optional>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>
namespace wgtw::rtp {

struct RtpHeader {
    std::uint8_t payload_type;
    std::uint16_t sequence_number;
    std::uint32_t timestamp;
    std::uint32_t ssrc;
};
std::vector<std::byte> wrap_packet(
    const RtpHeader& header,
    std::span<const std::byte> payload
);

std::array<std::byte, 12> encode_header(const RtpHeader& header);

std::optional<std::span<const std::byte>> unwrap_packet(
    std::span<const std::byte> packet
);
}