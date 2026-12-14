#include "rtp_header.hpp"

namespace wgtw::rtp {

std::vector<std::byte> wrap_packet(
    const RtpHeader& header,
    std::span<const std::byte> payload
)
{
    const auto header_bytes = encode_header(header);

    std::vector<std::byte> packet;
    packet.reserve(header_bytes.size() + payload.size());
    packet.insert(packet.end(), header_bytes.begin(), header_bytes.end());
    packet.insert(packet.end(), payload.begin(), payload.end());
    return packet;
}

std::optional<std::span<const std::byte>> unwrap_packet(
    std::span<const std::byte> packet
)
{
    if (packet.size() < 12){
        return std::nullopt;
    }
    if(packet[0] != std::byte{0x80}) {
        return std::nullopt;
    }
    return packet.subspan(12);
}

std::array<std::byte, 12> encode_header(const RtpHeader& header)
{

    std::array<std::byte, 12> bytes {};

    bytes[0] = std::byte { 0x80 };
    bytes[1] = static_cast<std::byte>(header.payload_type & 0x7F);

    bytes[2] = static_cast<std::byte>(header.sequence_number >> 8);
    bytes[3] = static_cast<std::byte>(header.sequence_number & 0xFF);

    bytes[4] = static_cast<std::byte>(header.timestamp >> 24);
    bytes[5] = static_cast<std::byte>((header.timestamp >> 16) & 0xFF);
    bytes[6] = static_cast<std::byte>((header.timestamp >> 8) & 0xFF);
    bytes[7] = static_cast<std::byte>(header.timestamp & 0xFF);

    bytes[8] = static_cast<std::byte>(header.ssrc >> 24);
    bytes[9] = static_cast<std::byte>((header.ssrc >> 16) & 0xFF);
    bytes[10] = static_cast<std::byte>((header.ssrc >> 8) & 0xFF);
    bytes[11] = static_cast<std::byte>(header.ssrc & 0xFF);
    return bytes;
}
}