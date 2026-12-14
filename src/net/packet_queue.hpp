#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>

namespace wgtw::net {

// Single-threaded owned datagrams. The front slot stays at a stable address
// until pop(); an asynchronous sender must retain it through completion.
template<std::size_t Capacity, std::size_t Slots>
class PacketQueue {
public:
    bool push(std::span<const std::byte> packet) noexcept {
        if (packet.empty() || packet.size() > Capacity || size_ == Slots) return false;
        auto& slot = slots_[(head_ + size_) % Slots];
        std::copy(packet.begin(), packet.end(), slot.data.begin());
        slot.size = packet.size();
        ++size_;
        return true;
    }
    std::span<const std::byte> front() const noexcept {
        return size_ ? std::span(slots_[head_].data).first(slots_[head_].size)
                     : std::span<const std::byte>{};
    }
    void pop() noexcept {
        if (!size_) return;
        head_ = (head_ + 1) % Slots;
        --size_;
    }
    // On close retain only an active send, if any, until its callback drains.
    void discard_pending(bool active) noexcept { size_ = active && size_ ? 1 : 0; }
    bool empty() const noexcept { return size_ == 0; }
    std::size_t size() const noexcept { return size_; }
private:
    static_assert(Capacity > 0 && Slots > 0);
    struct Packet { std::array<std::byte, Capacity> data; std::size_t size = 0; };
    std::array<Packet, Slots> slots_;
    std::size_t head_ = 0, size_ = 0;
};
}
