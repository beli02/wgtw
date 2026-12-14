// WGTW: TURN channel-number range regression.
//
// Exercises the actual public ChannelManager API (createChannelBinding /
// getChannel / clear) repeatedly, including a complete 4096-channel cycle and
// wrap. Verifies every automatically allocated channel stays within RFC 8656
// section 12's valid range 0x4000..0x4FFF, and that the full range is covered
// over one cycle with no duplicates or gaps.
//
// getNextChannelNumber() is private; the counter is advanced by allocating a
// binding for a fresh peer and clearing between allocations. No network
// access, no upstream test-only access changes.

#include <reTurn/ChannelManager.hxx>
#include <reTurn/StunTuple.hxx>

#include <asio/ip/address.hpp>

#include <cstdint>
#include <iostream>
#include <set>

namespace {

constexpr unsigned short kMinChannel = 0x4000;
constexpr unsigned short kMaxChannel = 0x4FFF;
constexpr std::size_t kChannelCount = static_cast<std::size_t>(kMaxChannel) -
                                      static_cast<std::size_t>(kMinChannel) + 1; // 4096

reTurn::StunTuple makePeer(unsigned short port) {
    return reTurn::StunTuple(reTurn::StunTuple::UDP,
                             asio::ip::make_address("127.0.0.1"), port);
}

} // namespace

int main()
{
    // Test 1: explicit boundary channel values are storable through the public
    // API.  MIN and MAX are the RFC 8656 extremes.
    {
        reTurn::ChannelManager cm;
        auto* pMin = cm.createChannelBinding(makePeer(1000), kMinChannel);
        auto* pMax = cm.createChannelBinding(makePeer(1001), kMaxChannel);
        if (pMin->getChannel() != kMinChannel ||
            pMax->getChannel() != kMaxChannel) {
            std::cerr << "FAIL: explicit boundary channels not stored\n";
            return 1;
        }
        cm.clear();
        std::cout << "ok: explicit boundary channels 0x4000 and 0x4FFF stored\n";
    }

    // Test 2: automatic allocation stays in range, covers all 4096 values over
    // one cycle with no duplicates, and wraps correctly past MAX back to MIN.
    {
        reTurn::ChannelManager cm;
        std::set<unsigned short> seen;
        for (std::size_t i = 0; i < kChannelCount; ++i) {
            auto* p = cm.createChannelBinding(makePeer(static_cast<unsigned short>(2000 + i)));
            const unsigned short ch = p->getChannel();
            if (ch < kMinChannel || ch > kMaxChannel) {
                std::cerr << "FAIL: automatic channel " << ch
                          << " outside RFC 8656 range 0x4000..0x4FFF\n";
                return 1;
            }
            if (!seen.insert(ch).second) {
                std::cerr << "FAIL: duplicate channel 0x" << std::hex << ch
                          << std::dec << " before full cycle\n";
                return 1;
            }
            cm.clear();
        }
        if (seen.size() != kChannelCount) {
            std::cerr << "FAIL: expected " << kChannelCount
                      << " distinct channels over one cycle, saw " << seen.size()
                      << "\n";
            return 1;
        }

        // One more allocation after the full cycle must wrap to an in-range value.
        auto* pWrap = cm.createChannelBinding(makePeer(6000));
        const unsigned short chWrap = pWrap->getChannel();
        if (chWrap < kMinChannel || chWrap > kMaxChannel) {
            std::cerr << "FAIL: post-wrap channel " << chWrap
                      << " outside RFC 8656 range\n";
            return 1;
        }
        cm.clear();
        std::cout << "ok: automatic allocation in-range over full 4096-cycle + wrap\n";
    }

    // Test 3: repeated cycles stay in range (counter does not drift).
    {
        reTurn::ChannelManager cm;
        for (int cycle = 0; cycle < 3; ++cycle) {
            for (std::size_t i = 0; i < kChannelCount; ++i) {
                auto* p = cm.createChannelBinding(
                    makePeer(static_cast<unsigned short>(7000 + i)));
                const unsigned short ch = p->getChannel();
                if (ch < kMinChannel || ch > kMaxChannel) {
                    std::cerr << "FAIL: cycle " << cycle << " channel " << ch
                              << " outside RFC 8656 range\n";
                    return 1;
                }
                cm.clear();
            }
        }
        std::cout << "ok: three repeated 4096-cycles stay in range\n";
    }

    std::cout << "ok: channel range regression passed (range=0x4000..0x4FFF, count="
              << kChannelCount << ")\n";
    return 0;
}
