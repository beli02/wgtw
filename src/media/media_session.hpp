#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include <openssl/ssl.h>
#include <srtp.h>

namespace wgtw::media {
enum class SessionState { new_, handshaking, ready, closed, failed };
enum class Role { client, server };
enum class SupplyResult { ok, dropped, fatal };
enum class Failure {
    none, configuration, identity, missing_certificate, profile,
    dtls, deadline, srtp, datagram_io, unexpected_application_data
};
struct Config {
    Role role = Role::client;
    std::array<std::uint8_t, 32> peer_fingerprint{};
    std::uint32_t outbound_ssrc = 0x11111111;
    std::uint32_t inbound_ssrc = 0x22222222;
    std::size_t payload_cap = 1178;
    std::uint16_t initial_sequence = 0;
    bool require_cookie = false; // External server only, before admission.
    std::array<std::uint8_t,6> cookie_peer{}; // Fixed IPv4 + network-order port.
};

// One caller thread; no sockets, callbacks or background timers. The caller
// routes DTLS datagrams and invokes handle_timeout at next_deadline(). Returned
// vectors own their bytes. SSL retains the provided certificate/key references.
class MediaSession {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kDtlsMtu = 1200;
    static constexpr std::size_t kBioCapacity = 32768;
    static constexpr std::size_t kPacketStorage = kDtlsMtu + SRTP_MAX_TRAILER_LEN;
    static constexpr auto kHandshakeTimeout = std::chrono::seconds(10);
    MediaSession(Config config, X509* cert, EVP_PKEY* key);
    ~MediaSession();
    MediaSession(const MediaSession&) = delete;
    MediaSession& operator=(const MediaSession&) = delete;

    bool start();
    // Service handshake or ready-state control records, including after output
    // backpressure clears. Returns false in a closed/failed session.
    bool advance();
    // Queue one bounded datagram. Processing occurs in advance()/handle_timeout.
    SupplyResult supply_incoming(std::span<const std::byte> datagram);
    std::optional<std::vector<std::byte>> retrieve_outgoing();
    std::optional<Clock::time_point> next_deadline() const;
    void handle_timeout(Clock::time_point now);
    std::optional<std::vector<std::byte>> protect(std::span<const std::byte> payload);
    std::optional<std::vector<std::byte>> unprotect(std::span<const std::byte> packet);
    // No payload allocation. Returned views borrow caller storage; consume or
    // copy into an owned send slot before reusing it. Failed input exposes no view.
    // Unaligned caller storage uses bounded, aligned session scratch space;
    // successful views still refer to the caller's storage.
    std::optional<std::span<const std::byte>> protect_into(
        std::span<const std::byte> payload, std::span<std::byte> storage);
    std::optional<std::span<const std::byte>> unprotect_into(
        std::span<const std::byte> packet, std::span<std::byte> storage);
    void close() noexcept;

    SessionState state() const noexcept { return state_; }
    bool is_ready() const noexcept { return state_ == SessionState::ready; }
    bool is_failed() const noexcept { return state_ == SessionState::failed; }
    bool is_closed() const noexcept { return state_ == SessionState::closed; }
    bool is_handshaking() const noexcept { return state_ == SessionState::handshaking; }
    Failure failure() const noexcept { return failure_; }
    int negotiated_version() const noexcept;
    unsigned long negotiated_profile() const noexcept;
    std::uint64_t dtls_sent() const noexcept { return dtls_sent_; }
    std::uint64_t dtls_received() const noexcept { return dtls_received_; }
    std::uint64_t dtls_dropped() const noexcept { return dtls_dropped_; }
    std::uint64_t retransmissions() const noexcept { return retransmissions_; }
    std::uint64_t srtp_sent() const noexcept { return srtp_sent_; }
    std::uint64_t srtp_received() const noexcept { return srtp_received_; }
    std::uint64_t srtp_dropped() const noexcept { return srtp_dropped_; }
    std::uint64_t cookies_issued() const noexcept {return cookies_issued_;}
    std::uint64_t cookies_verified() const noexcept {return cookies_verified_;}
    std::uint64_t cookies_rejected() const noexcept {return cookies_rejected_;}

private:
    static int verify_callback(int, X509_STORE_CTX*);
    static int session_index();
    static int generate_cookie(SSL*,unsigned char*,unsigned int*);
    static int verify_cookie(SSL*,const unsigned char*,unsigned int);
    bool cookie_value(unsigned char*,unsigned int*) const;
    bool check_peer(X509*) const;
    bool complete_handshake();
    bool create_srtp(std::span<unsigned char, 60> material);
    std::span<std::byte> aligned_packet_storage(std::span<std::byte> storage);
    void process_post_handshake();
    void fail(Failure) noexcept;
    void release() noexcept;
    Config config_;
    SessionState state_ = SessionState::new_;
    Failure failure_ = Failure::none;
    Failure verification_failure_ = Failure::none;
    SSL_CTX* ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    BIO* network_ = nullptr; // The other BIO half is owned exclusively by SSL.
    srtp_t outbound_ = nullptr;
    srtp_t inbound_ = nullptr;
    bool srtp_lease_ = false;
    Clock::time_point handshake_deadline_{};
    std::uint16_t sequence_ = 0;
    std::uint32_t timestamp_ = 0;
    std::uint64_t dtls_sent_ = 0, dtls_received_ = 0, dtls_dropped_ = 0;
    std::uint64_t retransmissions_ = 0;
    std::uint64_t srtp_sent_ = 0, srtp_received_ = 0, srtp_dropped_ = 0;
    std::array<unsigned char,32> cookie_key_{};
    alignas(std::uint32_t) std::array<std::byte,kPacketStorage> srtp_scratch_;
    std::uint64_t cookies_issued_=0,cookies_verified_=0,cookies_rejected_=0;
};
// Fixed DTLS 1.2 record envelope only; cryptographic verification stays in SSL.
bool valid_dtls_datagram(std::span<const std::byte>) noexcept;
} // namespace wgtw::media
