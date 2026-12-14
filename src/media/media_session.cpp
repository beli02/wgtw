#include "media_session.hpp"
#include "../rtp/rtp_header.hpp"
#include <openssl/err.h>
#include <openssl/sslerr.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <algorithm>
#include <cstring>
#include <ctime>

namespace wgtw::media {
namespace {
// All session calls are serialized on the caller's one thread.
unsigned srtp_users = 0;
struct Secret {
    std::array<unsigned char, 60> bytes{};
    ~Secret() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};
struct DirectionalSecret {
    std::array<unsigned char, 30> bytes{};
    ~DirectionalSecret() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};
bool valid_dates(X509* cert) {
    const auto* before = X509_get0_notBefore(cert);
    const auto* after = X509_get0_notAfter(cert);
    auto now = std::time(nullptr);
    return before && after && now != static_cast<std::time_t>(-1) &&
           ASN1_TIME_check(before) == 1 && ASN1_TIME_check(after) == 1 &&
           X509_cmp_time(before, &now) < 0 && X509_cmp_time(after, &now) > 0;
}
}

int MediaSession::session_index() {
    static const int index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return index;
}
bool MediaSession::cookie_value(unsigned char* output,unsigned int* length) const {
    return HMAC(EVP_sha256(),cookie_key_.data(),static_cast<int>(cookie_key_.size()),
        config_.cookie_peer.data(),config_.cookie_peer.size(),output,length)!=nullptr && *length==32;
}
int MediaSession::generate_cookie(SSL* ssl,unsigned char* output,unsigned int* length) {
    auto* self=static_cast<MediaSession*>(SSL_get_ex_data(ssl,session_index()));
    if(!self || !self->config_.require_cookie || !self->cookie_value(output,length))return 0;
    ++self->cookies_issued_;return 1;
}
int MediaSession::verify_cookie(SSL* ssl,const unsigned char* value,unsigned int length) {
    auto* self=static_cast<MediaSession*>(SSL_get_ex_data(ssl,session_index()));
    if(!self || !self->config_.require_cookie || length==0)return 0;
    if(length!=32){++self->cookies_rejected_;return 0;}
    std::array<unsigned char,32> expected{};unsigned int size=0;
    if(!self->cookie_value(expected.data(),&size) || CRYPTO_memcmp(expected.data(),value,32)!=0){++self->cookies_rejected_;return 0;}
    ++self->cookies_verified_;return 1;
}

bool MediaSession::check_peer(X509* cert) const {
    std::array<unsigned char, 32> digest{};
    unsigned length = 0;
    return cert && valid_dates(cert) &&
           X509_digest(cert, EVP_sha256(), digest.data(), &length) == 1 &&
           length == digest.size() &&
           CRYPTO_memcmp(digest.data(), config_.peer_fingerprint.data(), digest.size()) == 0;
}

int MediaSession::verify_callback(int, X509_STORE_CTX* store) {
    auto* ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(
        store, SSL_get_ex_data_X509_STORE_CTX_idx()));
    auto* self = ssl ? static_cast<MediaSession*>(SSL_get_ex_data(ssl, session_index())) : nullptr;
    if (!self) return 0;
    // Explicit leaf pinning replaces CA-chain trust; it does not waive peer
    // identity, certificate dates, or DTLS's proof of private-key possession.
    if (X509_STORE_CTX_get_error_depth(store) != 0 ||
        !self->check_peer(X509_STORE_CTX_get_current_cert(store))) {
        self->verification_failure_ = Failure::identity;
        return 0;
    }
    return 1;
}

MediaSession::MediaSession(Config config, X509* cert, EVP_PKEY* key)
    : config_(config), sequence_(config.initial_sequence) {
    if (config.payload_cap == 0 || config.payload_cap > 1178 ||
        std::all_of(config.peer_fingerprint.begin(), config.peer_fingerprint.end(),
                    [](auto b) { return b == 0; }) || !cert || !key ||
        session_index() < 0 || (config.require_cookie && (config.role!=Role::server ||
        (config.cookie_peer[4]==0 && config.cookie_peer[5]==0)))) {
        fail(Failure::configuration);
        return;
    }
    if (srtp_users == 0 && srtp_init() != srtp_err_status_ok) {
        fail(Failure::srtp);
        return;
    }
    ++srtp_users;
    srtp_lease_ = true;
    ctx_ = SSL_CTX_new(DTLS_method());
    if (!ctx_) { fail(Failure::dtls); return; }
    SSL_CTX_set_options(ctx_, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET | SSL_OP_NO_QUERY_MTU);
    if(config.require_cookie) {
        if(RAND_bytes(cookie_key_.data(),static_cast<int>(cookie_key_.size()))!=1){fail(Failure::dtls);return;}
        SSL_CTX_set_cookie_generate_cb(ctx_,generate_cookie);
        SSL_CTX_set_cookie_verify_cb(ctx_,verify_cookie);
        SSL_CTX_set_options(ctx_,SSL_OP_COOKIE_EXCHANGE);
    }
    SSL_CTX_set_session_cache_mode(ctx_, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_cert_list(ctx_, 16384);
    SSL_CTX_set_verify_depth(ctx_, 0);
    const int verify_mode = SSL_VERIFY_PEER |
        (config.role == Role::server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
    SSL_CTX_set_verify(ctx_, verify_mode, verify_callback);
    if (SSL_CTX_set_min_proto_version(ctx_, DTLS1_2_VERSION) != 1 ||
        SSL_CTX_set_tlsext_use_srtp(ctx_, "SRTP_AES128_CM_SHA1_80") != 0 ||
        SSL_CTX_use_certificate(ctx_, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx_, key) != 1 ||
        SSL_CTX_check_private_key(ctx_) != 1) {
        fail(Failure::configuration);
        return;
    }
    ssl_ = SSL_new(ctx_);
    BIO* engine = nullptr;
    if (!ssl_ || SSL_set_ex_data(ssl_, session_index(), this) != 1 ||
        BIO_new_bio_dgram_pair(&engine, kBioCapacity, &network_, kBioCapacity) != 1) {
        fail(Failure::dtls);
        return;
    }
    // SSL_set_bio takes ownership of engine, including the shared read/write case.
    SSL_set_bio(ssl_, engine, engine);
    if (BIO_dgram_set_no_trunc(engine, 1) != 1 ||
        BIO_dgram_set_no_trunc(network_, 1) != 1 ||
        BIO_dgram_set_mtu(engine, kDtlsMtu) != 1 ||
        SSL_set_mtu(ssl_, kDtlsMtu) <= 0) {
        fail(Failure::datagram_io);
        return;
    }
    if (config.role == Role::client) SSL_set_connect_state(ssl_);
    else SSL_set_accept_state(ssl_);
}

MediaSession::~MediaSession() { close(); }

void MediaSession::release() noexcept {
    OPENSSL_cleanse(cookie_key_.data(),cookie_key_.size());
    if (outbound_) { srtp_dealloc(outbound_); outbound_ = nullptr; }
    if (inbound_) { srtp_dealloc(inbound_); inbound_ = nullptr; }
    if (ssl_) { SSL_free(ssl_); ssl_ = nullptr; }
    if (network_) { BIO_free(network_); network_ = nullptr; }
    if (ctx_) { SSL_CTX_free(ctx_); ctx_ = nullptr; }
    if (srtp_lease_) {
        srtp_lease_ = false;
        if (--srtp_users == 0) srtp_shutdown();
    }
}
void MediaSession::fail(Failure why) noexcept {
    failure_ = why;
    state_ = SessionState::failed;
    release();
}
void MediaSession::close() noexcept {
    if (state_ != SessionState::failed) state_ = SessionState::closed;
    // Local abort; no background shutdown or retained close-notify flight.
    release();
}

bool MediaSession::start() {
    if (state_ != SessionState::new_) return false;
    handshake_deadline_ = Clock::now() + kHandshakeTimeout;
    state_ = SessionState::handshaking;
    return advance();
}
bool MediaSession::advance() {
    if (is_ready()) {
        process_post_handshake();
        return is_ready();
    }
    if (!is_handshaking()) return false;
    if (Clock::now() >= handshake_deadline_) { fail(Failure::deadline); return false; }
    ERR_clear_error();
    const int result = SSL_do_handshake(ssl_);
    if (result == 1) return complete_handshake();
    const int error = SSL_get_error(ssl_, result);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return true;
    const auto reason = ERR_peek_last_error();
    const auto failure = verification_failure_ != Failure::none ? verification_failure_ :
        (ERR_GET_REASON(reason) == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE ?
         Failure::missing_certificate : Failure::dtls);
    fail(failure);
    return false;
}
SupplyResult MediaSession::supply_incoming(std::span<const std::byte> datagram) {
    if (is_failed() || is_closed()) return SupplyResult::fatal;
    if (datagram.empty() || datagram.size() > kDtlsMtu || (config_.require_cookie && !valid_dtls_datagram(datagram))) {
        ++dtls_dropped_;
        return SupplyResult::dropped;
    }
    const int n = BIO_write(network_, datagram.data(), static_cast<int>(datagram.size()));
    if (n == static_cast<int>(datagram.size())) {
        ++dtls_received_;
        return SupplyResult::ok;
    }
    if (n <= 0 && BIO_should_retry(network_)) {
        ++dtls_dropped_;
        return SupplyResult::dropped;
    }
    fail(Failure::datagram_io);
    return SupplyResult::fatal;
}
bool valid_dtls_datagram(std::span<const std::byte> packet) noexcept {
    if(packet.empty() || packet.size()>MediaSession::kDtlsMtu)return false;
    std::size_t offset=0;unsigned records=0;
    while(offset<packet.size()) {
        if(++records>16 || packet.size()-offset<13)return false;
        auto u=[&](std::size_t i){return std::to_integer<unsigned>(packet[offset+i]);};
        if(u(0)<20 || u(0)>23 || u(1)!=0xfe || (u(2)!=0xfd && u(2)!=0xff))return false;
        const auto length=(u(11)<<8)|u(12);
        if(!length || length>packet.size()-offset-13)return false;
        offset+=13+length;
    }
    return offset==packet.size();
}
std::optional<std::vector<std::byte>> MediaSession::retrieve_outgoing() {
    if (!network_ || is_failed() || is_closed()) return std::nullopt;
    const auto length = BIO_ctrl_pending(network_);
    if (length == 0) return std::nullopt;
    if (length > kDtlsMtu) { fail(Failure::datagram_io); return std::nullopt; }
    std::vector<std::byte> output(length);
    const int n = BIO_read(network_, output.data(), static_cast<int>(length));
    if (n != static_cast<int>(length)) { fail(Failure::datagram_io); return std::nullopt; }
    ++dtls_sent_;
    return output;
}
std::optional<MediaSession::Clock::time_point> MediaSession::next_deadline() const {
    if (!is_handshaking() && !is_ready()) return std::nullopt;
    auto deadline = is_handshaking() ? std::optional<Clock::time_point>{handshake_deadline_} : std::nullopt;
    timeval remaining{};
    if (DTLSv1_get_timeout(ssl_, &remaining) > 0) {
        auto ssl_deadline = Clock::now() + std::chrono::seconds(remaining.tv_sec) +
                            std::chrono::microseconds(remaining.tv_usec);
        if (!deadline.has_value() || ssl_deadline < *deadline) {
            deadline = ssl_deadline;
        }
    }
    return deadline;
}
void MediaSession::handle_timeout(Clock::time_point now) {
    if (!is_handshaking() && !is_ready()) return;
    // A caller-supplied future timestamp must not manufacture a library timeout.
    now = std::min(now, Clock::now());
    if (is_handshaking() && now >= handshake_deadline_) { fail(Failure::deadline); return; }
    const int n = DTLSv1_handle_timeout(ssl_);
    if (n < 0) { fail(Failure::dtls); return; }
    if (n > 0) ++retransmissions_;
    if (is_handshaking()) {
        advance();
    } else if (is_ready()) {
        // Process any retransmissions triggered by the timeout
        process_post_handshake();
    }
}

bool MediaSession::complete_handshake() {
    const auto* profile = SSL_get_selected_srtp_profile(ssl_);
    if (!profile || profile->id != SRTP_AES128_CM_SHA1_80) {
        fail(Failure::profile);
        return false;
    }
    X509* peer = SSL_get1_peer_certificate(ssl_);
    const bool verified = check_peer(peer);
    X509_free(peer);
    if (!verified) { fail(Failure::identity); return false; }
    Secret material;
    constexpr char label[] = "EXTRACTOR-dtls_srtp";
    if (SSL_export_keying_material(ssl_, material.bytes.data(), material.bytes.size(),
                                   label, sizeof(label)-1, nullptr, 0, 0) != 1 ||
        !create_srtp(material.bytes)) {
        fail(Failure::srtp);
        return false;
    }
    state_ = SessionState::ready;
    return true;
}

void MediaSession::process_post_handshake() {
    if (!is_ready()) return;
    // One library read per advance. SSL handles control records internally;
    // the bounded BIO limits queued input. Application bytes are never exposed.
    std::byte byte{};
    ERR_clear_error();
    const int n = SSL_read(ssl_, &byte, 1);
    if (n > 0) {
        fail(Failure::unexpected_application_data);
        return;
    }
    const int error = SSL_get_error(ssl_, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return;
    if (error == SSL_ERROR_ZERO_RETURN) { close(); return; }
    fail(Failure::dtls);
}

bool MediaSession::create_srtp(std::span<unsigned char, 60> material) {
    DirectionalSecret client, server;
    std::copy_n(material.data(), 16, client.bytes.data());
    std::copy_n(material.data()+32, 14, client.bytes.data()+16);
    std::copy_n(material.data()+16, 16, server.bytes.data());
    std::copy_n(material.data()+46, 14, server.bytes.data()+16);
    auto make = [](srtp_t* context, unsigned char* key, std::uint32_t ssrc) {
        srtp_policy_t policy{};
        policy.ssrc.type = ssrc_specific;
        policy.ssrc.value = ssrc;
        srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtp);
        srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtcp);
        policy.key = key;
        policy.window_size = 128;
        policy.allow_repeat_tx = 0;
        return srtp_create(context, &policy) == srtp_err_status_ok;
    };
    auto* out_key = config_.role == Role::client ? client.bytes.data() : server.bytes.data();
    auto* in_key = config_.role == Role::client ? server.bytes.data() : client.bytes.data();
    return make(&outbound_, out_key, config_.outbound_ssrc) &&
           make(&inbound_, in_key, config_.inbound_ssrc);
}

std::span<std::byte> MediaSession::aligned_packet_storage(std::span<std::byte> storage) {
    // libSRTP requires RTP buffers aligned on a 32-bit boundary. Byte spans
    // carry no such guarantee, so keep the public API safe for any offset.
    if (reinterpret_cast<std::uintptr_t>(storage.data()) % alignof(std::uint32_t) == 0)
        return storage;
    return srtp_scratch_;
}

std::optional<std::span<const std::byte>> MediaSession::protect_into(
    std::span<const std::byte> payload, std::span<std::byte> storage) {
    if (!is_ready() || payload.empty() || payload.size() > config_.payload_cap ||
        storage.size() < 12 + payload.size() + SRTP_MAX_TRAILER_LEN) {
        ++srtp_dropped_;
        return std::nullopt;
    }
    const auto working = aligned_packet_storage(storage);
    const auto header = rtp::encode_header({100, sequence_, timestamp_, config_.outbound_ssrc});
    // memmove permits a caller-owned packet with reserved header space, or an
    // overlapping input view. Move payload before overwriting its old header.
    std::memmove(working.data()+12, payload.data(), payload.size());
    std::copy(header.begin(), header.end(), working.begin());
    int length = static_cast<int>(12+payload.size());
    if (srtp_protect(outbound_, working.data(), &length) != srtp_err_status_ok ||
        length != static_cast<int>(22+payload.size())) {
        fail(Failure::srtp);
        return std::nullopt;
    }
    if (working.data() != storage.data())
        std::memmove(storage.data(), working.data(), static_cast<std::size_t>(length));
    ++sequence_;
    ++timestamp_;
    ++srtp_sent_;
    return storage.first(static_cast<std::size_t>(length));
}
std::optional<std::span<const std::byte>> MediaSession::unprotect_into(
    std::span<const std::byte> packet, std::span<std::byte> storage) {
    auto drop = [this]() -> std::optional<std::span<const std::byte>> { ++srtp_dropped_; return std::nullopt; };
    if (!is_ready() || packet.size() < 23 || packet.size() > config_.payload_cap+22 ||
        storage.size() < packet.size()) return drop();
    // Fixed-profile structural bounds before passing untrusted data to libSRTP.
    if (packet[0] != std::byte{0x80} || packet[1] != std::byte{100}) return drop();
    const auto ssrc = (std::uint32_t(packet[8])<<24) | (std::uint32_t(packet[9])<<16) |
                      (std::uint32_t(packet[10])<<8) | std::uint32_t(packet[11]);
    if (ssrc != config_.inbound_ssrc) return drop();
    const auto working = aligned_packet_storage(storage);
    std::memmove(working.data(), packet.data(), packet.size());
    int length = static_cast<int>(packet.size());
    if (srtp_unprotect(inbound_, working.data(), &length) != srtp_err_status_ok) return drop();
    const auto payload = rtp::unwrap_packet(working.first(static_cast<std::size_t>(length)));
    if (!payload || payload->empty()) return drop();
    const auto offset = static_cast<std::size_t>(payload->data() - working.data());
    if (working.data() != storage.data())
        std::memmove(storage.data(), working.data(), static_cast<std::size_t>(length));
    ++srtp_received_;
    return storage.subspan(offset, payload->size());
}
std::optional<std::vector<std::byte>> MediaSession::protect(std::span<const std::byte> payload) {
    if (!is_ready() || payload.empty() || payload.size() > config_.payload_cap) {
        ++srtp_dropped_; return std::nullopt;
    }
    std::vector<std::byte> output(12 + payload.size() + SRTP_MAX_TRAILER_LEN);
    const auto wire = protect_into(payload, output);
    if (!wire) return std::nullopt;
    output.resize(wire->size());
    return output;
}
std::optional<std::vector<std::byte>> MediaSession::unprotect(std::span<const std::byte> packet) {
    if (!is_ready() || packet.size() < 23 || packet.size() > config_.payload_cap+22) {
        ++srtp_dropped_; return std::nullopt;
    }
    std::vector<std::byte> storage(packet.size());
    const auto plain = unprotect_into(packet, storage);
    if (!plain) return std::nullopt;
    return std::vector<std::byte>(plain->begin(), plain->end());
}
int MediaSession::negotiated_version() const noexcept { return is_ready() ? SSL_version(ssl_) : 0; }
unsigned long MediaSession::negotiated_profile() const noexcept {
    const auto* profile = is_ready() ? SSL_get_selected_srtp_profile(ssl_) : nullptr;
    return profile ? profile->id : 0;
}
} // namespace wgtw::media
