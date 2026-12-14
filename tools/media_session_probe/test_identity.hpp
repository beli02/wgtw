#pragma once
#include <array>
#include <cstdint>
#include <memory>
#include <openssl/ssl.h>
namespace wgtw::test {
struct X509Deleter { void operator()(X509* p) const { X509_free(p); } };
struct PkeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
struct Identity {
    X509Ptr cert;
    PkeyPtr key;
    std::array<std::uint8_t, 32> fingerprint{};
};
// Disposable keys stay entirely in memory. Offset dates support negative tests.
Identity generate_identity(long starts = -60, long ends = 86400);
}
