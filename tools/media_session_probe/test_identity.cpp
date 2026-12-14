#include "test_identity.hpp"
#include <stdexcept>
namespace wgtw::test {
Identity generate_identity(long starts, long ends) {
    Identity id;
    id.key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"));
    id.cert.reset(X509_new());
    auto require = [](bool ok) { if (!ok) throw std::runtime_error("test identity setup failed"); };
    require(id.key && id.cert);
    require(X509_set_version(id.cert.get(), 2) == 1);
    require(ASN1_INTEGER_set(X509_get_serialNumber(id.cert.get()), 1) == 1);
    require(X509_gmtime_adj(X509_getm_notBefore(id.cert.get()), starts));
    require(X509_gmtime_adj(X509_getm_notAfter(id.cert.get()), ends));
    auto* name = X509_get_subject_name(id.cert.get());
    require(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("wgtw-disposable-test"), -1, -1, 0) == 1);
    require(X509_set_issuer_name(id.cert.get(), name) == 1);
    require(X509_set_pubkey(id.cert.get(), id.key.get()) == 1);
    require(X509_sign(id.cert.get(), id.key.get(), EVP_sha256()) > 0);
    unsigned length = 0;
    require(X509_digest(id.cert.get(), EVP_sha256(), id.fingerprint.data(), &length) == 1 && length == 32);
    return id;
}
}
