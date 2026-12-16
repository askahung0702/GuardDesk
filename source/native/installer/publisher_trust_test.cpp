#include "publisher_trust.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <vector>

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) return 1;
    std::ifstream input(std::filesystem::path(argv[1]), std::ios::binary);
    std::vector<BYTE> bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    if (bytes.empty() || bytes.size() > 16384) return 2;
    const std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> cert(
        CertCreateCertificateContext(X509_ASN_ENCODING, bytes.data(), static_cast<DWORD>(bytes.size())),
        CertFreeCertificateContext);
    BYTE pin[32]{}, wrong_pin[32]{};
    DWORD size = sizeof(pin);
    if (!cert || !CertGetCertificateContextProperty(cert.get(), CERT_SHA256_HASH_PROP_ID, pin, &size) ||
        !publisher_trust::approved_self_signed(cert.get(), pin) || publisher_trust::approved_self_signed(cert.get(), wrong_pin)) {
        return 3;
    }

    const HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    if (!store) return 4;
    auto present = [&] { return publisher_trust::contains_exact(store, cert.get()); };
    struct FailedVerification {};
    auto require_rejection = [&] {
        try {
            publisher_trust::add_missing(store, cert.get(), [&] {
                if (present()) throw FailedVerification{};
            });
        } catch (const FailedVerification&) { return; }
        throw std::runtime_error("verification failure must be returned to Windows Installer");
    };
    int result = 0;
    try {
        if (present()) throw std::runtime_error("unexpected initial trust");
        require_rejection();
        if (present()) throw std::runtime_error("failed add must be undone");
        publisher_trust::add_missing(store, cert.get(), [&] {
            if (!present()) throw std::runtime_error("verify only after install");
        });
        require_rejection();
        if (!present()) throw std::runtime_error("pre-existing company trust must survive failure");
        bool rechecked = false;
        publisher_trust::add_missing(store, cert.get(), [&] { rechecked = true; });
        if (!rechecked || !present()) throw std::runtime_error("existing trust must be checked again");
        auto first = CertEnumCertificatesInStore(store, nullptr);
        if (!first || CertEnumCertificatesInStore(store, first)) throw std::runtime_error("duplicate certificate");
        std::puts("Publisher trust memory store: pinned self-signed certificate, failed-add rollback, preserved pre-existing trust and idempotence passed.");
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        result = 5;
    }
    CertCloseStore(store, 0);
    return result;
}
