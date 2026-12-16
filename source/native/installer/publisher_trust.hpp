#pragma once

#include <windows.h>
#include <wincrypt.h>
#include <cstring>
#include <stdexcept>

namespace publisher_trust {

inline bool matches(PCCERT_CONTEXT certificate, const BYTE (&expected)[32]) {
    BYTE actual[32]{};
    DWORD size = sizeof(actual);
    return certificate && CertGetCertificateContextProperty(certificate, CERT_SHA256_HASH_PROP_ID, actual, &size) &&
        size == sizeof(actual) && std::memcmp(actual, expected, sizeof(actual)) == 0;
}

inline bool approved_self_signed(PCCERT_CONTEXT certificate, const BYTE (&expected)[32]) {
    if (!matches(certificate, expected) || CertVerifyTimeValidity(nullptr, certificate->pCertInfo) != 0 ||
        !CertCompareCertificateName(X509_ASN_ENCODING, &certificate->pCertInfo->Issuer, &certificate->pCertInfo->Subject)) {
        return false;
    }
    return CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
        const_cast<PCERT_CONTEXT>(certificate), CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
        const_cast<PCERT_CONTEXT>(certificate), 0, nullptr) != FALSE;
}

// A successful chain check alone does not prove the pinned DER is in this store.
inline bool contains_exact(HCERTSTORE store, PCCERT_CONTEXT certificate) {
    const auto found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, certificate, nullptr);
    if (!found) {
        if (GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND)) return false;
        throw std::runtime_error("cannot check approved publisher store");
    }
    const bool exact = found->cbCertEncoded == certificate->cbCertEncoded &&
        std::memcmp(found->pbCertEncoded, certificate->pbCertEncoded, found->cbCertEncoded) == 0;
    CertFreeCertificateContext(found);
    if (!exact) throw std::runtime_error("publisher identity conflict");
    return true;
}

template<class Verify>
void add_missing(HCERTSTORE store, PCCERT_CONTEXT certificate, Verify verify) {
    PCCERT_CONTEXT added = nullptr;
    if (!contains_exact(store, certificate) &&
        !CertAddCertificateContextToStore(store, certificate, CERT_STORE_ADD_NEW, &added) &&
        GetLastError() != static_cast<DWORD>(CRYPT_E_EXISTS)) {
        throw std::runtime_error("add approved publisher to LocalMachine Root");
    }
    try {
        if (!contains_exact(store, certificate)) throw std::runtime_error("publisher missing on readback");
        verify();
    } catch (...) {
        // Only undo the entry this invocation created. A concurrent or pre-existing entry belongs to its owner.
        if (added && !CertDeleteCertificateFromStore(added)) {
            throw std::runtime_error("publisher verification and certificate rollback failed");
        }
        throw;
    }
    if (added) CertFreeCertificateContext(added);
}

}
