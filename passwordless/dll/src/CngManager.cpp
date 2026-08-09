#include "CngManager.h"
#include "Logger.h"
#include "Util.h"

#pragma comment(lib, "Bcrypt.lib")
#pragma comment(lib, "Ncrypt.lib")
#pragma comment(lib, "Crypt32.lib")

namespace ecp {

namespace {

constexpr ULONG kRsaKeyBits = 2048;

HRESULT NtStatusToHr(NTSTATUS st)
{
    if (st == STATUS_SUCCESS) return S_OK;
    ULONG w32 = ::LsaNtStatusToWinError(st);
    if (w32 == ERROR_MR_MID_NOT_FOUND) return static_cast<HRESULT>(0x80070000 | (st & 0xFFFF));
    return HRESULT_FROM_WIN32(w32);
}

// Собирает X.509 SubjectPublicKeyInfo (DER) из BCRYPT_RSAKEY_BLOB (BCRYPT_RSAPUBLIC_BLOB).
HRESULT RsaPublicBlobToSpki(const std::vector<BYTE>& rsaBlob, std::vector<BYTE>& spki)
{
    spki.clear();
    if (rsaBlob.size() < sizeof(BCRYPT_RSAKEY_BLOB)) return E_INVALIDARG;

    const BCRYPT_RSAKEY_BLOB* hdr = reinterpret_cast<const BCRYPT_RSAKEY_BLOB*>(rsaBlob.data());
    if (hdr->Magic != BCRYPT_RSAPUBLIC_MAGIC) return E_INVALIDARG;

    const size_t need = sizeof(BCRYPT_RSAKEY_BLOB) +
                        static_cast<size_t>(hdr->cbPublicExp) + static_cast<size_t>(hdr->cbModulus);
    if (rsaBlob.size() < need) return E_INVALIDARG;

    const BYTE* pExp = rsaBlob.data() + sizeof(BCRYPT_RSAKEY_BLOB);
    const BYTE* pMod = pExp + hdr->cbPublicExp;

    // CryptEncodeObjectEx требует little-endian представление в CRYPT_UINT_BLOB.
    std::vector<BYTE> modLe(pMod, pMod + hdr->cbModulus);
    std::reverse(modLe.begin(), modLe.end());
    std::vector<BYTE> expLe(pExp, pExp + hdr->cbPublicExp);
    std::reverse(expLe.begin(), expLe.end());

    // Формируем RSAPublicKey (PKCS#1) через CRYPT_RSA... — используем прямой
    // путь: CryptEncodeObjectEx(CNG_RSA_PUBLIC_KEY_BLOB) даёт X509 SPKI.
    CERT_PUBLIC_KEY_INFO* pInfo = nullptr;
    DWORD cbInfo = 0;

    // Экспортируем публичный ключ в структуру CERT_PUBLIC_KEY_INFO из RSA blob.
    // Наиболее прямой путь — CryptEncodeObjectEx с CNG_RSA_PUBLIC_KEY_BLOB.
    DWORD cbPkcs1 = 0;
    if (!::CryptEncodeObjectEx(X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB,
                               rsaBlob.data(), 0, nullptr, nullptr, &cbPkcs1)) {
        return HRESULT_FROM_WIN32(::GetLastError());
    }
    std::vector<BYTE> pkcs1(cbPkcs1);
    if (!::CryptEncodeObjectEx(X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB,
                               rsaBlob.data(), 0, nullptr, pkcs1.data(), &cbPkcs1)) {
        return HRESULT_FROM_WIN32(::GetLastError());
    }
    pkcs1.resize(cbPkcs1);

    CERT_PUBLIC_KEY_INFO info = {};
    info.Algorithm.pszObjId = const_cast<LPSTR>(szOID_RSA_RSA);
    info.Algorithm.Parameters.cbData = 0;
    info.Algorithm.Parameters.pbData = nullptr;
    info.PublicKey.cbData = static_cast<DWORD>(pkcs1.size());
    info.PublicKey.pbData = pkcs1.data();
    info.PublicKey.cUnusedBits = 0;

    DWORD cbSpki = 0;
    if (!::CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
                               &info, 0, nullptr, nullptr, &cbSpki)) {
        return HRESULT_FROM_WIN32(::GetLastError());
    }
    spki.resize(cbSpki);
    if (!::CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
                               &info, 0, nullptr, spki.data(), &cbSpki)) {
        spki.clear();
        return HRESULT_FROM_WIN32(::GetLastError());
    }
    spki.resize(cbSpki);

    (void)pInfo; (void)cbInfo;
    return S_OK;
}

std::wstring BlobToHex(const BYTE* p, DWORD cb)
{
    static const wchar_t* kHex = L"0123456789ABCDEF";
    std::wstring out;
    out.reserve(cb * 2);
    for (DWORD i = 0; i < cb; ++i) {
        out.push_back(kHex[(p[i] >> 4) & 0x0F]);
        out.push_back(kHex[p[i] & 0x0F]);
    }
    return out;
}

bool HasClientAuthEku(PCCERT_CONTEXT pCert)
{
    DWORD cb = 0;
    if (!::CertGetEnhancedKeyUsage(pCert, 0, nullptr, &cb) || cb == 0) return false;
    std::vector<BYTE> buf(cb);
    PCERT_ENHKEY_USAGE usage = reinterpret_cast<PCERT_ENHKEY_USAGE>(buf.data());
    if (!::CertGetEnhancedKeyUsage(pCert, 0, usage, &cb)) return false;
    if (usage->cUsageIdentifier == 0) return true; // «любое» использование
    for (DWORD i = 0; i < usage->cUsageIdentifier; ++i) {
        if (usage->rgpszUsageIdentifier[i] &&
            ::strcmp(usage->rgpszUsageIdentifier[i], szOID_PKIX_KP_CLIENT_AUTH) == 0)
            return true;
    }
    return false;
}

bool IsTimeValid(PCCERT_CONTEXT pCert)
{
    FILETIME now = {};
    ::GetSystemTimeAsFileTime(&now);
    return ::CertVerifyTimeValidity(&now, pCert->pCertInfo) == 0;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// SessionKeyPair
// ---------------------------------------------------------------------------
SessionKeyPair::~SessionKeyPair() { Destroy(); }

HRESULT SessionKeyPair::Generate()
{
    std::lock_guard<std::mutex> lock(_mtx);

    if (_hKey) { ::BCryptDestroyKey(_hKey); _hKey = nullptr; }
    if (_hAlg) { ::BCryptCloseAlgorithmProvider(_hAlg, 0); _hAlg = nullptr; }

    NTSTATUS st = ::BCryptOpenAlgorithmProvider(&_hAlg, BCRYPT_RSA_ALGORITHM, nullptr, 0);
    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_CNG, L"BCryptOpenAlgorithmProvider(RSA): " + Logger::NtToString(st));
        return NtStatusToHr(st);
    }

    st = ::BCryptGenerateKeyPair(_hAlg, &_hKey, kRsaKeyBits, 0);
    if (st != STATUS_SUCCESS) {
        ::BCryptCloseAlgorithmProvider(_hAlg, 0); _hAlg = nullptr;
        ECP_LOG_ERR(EVT_ERR_CNG, L"BCryptGenerateKeyPair: " + Logger::NtToString(st));
        return NtStatusToHr(st);
    }

    st = ::BCryptFinalizeKeyPair(_hKey, 0);
    if (st != STATUS_SUCCESS) {
        ::BCryptDestroyKey(_hKey); _hKey = nullptr;
        ::BCryptCloseAlgorithmProvider(_hAlg, 0); _hAlg = nullptr;
        ECP_LOG_ERR(EVT_ERR_CNG, L"BCryptFinalizeKeyPair: " + Logger::NtToString(st));
        return NtStatusToHr(st);
    }

    return S_OK;
}

void SessionKeyPair::Destroy() noexcept
{
    std::lock_guard<std::mutex> lock(_mtx);
    if (_hKey) {
        // BCryptDestroyKey гарантированно зачищает материал ключа в куче CNG.
        ::BCryptDestroyKey(_hKey);
        _hKey = nullptr;
    }
    if (_hAlg) {
        ::BCryptCloseAlgorithmProvider(_hAlg, 0);
        _hAlg = nullptr;
    }
}

bool SessionKeyPair::IsValid() const noexcept
{
    std::lock_guard<std::mutex> lock(_mtx);
    return _hKey != nullptr;
}

HRESULT SessionKeyPair::ExportPublicKeySpki(std::vector<BYTE>& der) const
{
    der.clear();
    std::lock_guard<std::mutex> lock(_mtx);
    if (!_hKey) return E_NOT_VALID_STATE;

    ULONG cb = 0;
    NTSTATUS st = ::BCryptExportKey(_hKey, nullptr, BCRYPT_RSAPUBLIC_BLOB, nullptr, 0, &cb, 0);
    if (st != STATUS_SUCCESS) return NtStatusToHr(st);

    std::vector<BYTE> blob(cb);
    st = ::BCryptExportKey(_hKey, nullptr, BCRYPT_RSAPUBLIC_BLOB, blob.data(), cb, &cb, 0);
    if (st != STATUS_SUCCESS) return NtStatusToHr(st);
    blob.resize(cb);

    return RsaPublicBlobToSpki(blob, der);
}

HRESULT SessionKeyPair::DecryptOaep(const std::vector<BYTE>& cipher, std::vector<BYTE>& plain) const
{
    plain.clear();
    if (cipher.empty()) return E_INVALIDARG;

    std::lock_guard<std::mutex> lock(_mtx);
    if (!_hKey) return E_NOT_VALID_STATE;

    BCRYPT_OAEP_PADDING_INFO oaep = {};
    oaep.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    oaep.pbLabel  = nullptr;
    oaep.cbLabel  = 0;

    ULONG cb = 0;
    NTSTATUS st = ::BCryptDecrypt(_hKey,
                                  const_cast<PUCHAR>(cipher.data()), static_cast<ULONG>(cipher.size()),
                                  &oaep, nullptr, 0, nullptr, 0, &cb, BCRYPT_PAD_OAEP);
    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_CNG, L"BCryptDecrypt(size): " + Logger::NtToString(st));
        return NtStatusToHr(st);
    }

    plain.resize(cb);
    st = ::BCryptDecrypt(_hKey,
                         const_cast<PUCHAR>(cipher.data()), static_cast<ULONG>(cipher.size()),
                         &oaep, nullptr, 0, plain.data(), cb, &cb, BCRYPT_PAD_OAEP);
    if (st != STATUS_SUCCESS) {
        SecureWipe(plain);
        ECP_LOG_ERR(EVT_ERR_CNG, L"BCryptDecrypt: " + Logger::NtToString(st));
        return NtStatusToHr(st);
    }
    plain.resize(cb);
    return S_OK;
}

// ---------------------------------------------------------------------------
HRESULT GenerateRandomBytes(std::vector<BYTE>& out, size_t count)
{
    out.assign(count, 0);
    NTSTATUS st = ::BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(count),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != STATUS_SUCCESS) {
        SecureWipe(out);
        return NtStatusToHr(st);
    }
    return S_OK;
}

// ---------------------------------------------------------------------------
// CertManager
// ---------------------------------------------------------------------------
HRESULT CertManager::ImportEphemeralPfx(const std::vector<BYTE>& pfxBlob,
                                        const std::wstring& pfxPassword,
                                        EphemeralCertContext& out)
{
    out = EphemeralCertContext{};
    if (pfxBlob.empty()) return E_INVALIDARG;

    CRYPT_DATA_BLOB blob = {};
    blob.cbData = static_cast<DWORD>(pfxBlob.size());
    blob.pbData = const_cast<BYTE*>(pfxBlob.data());

    // CRYPT_MACHINE_KEYSET: ключ доступен LSA под NT AUTHORITY\SYSTEM.
    // PKCS12_ALWAYS_CNG_KSP: ключ попадает в Microsoft Software Key Storage Provider.
    const DWORD flags = CRYPT_MACHINE_KEYSET | PKCS12_ALWAYS_CNG_KSP;

    HCERTSTORE hTemp = ::PFXImportCertStore(&blob, pfxPassword.c_str(), flags);
    if (!hTemp) {
        DWORD err = ::GetLastError();
        ECP_LOG_ERR(EVT_ERR_CERT, L"PFXImportCertStore: " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    HRESULT hr = E_FAIL;
    PCCERT_CONTEXT pCert = nullptr;
    PCCERT_CONTEXT pStored = nullptr;
    HCERTSTORE hMy = nullptr;

    while ((pCert = ::CertEnumCertificatesInStore(hTemp, pCert)) != nullptr) {
        DWORD cb = 0;
        if (!::CertGetCertificateContextProperty(pCert, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cb) || cb == 0)
            continue;

        std::vector<BYTE> propBuf(cb);
        if (!::CertGetCertificateContextProperty(pCert, CERT_KEY_PROV_INFO_PROP_ID, propBuf.data(), &cb))
            continue;

        const CRYPT_KEY_PROV_INFO* kpi = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(propBuf.data());
        if (!kpi->pwszContainerName) continue;

        out.ContainerName = kpi->pwszContainerName;
        out.ProviderName  = kpi->pwszProvName ? kpi->pwszProvName : MS_KEY_STORAGE_PROVIDER;
        out.KeySpec       = kpi->dwKeySpec ? kpi->dwKeySpec : AT_KEYEXCHANGE;

        BYTE thumb[20] = {};
        DWORD cbThumb = sizeof(thumb);
        if (::CertGetCertificateContextProperty(pCert, CERT_HASH_PROP_ID, thumb, &cbThumb))
            out.Thumbprint = BlobToHex(thumb, cbThumb);

        hMy = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                              CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
                              L"MY");
        if (!hMy) {
            hr = HRESULT_FROM_WIN32(::GetLastError());
            ECP_LOG_ERR(EVT_ERR_CERT, L"CertOpenStore(LocalMachine\\My): " + Logger::HrToString(hr));
            ::CertFreeCertificateContext(pCert);
            break;
        }

        if (!::CertAddCertificateContextToStore(hMy, pCert,
                                                CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES,
                                                &pStored)) {
            hr = HRESULT_FROM_WIN32(::GetLastError());
            ECP_LOG_ERR(EVT_ERR_CERT, L"CertAddCertificateContextToStore: " + Logger::HrToString(hr));
            ::CertFreeCertificateContext(pCert);
            break;
        }

        out.Valid = true;
        hr = S_OK;
        ::CertFreeCertificateContext(pCert);
        break;
    }

    if (pStored) ::CertFreeCertificateContext(pStored);
    if (hMy)     ::CertCloseStore(hMy, 0);
    ::CertCloseStore(hTemp, CERT_CLOSE_STORE_FORCE_FLAG);

    if (!out.Valid && SUCCEEDED(hr)) hr = HRESULT_FROM_WIN32(CRYPT_E_NOT_FOUND);
    return hr;
}

HRESULT CertManager::DestroyEphemeralCert(const EphemeralCertContext& ctx) noexcept
{
    if (!ctx.Valid) return S_FALSE;
    HRESULT hr = S_OK;

    // 1) Удаляем сертификат из LocalMachine\My по отпечатку.
    if (!ctx.Thumbprint.empty()) {
        HCERTSTORE hMy = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                         CERT_SYSTEM_STORE_LOCAL_MACHINE, L"MY");
        if (hMy) {
            std::vector<BYTE> thumb;
            thumb.reserve(ctx.Thumbprint.size() / 2);
            for (size_t i = 0; i + 1 < ctx.Thumbprint.size(); i += 2) {
                auto hexVal = [](wchar_t c) -> int {
                    if (c >= L'0' && c <= L'9') return c - L'0';
                    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
                    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
                    return -1;
                };
                int hi = hexVal(ctx.Thumbprint[i]), lo = hexVal(ctx.Thumbprint[i + 1]);
                if (hi < 0 || lo < 0) { thumb.clear(); break; }
                thumb.push_back(static_cast<BYTE>((hi << 4) | lo));
            }
            if (!thumb.empty()) {
                CRYPT_HASH_BLOB hb = {};
                hb.cbData = static_cast<DWORD>(thumb.size());
                hb.pbData = thumb.data();
                PCCERT_CONTEXT pFound = ::CertFindCertificateInStore(
                    hMy, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_HASH, &hb, nullptr);
                if (pFound) {
                    // CertDeleteCertificateFromStore освобождает контекст.
                    if (!::CertDeleteCertificateFromStore(pFound))
                        hr = HRESULT_FROM_WIN32(::GetLastError());
                }
            }
            ::CertCloseStore(hMy, 0);
        }
    }

    // 2) Уничтожаем ключевой контейнер KSP.
    if (!ctx.ContainerName.empty()) {
        NCRYPT_PROV_HANDLE hProv = 0;
        SECURITY_STATUS ss = ::NCryptOpenStorageProvider(
            &hProv, ctx.ProviderName.empty() ? MS_KEY_STORAGE_PROVIDER : ctx.ProviderName.c_str(), 0);
        if (ss == ERROR_SUCCESS) {
            NCRYPT_KEY_HANDLE hKey = 0;
            ss = ::NCryptOpenKey(hProv, &hKey, ctx.ContainerName.c_str(),
                                 ctx.KeySpec, NCRYPT_MACHINE_KEY_FLAG);
            if (ss == ERROR_SUCCESS) {
                ss = ::NCryptDeleteKey(hKey, 0);   // хэндл закрывается внутри
                if (ss != ERROR_SUCCESS) hr = HRESULT_FROM_WIN32(static_cast<DWORD>(ss));
            }
            ::NCryptFreeObject(hProv);
        }
    }
    return hr;
}

PCCERT_CONTEXT CertManager::FindMachineClientCert(const std::wstring& thumbprintHex,
                                                  const std::wstring& subjectHint)
{
    HCERTSTORE hMy = ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG,
                                     L"MY");
    if (!hMy) {
        ECP_LOG_ERR(EVT_ERR_MTLS, L"CertOpenStore(LocalMachine\\My): " +
                    Logger::Win32ToString(::GetLastError()));
        return nullptr;
    }

    PCCERT_CONTEXT result = nullptr;

    // 1) По отпечатку.
    if (!thumbprintHex.empty()) {
        std::vector<BYTE> thumb;
        for (size_t i = 0; i + 1 < thumbprintHex.size(); i += 2) {
            auto hexVal = [](wchar_t c) -> int {
                if (c >= L'0' && c <= L'9') return c - L'0';
                if (c >= L'a' && c <= L'f') return c - L'a' + 10;
                if (c >= L'A' && c <= L'F') return c - L'A' + 10;
                return -1;
            };
            int hi = hexVal(thumbprintHex[i]), lo = hexVal(thumbprintHex[i + 1]);
            if (hi < 0 || lo < 0) { thumb.clear(); break; }
            thumb.push_back(static_cast<BYTE>((hi << 4) | lo));
        }
        if (thumb.size() == 20) {
            CRYPT_HASH_BLOB hb = {};
            hb.cbData = static_cast<DWORD>(thumb.size());
            hb.pbData = thumb.data();
            result = ::CertFindCertificateInStore(hMy, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                  0, CERT_FIND_HASH, &hb, nullptr);
        }
    }

    // 2) По подстроке Subject.
    if (!result && !subjectHint.empty()) {
        PCCERT_CONTEXT p = nullptr;
        while ((p = ::CertFindCertificateInStore(hMy, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                 0, CERT_FIND_SUBJECT_STR_W,
                                                 subjectHint.c_str(), p)) != nullptr) {
            DWORD cb = 0;
            bool hasKey = ::CertGetCertificateContextProperty(p, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cb) && cb > 0;
            if (IsTimeValid(p) && HasClientAuthEku(p) && hasKey) {
                result = ::CertDuplicateCertificateContext(p);
                ::CertFreeCertificateContext(p);
                break;
            }
        }
    }

    // 3) Первый валидный сертификат Client Authentication с приватным ключом.
    if (!result) {
        PCCERT_CONTEXT p = nullptr;
        while ((p = ::CertEnumCertificatesInStore(hMy, p)) != nullptr) {
            DWORD cb = 0;
            bool hasKey = ::CertGetCertificateContextProperty(p, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cb) && cb > 0;
            if (hasKey && IsTimeValid(p) && HasClientAuthEku(p)) {
                result = ::CertDuplicateCertificateContext(p);
                ::CertFreeCertificateContext(p);
                break;
            }
        }
    }

    ::CertCloseStore(hMy, 0);

    if (!result)
        ECP_LOG_ERR(EVT_ERR_MTLS, L"Машинный сертификат для mTLS не найден в LocalMachine\\My");

    return result;
}

} // namespace ecp
