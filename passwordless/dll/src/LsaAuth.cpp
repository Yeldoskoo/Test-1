#include "LsaAuth.h"
#include "Logger.h"
#include "Util.h"

#pragma comment(lib, "Secur32.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Credui.lib")

namespace ecp {

namespace {

// Записывает строку в блоб и заполняет UNICODE_STRING смещением.
void AppendUnicodeString(std::vector<BYTE>& blob, UNICODE_STRING& us, const std::wstring& value)
{
    const size_t cb = value.size() * sizeof(WCHAR);
    us.Length        = static_cast<USHORT>(cb);
    us.MaximumLength = static_cast<USHORT>(cb);

    if (cb == 0) {
        us.Buffer = nullptr;
        return;
    }
    const size_t offset = blob.size();
    blob.insert(blob.end(),
                reinterpret_cast<const BYTE*>(value.data()),
                reinterpret_cast<const BYTE*>(value.data()) + cb);
    // Указатель хранится как смещение от начала блоба — LSA ожидает
    // self-relative представление при передаче через winlogon.
    us.Buffer = reinterpret_cast<PWSTR>(static_cast<ULONG_PTR>(offset));
}

// Выравнивание вверх до кратности align.
void AlignBlob(std::vector<BYTE>& blob, size_t align)
{
    while (blob.size() % align) blob.push_back(0);
}

HRESULT ProtectPasswordIfNeeded(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                const std::wstring& plain,
                                std::wstring& out)
{
    out = plain;
    if (cpus != CPUS_CREDUI) return S_OK;   // защита требуется только для CredUI

    CRED_PROTECTION_TYPE type = CredUnprotected;
    if (::CredIsProtectedW(const_cast<PWSTR>(plain.c_str()), &type) &&
        (type == CredUserProtection || type == CredTrustedProtection)) {
        return S_OK;
    }

    DWORD cch = 0;
    ::CredProtectW(FALSE, const_cast<PWSTR>(plain.c_str()),
                   static_cast<DWORD>(plain.size() + 1), nullptr, &cch, nullptr);
    if (cch == 0) return HRESULT_FROM_WIN32(::GetLastError());

    std::wstring buf(cch, L'\0');
    if (!::CredProtectW(FALSE, const_cast<PWSTR>(plain.c_str()),
                        static_cast<DWORD>(plain.size() + 1), &buf[0], &cch, nullptr)) {
        SecureWipe(buf);
        return HRESULT_FROM_WIN32(::GetLastError());
    }
    buf.resize(::wcsnlen(buf.c_str(), buf.size()));
    out = buf;
    SecureWipe(buf);
    return S_OK;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
void LsaAuth::SplitAccountName(const std::wstring& raw, std::wstring& domain, std::wstring& user)
{
    domain.clear();
    user.clear();

    const std::wstring s = util::TrimW(raw);
    if (s.empty()) return;

    const size_t bs = s.find(L'\\');
    if (bs != std::wstring::npos) {
        domain = s.substr(0, bs);
        user   = s.substr(bs + 1);
        if (domain == L".") domain = util::GetComputerNameW_();
        return;
    }

    const size_t at = s.find(L'@');
    if (at != std::wstring::npos) {
        user   = s.substr(0, at);
        domain = s.substr(at + 1);
        return;
    }

    user = s;
}

// ---------------------------------------------------------------------------
HRESULT LsaAuth::BuildCertificateLogonBlob(const CertificateLogonRequest& req,
                                           std::vector<BYTE>& blob,
                                           ULONG& authPackage)
{
    blob.clear();
    authPackage = 0;

    if (req.UserName.empty() || req.ContainerName.empty()) return E_INVALIDARG;

    const std::wstring provider =
        req.ProviderName.empty() ? std::wstring(MS_KEY_STORAGE_PROVIDER) : req.ProviderName;

    // ---- 1. Заголовок ----
    const size_t headerSize = req.IsUnlock ? sizeof(KERB_CERTIFICATE_UNLOCK_LOGON)
                                           : sizeof(KERB_CERTIFICATE_LOGON);
    blob.assign(headerSize, 0);

    KERB_CERTIFICATE_LOGON* logon = nullptr;
    if (req.IsUnlock) {
        auto* unlock = reinterpret_cast<KERB_CERTIFICATE_UNLOCK_LOGON*>(blob.data());
        unlock->LogonId = req.LogonId;
        logon = &unlock->Logon;
        logon->MessageType = KerbCertificateUnlockLogon;
    } else {
        logon = reinterpret_cast<KERB_CERTIFICATE_LOGON*>(blob.data());
        logon->MessageType = KerbCertificateLogon;
    }
    logon->Flags = 0;

    // ---- 2. Строки ----
    // Указатель logon становится недействительным при реаллокации vector,
    // поэтому строки собираются во временные UNICODE_STRING и копируются в конце.
    UNICODE_STRING usDomain = {}, usUser = {}, usPin = {};
    AppendUnicodeString(blob, usDomain, req.DomainName);
    AppendUnicodeString(blob, usUser,   req.UserName);
    AppendUnicodeString(blob, usPin,    req.Pin);

    // ---- 3. KERB_SMARTCARD_CSP_INFO ----
    AlignBlob(blob, sizeof(ULONG_PTR));
    const size_t cspOffset = blob.size();

    // Буфер: CardName '\0' ReaderName '\0' ContainerName '\0' CSPName '\0'
    std::vector<WCHAR> cspStrings;
    const ULONG offCard      = 0;
    cspStrings.push_back(L'\0');                                   // CardName = ""
    const ULONG offReader    = static_cast<ULONG>(cspStrings.size());
    cspStrings.push_back(L'\0');                                   // ReaderName = ""
    const ULONG offContainer = static_cast<ULONG>(cspStrings.size());
    cspStrings.insert(cspStrings.end(), req.ContainerName.begin(), req.ContainerName.end());
    cspStrings.push_back(L'\0');
    const ULONG offCsp       = static_cast<ULONG>(cspStrings.size());
    cspStrings.insert(cspStrings.end(), provider.begin(), provider.end());
    cspStrings.push_back(L'\0');

    // Размер структуры: поля до bBuffer + весь буфер строк.
    const size_t cspHeaderSize = offsetof(ECP_KERB_SMARTCARD_CSP_INFO, bBuffer);
    const size_t cspTotalSize  = cspHeaderSize + cspStrings.size() * sizeof(WCHAR);

    std::vector<BYTE> csp(cspTotalSize, 0);
    auto* cspInfo = reinterpret_cast<ECP_KERB_SMARTCARD_CSP_INFO*>(csp.data());
    cspInfo->dwCspInfoLen        = static_cast<DWORD>(cspTotalSize);
    cspInfo->MessageType         = 1;
    cspInfo->ContextInformation  = nullptr;
    cspInfo->flags               = 0;
    cspInfo->KeySpec             = req.KeySpec ? req.KeySpec : AT_KEYEXCHANGE;
    cspInfo->nCardNameOffset     = offCard;
    cspInfo->nReaderNameOffset   = offReader;
    cspInfo->nContainerNameOffset= offContainer;
    cspInfo->nCSPNameOffset      = offCsp;
    ::memcpy(csp.data() + cspHeaderSize, cspStrings.data(), cspStrings.size() * sizeof(WCHAR));

    blob.insert(blob.end(), csp.begin(), csp.end());
    SecureWipe(csp);

    // ---- 4. Финальная фиксация заголовка ----
    if (req.IsUnlock) {
        auto* unlock = reinterpret_cast<KERB_CERTIFICATE_UNLOCK_LOGON*>(blob.data());
        logon = &unlock->Logon;
    } else {
        logon = reinterpret_cast<KERB_CERTIFICATE_LOGON*>(blob.data());
    }
    logon->DomainName    = usDomain;
    logon->UserName      = usUser;
    logon->Pin           = usPin;
    logon->CspDataLength = static_cast<ULONG>(cspTotalSize);
    logon->CspData       = reinterpret_cast<PUCHAR>(static_cast<ULONG_PTR>(cspOffset));

    // ---- 5. Пакет аутентификации ----
    HANDLE hLsa = nullptr;
    NTSTATUS st = ::LsaConnectUntrusted(&hLsa);
    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_LSA, L"LsaConnectUntrusted: " + Logger::NtToString(st));
        SecureWipe(blob);
        return HRESULT_FROM_WIN32(::LsaNtStatusToWinError(st));
    }

    LSA_STRING pkgName = {};
    char kerb[] = MICROSOFT_KERBEROS_NAME_A;
    pkgName.Buffer        = kerb;
    pkgName.Length        = static_cast<USHORT>(::strlen(kerb));
    pkgName.MaximumLength = static_cast<USHORT>(::strlen(kerb) + 1);

    st = ::LsaLookupAuthenticationPackage(hLsa, &pkgName, &authPackage);
    ::LsaDeregisterLogonProcess(hLsa);

    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_LSA, L"LsaLookupAuthenticationPackage(Kerberos): " + Logger::NtToString(st));
        SecureWipe(blob);
        return HRESULT_FROM_WIN32(::LsaNtStatusToWinError(st));
    }

    return S_OK;
}

// ---------------------------------------------------------------------------
HRESULT LsaAuth::BuildInteractiveLogonBlob(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                           const std::wstring& domain,
                                           const std::wstring& user,
                                           const std::wstring& password,
                                           std::vector<BYTE>& blob,
                                           ULONG& authPackage)
{
    blob.clear();
    authPackage = 0;
    if (user.empty()) return E_INVALIDARG;

    std::wstring protectedPwd;
    HRESULT hr = ProtectPasswordIfNeeded(cpus, password, protectedPwd);
    if (FAILED(hr)) return hr;

    blob.assign(sizeof(KERB_INTERACTIVE_UNLOCK_LOGON), 0);
    auto* kiul = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(blob.data());
    kiul->Logon.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION) ? KerbWorkstationUnlockLogon
                                                                : KerbInteractiveLogon;

    UNICODE_STRING usDomain = {}, usUser = {}, usPwd = {};
    AppendUnicodeString(blob, usDomain, domain);
    AppendUnicodeString(blob, usUser,   user);
    AppendUnicodeString(blob, usPwd,    protectedPwd);
    SecureWipe(protectedPwd);

    kiul = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(blob.data());
    kiul->Logon.LogonDomainName = usDomain;
    kiul->Logon.UserName        = usUser;
    kiul->Logon.Password        = usPwd;
    // LogonId заполняется системой при разблокировке.
    ::ZeroMemory(&kiul->LogonId, sizeof(kiul->LogonId));

    HANDLE hLsa = nullptr;
    NTSTATUS st = ::LsaConnectUntrusted(&hLsa);
    if (st != STATUS_SUCCESS) {
        SecureWipe(blob);
        return HRESULT_FROM_WIN32(::LsaNtStatusToWinError(st));
    }

    LSA_STRING pkgName = {};
    char negotiate[] = "Negotiate";   // NEGOSSP_NAME_A
    pkgName.Buffer        = negotiate;
    pkgName.Length        = static_cast<USHORT>(::strlen(negotiate));
    pkgName.MaximumLength = static_cast<USHORT>(::strlen(negotiate) + 1);

    st = ::LsaLookupAuthenticationPackage(hLsa, &pkgName, &authPackage);
    ::LsaDeregisterLogonProcess(hLsa);

    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_LSA, L"LsaLookupAuthenticationPackage(Negotiate): " + Logger::NtToString(st));
        SecureWipe(blob);
        return HRESULT_FROM_WIN32(::LsaNtStatusToWinError(st));
    }
    return S_OK;
}

// ---------------------------------------------------------------------------
HRESULT LsaAuth::ValidateCertificateLogon(const CertificateLogonRequest& req, NTSTATUS& substatus)
{
    substatus = STATUS_SUCCESS;

    // Требуется SeTcbPrivilege. В winlogon.exe привилегия есть.
    HANDLE hLsa = nullptr;
    LSA_OPERATIONAL_MODE mode = 0;
    char procName[] = "EntQRAuthDiag";
    LSA_STRING name = {};
    name.Buffer        = procName;
    name.Length        = static_cast<USHORT>(::strlen(procName));
    name.MaximumLength = static_cast<USHORT>(::strlen(procName) + 1);

    NTSTATUS st = ::LsaRegisterLogonProcess(&name, &hLsa, &mode);
    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_LSA, L"LsaRegisterLogonProcess: " + Logger::NtToString(st));
        return HRESULT_FROM_WIN32(::LsaNtStatusToWinError(st));
    }

    std::vector<BYTE> blob;
    ULONG authPkg = 0;
    HRESULT hr = BuildCertificateLogonBlob(req, blob, authPkg);
    if (FAILED(hr)) { ::LsaDeregisterLogonProcess(hLsa); return hr; }

    // Для прямого вызова LsaLogonUser указатели должны быть абсолютными:
    // конвертируем смещения обратно в адреса.
    {
        BYTE* base = blob.data();
        auto fixup = [base](UNICODE_STRING& us) {
            if (us.Length) us.Buffer = reinterpret_cast<PWSTR>(base + reinterpret_cast<ULONG_PTR>(us.Buffer));
            else           us.Buffer = nullptr;
        };
        KERB_CERTIFICATE_LOGON* logon =
            req.IsUnlock ? &reinterpret_cast<KERB_CERTIFICATE_UNLOCK_LOGON*>(base)->Logon
                         : reinterpret_cast<KERB_CERTIFICATE_LOGON*>(base);
        fixup(logon->DomainName);
        fixup(logon->UserName);
        fixup(logon->Pin);
        logon->CspData = base + reinterpret_cast<ULONG_PTR>(logon->CspData);
    }

    TOKEN_SOURCE source = {};
    ::memcpy(source.SourceName, "ECPDiag\0", 8);
    ::AllocateLocallyUniqueId(&source.SourceIdentifier);

    LSA_STRING origin = {};
    char originName[] = "EnterpriseQRAuth";
    origin.Buffer        = originName;
    origin.Length        = static_cast<USHORT>(::strlen(originName));
    origin.MaximumLength = static_cast<USHORT>(::strlen(originName) + 1);

    PVOID  profile = nullptr;
    ULONG  cbProfile = 0;
    LUID   logonId = {};
    HANDLE hToken = nullptr;
    QUOTA_LIMITS quotas = {};

    st = ::LsaLogonUser(hLsa, &origin, Network, authPkg,
                        blob.data(), static_cast<ULONG>(blob.size()),
                        nullptr, &source, &profile, &cbProfile,
                        &logonId, &hToken, &quotas, &substatus);

    if (profile) ::LsaFreeReturnBuffer(profile);
    if (hToken)  ::CloseHandle(hToken);
    ::LsaDeregisterLogonProcess(hLsa);
    SecureWipe(blob);

    if (st != STATUS_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_LSA, L"LsaLogonUser(диагностика): " + Logger::NtToString(st) +
                    L" substatus=" + Logger::NtToString(substatus));
        return HRESULT_FROM_WIN32(::LsaNtStatusToWinError(st));
    }
    return S_OK;
}

} // namespace ecp
