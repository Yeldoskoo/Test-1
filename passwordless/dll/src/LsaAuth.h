// LsaAuth.h — сборка сериализованных LSA-структур для winlogon.
//
// ВАЖНО ПО АРХИТЕКТУРЕ:
// Credential Provider НЕ вызывает LsaLogonUser сам. Он возвращает из
// ICredentialProviderCredential::GetSerialization блоб, который winlogon.exe
// передаёт в LsaLogonUser в собственном контексте. Только так создаётся
// интерактивная сессия, привязанная к рабочему столу WinSta0\Winlogon.
// Прямой вызов LsaLogonUser из DLL создаёт «висячую» logon-сессию и НЕ
// разблокирует рабочий стол.
//
// Поэтому:
//   * BuildCertificateLogonBlob / BuildInteractiveLogonBlob — продуктивный путь.
//   * ValidateCertificateLogon — диагностический прямой LsaLogonUser
//     (LOGON32_LOGON_NETWORK), используется только для самопроверки развёртывания.
#pragma once
#include "Common.h"

namespace ecp {

// Публичная структура из документации Microsoft, отсутствует в ряде версий SDK.
#pragma pack(push, 1)
typedef struct _ECP_KERB_SMARTCARD_CSP_INFO {
    DWORD   dwCspInfoLen;
    DWORD   MessageType;          // = 1
    union {
        PVOID   ContextInformation;
        ULONG64 SpaceHolderForWow64;
    };
    DWORD   flags;
    DWORD   KeySpec;              // AT_KEYEXCHANGE
    ULONG   nCardNameOffset;      // смещения в WCHAR от &bBuffer
    ULONG   nReaderNameOffset;
    ULONG   nContainerNameOffset;
    ULONG   nCSPNameOffset;
    WCHAR   bBuffer;              // CardName\0 ReaderName\0 ContainerName\0 CSPName\0
} ECP_KERB_SMARTCARD_CSP_INFO;
#pragma pack(pop)

struct CertificateLogonRequest {
    bool         IsUnlock = false;      // CPUS_UNLOCK_WORKSTATION
    LUID         LogonId = {};          // требуется только при IsUnlock
    std::wstring DomainName;            // NetBIOS-имя домена
    std::wstring UserName;              // sAMAccountName
    std::wstring Pin;                   // обычно пусто (Software KSP без PIN)
    std::wstring ContainerName;         // ключевой контейнер KSP
    std::wstring ProviderName;          // MS_KEY_STORAGE_PROVIDER
    DWORD        KeySpec = AT_KEYEXCHANGE;
};

class LsaAuth {
public:
    // Собирает KERB_CERTIFICATE_LOGON / KERB_CERTIFICATE_UNLOCK_LOGON.
    // Все указатели внутри блоба — байтовые смещения от начала блоба.
    static HRESULT BuildCertificateLogonBlob(const CertificateLogonRequest& req,
                                             std::vector<BYTE>& blob,
                                             ULONG& authPackage);

    // Собирает KERB_INTERACTIVE_UNLOCK_LOGON для Fallback-входа.
    // Пароль защищается CredProtect при необходимости (CPUS_CREDUI не поддержан).
    static HRESULT BuildInteractiveLogonBlob(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                             const std::wstring& domain,
                                             const std::wstring& user,
                                             const std::wstring& password,
                                             std::vector<BYTE>& blob,
                                             ULONG& authPackage);

    // Диагностика развёртывания: прямой LsaLogonUser сетевым типом.
    // Не используется в основном потоке входа.
    static HRESULT ValidateCertificateLogon(const CertificateLogonRequest& req,
                                            NTSTATUS& substatus);

    // Разбор "DOMAIN\user" / "user@domain.local" / "user".
    static void SplitAccountName(const std::wstring& raw,
                                 std::wstring& domain,
                                 std::wstring& user);
};

} // namespace ecp
