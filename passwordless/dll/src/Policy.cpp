#include "Policy.h"
#include "Logger.h"
#include "Util.h"

#include <winevt.h>
#include <lm.h>
#include <dsrole.h>
#include <sddl.h>

#pragma comment(lib, "Wevtapi.lib")
#pragma comment(lib, "Netapi32.lib")
#pragma comment(lib, "Advapi32.lib")

namespace ecp {

namespace {

// SID домена этого компьютера (домен локальных учётных записей).
bool GetLocalMachineDomainSid(std::vector<BYTE>& sidOut)
{
    sidOut.clear();

    // Учётная запись "Administrator" всегда существует локально; её SID даёт
    // домен машины (S-1-5-21-x-y-z).
    // Имя встроенного администратора может быть изменено политикой, поэтому
    // домен машины берём напрямую из LSA.
    LSA_OBJECT_ATTRIBUTES oa = {};
    LSA_HANDLE hPolicy = nullptr;
    NTSTATUS st = ::LsaOpenPolicy(nullptr, &oa, POLICY_VIEW_LOCAL_INFORMATION, &hPolicy);
    if (st != STATUS_SUCCESS) return false;

    PPOLICY_ACCOUNT_DOMAIN_INFO info = nullptr;
    st = ::LsaQueryInformationPolicy(hPolicy, PolicyAccountDomainInformation,
                                     reinterpret_cast<PVOID*>(&info));
    bool ok = false;
    if (st == STATUS_SUCCESS && info && info->DomainSid) {
        const DWORD cb = ::GetLengthSid(info->DomainSid);
        sidOut.resize(cb);
        ok = ::CopySid(cb, reinterpret_cast<PSID>(sidOut.data()), info->DomainSid) != FALSE;
    }
    if (info) ::LsaFreeMemory(info);
    ::LsaClose(hPolicy);
    return ok;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
bool Policy::IsMachineDomainJoined()
{
    PDSROLE_PRIMARY_DOMAIN_INFO_BASIC info = nullptr;
    DWORD rc = ::DsRoleGetPrimaryDomainInformation(nullptr, DsRolePrimaryDomainInfoBasic,
                                                   reinterpret_cast<PBYTE*>(&info));
    if (rc != ERROR_SUCCESS || !info) return false;

    const bool joined = (info->MachineRole == DsRole_RoleMemberWorkstation ||
                         info->MachineRole == DsRole_RoleMemberServer ||
                         info->MachineRole == DsRole_RoleBackupDomainController ||
                         info->MachineRole == DsRole_RolePrimaryDomainController);
    ::DsRoleFreeMemory(info);
    return joined;
}

bool Policy::IsLocalAccountSid(const std::wstring& sidString)
{
    if (sidString.empty()) return false;

    PSID pSid = nullptr;
    if (!::ConvertStringSidToSidW(sidString.c_str(), &pSid) || !pSid) return false;

    bool isLocal = false;

    std::vector<BYTE> machineDomainSid;
    if (GetLocalMachineDomainSid(machineDomainSid) && !machineDomainSid.empty()) {
        BOOL equal = FALSE;
        if (::EqualDomainSid(pSid, reinterpret_cast<PSID>(machineDomainSid.data()), &equal))
            isLocal = (equal != FALSE);
    }

    // Встроенные (S-1-5-32-*) также считаем локальными.
    if (!isLocal) {
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        PSID_IDENTIFIER_AUTHORITY pAuth = ::GetSidIdentifierAuthority(pSid);
        PUCHAR pCount = ::GetSidSubAuthorityCount(pSid);
        if (pAuth && pCount && *pCount >= 1 &&
            ::memcmp(pAuth, &ntAuth, sizeof(ntAuth)) == 0 &&
            *::GetSidSubAuthority(pSid, 0) == SECURITY_BUILTIN_DOMAIN_RID) {
            isLocal = true;
        }
    }

    ::LocalFree(pSid);
    return isLocal;
}

bool Policy::IsLocalAccountName(const std::wstring& rawName)
{
    const std::wstring s = util::TrimW(rawName);
    if (s.empty()) return false;

    if (util::IStartsWithW(s, L".\\")) return true;

    const std::wstring computer = util::GetComputerNameW_();
    if (util::IStartsWithW(s, computer + L"\\")) return true;

    // Имя без домена на машине вне домена — локальная учётная запись.
    if (s.find(L'\\') == std::wstring::npos && s.find(L'@') == std::wstring::npos)
        return !IsMachineDomainJoined();

    return false;
}

// ---------------------------------------------------------------------------
bool Policy::SecondsSinceWorkstationLock(uint64_t& secondsAgo)
{
    secondsAgo = 0;

    // Событие 4800 «The workstation was locked», журнал Security.
    // Требуется включённый аудит: «Audit Other Logon/Logoff Events» (Success).
    static PCWSTR kQuery =
        L"*[System[(EventID=4800)]]";

    EVT_HANDLE hResults = ::EvtQuery(nullptr, L"Security", kQuery,
                                     EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hResults) {
        DWORD err = ::GetLastError();
        ECP_LOG_WARN(EVT_GRACE_ENFORCED,
            L"EvtQuery(Security/4800) недоступен: " + Logger::Win32ToString(err) +
            L". Проверьте политику аудита «Other Logon/Logoff Events».");
        return false;
    }

    bool found = false;
    EVT_HANDLE hEvent = nullptr;
    DWORD returned = 0;

    if (::EvtNext(hResults, 1, &hEvent, INFINITE, 0, &returned) && returned == 1 && hEvent) {
        EVT_HANDLE hCtx = ::EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem);
        if (hCtx) {
            DWORD cbUsed = 0, propCount = 0;
            ::EvtRender(hCtx, hEvent, EvtRenderEventValues, 0, nullptr, &cbUsed, &propCount);
            if (cbUsed > 0) {
                std::vector<BYTE> buf(cbUsed);
                if (::EvtRender(hCtx, hEvent, EvtRenderEventValues,
                                cbUsed, buf.data(), &cbUsed, &propCount)) {
                    auto* values = reinterpret_cast<PEVT_VARIANT>(buf.data());
                    if (propCount > EvtSystemTimeCreated &&
                        values[EvtSystemTimeCreated].Type == EvtVarTypeFileTime) {

                        ULARGE_INTEGER evt;
                        evt.QuadPart = values[EvtSystemTimeCreated].FileTimeVal;

                        FILETIME nowFt = {};
                        ::GetSystemTimeAsFileTime(&nowFt);
                        ULARGE_INTEGER now;
                        now.LowPart  = nowFt.dwLowDateTime;
                        now.HighPart = nowFt.dwHighDateTime;

                        if (now.QuadPart > evt.QuadPart) {
                            secondsAgo = (now.QuadPart - evt.QuadPart) / 10000000ULL;
                            found = true;
                        } else {
                            secondsAgo = 0;
                            found = true;
                        }
                    }
                }
            }
            ::EvtClose(hCtx);
        }
        ::EvtClose(hEvent);
    }

    ::EvtClose(hResults);
    return found;
}

bool Policy::IsWithinGracePeriod(DWORD gracePeriodSeconds)
{
    uint64_t elapsed = 0;
    if (!SecondsSinceWorkstationLock(elapsed)) {
        // Fail-closed: при отсутствии данных считаем грейс-период истёкшим.
        ECP_LOG_WARN(EVT_GRACE_ENFORCED,
            L"Время блокировки не определено — применяется строгая политика (только QR/Fallback).");
        return false;
    }
    return elapsed < static_cast<uint64_t>(gracePeriodSeconds);
}

} // namespace ecp
