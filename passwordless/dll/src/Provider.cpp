#include "Provider.h"
#include "Credential.h"
#include "Guids.h"
#include "Logger.h"
#include "Policy.h"
#include "Util.h"

#include <propkey.h>

namespace ecp {

CProvider::CProvider() : _cRef(1)
{
    DllAddRef();
    _cfg = Config::Get();
}

CProvider::~CProvider()
{
    ReleaseCredentials();
    DllRelease();
}

HRESULT CProvider::CreateInstance(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    CProvider* p = new (std::nothrow) CProvider();
    if (!p) return E_OUTOFMEMORY;

    HRESULT hr = p->QueryInterface(riid, ppv);
    p->Release();
    return hr;
}

// ---------------------------------------------------------------------------
IFACEMETHODIMP CProvider::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProvider)) {
        *ppv = static_cast<ICredentialProvider*>(this);
    } else if (riid == __uuidof(ICredentialProviderSetUserArray)) {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
    } else {
        return E_NOINTERFACE;
    }
    AddRef();
    return S_OK;
}

IFACEMETHODIMP_(ULONG) CProvider::AddRef() { return ::InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) CProvider::Release()
{
    LONG n = ::InterlockedDecrement(&_cRef);
    if (n == 0) delete this;
    return n;
}

// ---------------------------------------------------------------------------
void CProvider::ReleaseCredentials() noexcept
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    for (CCredential* c : _credentials) if (c) c->Release();
    _credentials.clear();
    _defaultIndex = CREDENTIAL_PROVIDER_NO_DEFAULT;
    _autoLogonWithDefault = false;
    _enumerated = false;
}

// ---------------------------------------------------------------------------
IFACEMETHODIMP CProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags)
{
    Logger::Instance().Init();

    std::lock_guard<std::recursive_mutex> lock(_mtx);

    // Аварийный выключатель: HKLM\...\EnterpriseCredentialProvider\Enabled = 0.
    if (!Config::Get().Enabled) {
        ECP_LOG_WARN(EVT_ERR_CONFIG,
            L"Провайдер отключён параметром Enabled=0 — плитки не создаются");
        return E_NOTIMPL;
    }

    switch (cpus) {
    case CPUS_LOGON:
    case CPUS_UNLOCK_WORKSTATION:
        _cpus    = cpus;
        _dwFlags = dwFlags;
        _cfg     = Config::Get();
        ReleaseCredentials();
        return S_OK;

    case CPUS_CREDUI:
    case CPUS_CHANGE_PASSWORD:
    case CPUS_PLAP:
    default:
        // Сценарии не поддерживаются: система использует штатные провайдеры.
        return E_NOTIMPL;
    }
}

IFACEMETHODIMP CProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP CProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext)
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    _events.Reset();
    if (pcpe) {
        _events = ComPtr<ICredentialProviderEvents>(pcpe);
        _adviseContext = upAdviseContext;
    }
    return S_OK;
}

IFACEMETHODIMP CProvider::UnAdvise()
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    _events.Reset();
    _adviseContext = 0;
    return S_OK;
}

IFACEMETHODIMP CProvider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    if (!pdwCount) return E_POINTER;
    *pdwCount = FID_COUNT;
    return S_OK;
}

IFACEMETHODIMP CProvider::GetFieldDescriptorAt(DWORD dwIndex,
                                               CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    if (!ppcpfd) return E_POINTER;
    *ppcpfd = nullptr;
    if (dwIndex >= FID_COUNT) return E_INVALIDARG;

    auto* copy = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
        ::CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!copy) return E_OUTOFMEMORY;

    *copy = g_fieldDescriptors[dwIndex];
    copy->pszLabel = nullptr;
    HRESULT hr = CoTaskStringCopy(g_fieldDescriptors[dwIndex].pszLabel, &copy->pszLabel);
    if (FAILED(hr)) { ::CoTaskMemFree(copy); return hr; }

    *ppcpfd = copy;
    return S_OK;
}

// ---------------------------------------------------------------------------
// Local Admin Bypass
// ---------------------------------------------------------------------------
bool CProvider::ShouldBypassForUser(ICredentialProviderUser* pUser) const
{
    if (!_cfg.BypassLocalAccounts || !pUser) return false;

    PWSTR sid = nullptr;
    if (FAILED(pUser->GetSid(&sid)) || !sid) return true;   // не смогли определить — не рискуем

    const std::wstring sidStr(sid);
    ::CoTaskMemFree(sid);

    if (Policy::IsLocalAccountSid(sidStr)) {
        ECP_LOG_INFO(EVT_LOCAL_BYPASS,
            L"Локальная учётная запись " + sidStr +
            L" — QR-провайдер отключён, управление передано парольному провайдеру Windows");
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
IFACEMETHODIMP CProvider::SetUserArray(ICredentialProviderUserArray* users)
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    _users.Reset();
    if (users) _users = ComPtr<ICredentialProviderUserArray>(users);
    _enumerated = false;
    return S_OK;
}

HRESULT CProvider::EnumerateCredentials()
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    if (_enumerated) return S_OK;

    ReleaseCredentials();

    // Компьютер вне домена — провайдер не имеет смысла.
    if (!Policy::IsMachineDomainJoined()) {
        ECP_LOG_WARN(EVT_LOCAL_BYPASS, L"Компьютер не в домене AD — плитки QR не создаются");
        _enumerated = true;
        return S_OK;
    }

    DWORD userCount = 0;
    if (_users) _users->GetCount(&userCount);

    for (DWORD i = 0; i < userCount; ++i) {
        ComPtr<ICredentialProviderUser> user;
        if (FAILED(_users->GetAt(i, user.GetAddressOf())) || !user) continue;

        if (ShouldBypassForUser(user.Get())) continue;

        CCredential* cred = nullptr;
        HRESULT hr = CCredential::Create(_cpus, this, user.Get(), /*fallbackOnly*/ false, &cred);
        if (SUCCEEDED(hr) && cred) {
            _credentials.push_back(cred);
        } else {
            ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Не удалось создать плитку: " + Logger::HrToString(hr));
        }
    }

    // Универсальная плитка «Вход по QR-коду» (для CPUS_LOGON, когда список
    // пользователей пуст либо требуется вход произвольной учётной записью).
    if (_cpus == CPUS_LOGON) {
        CCredential* generic = nullptr;
        HRESULT hr = CCredential::Create(_cpus, this, nullptr, /*fallbackOnly*/ false, &generic);
        if (SUCCEEDED(hr) && generic) _credentials.push_back(generic);
    }

    _enumerated = true;
    return S_OK;
}

IFACEMETHODIMP CProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault,
                                             BOOL* pbAutoLogonWithDefault)
{
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

    std::lock_guard<std::recursive_mutex> lock(_mtx);

    HRESULT hr = EnumerateCredentials();
    if (FAILED(hr)) return hr;

    *pdwCount              = static_cast<DWORD>(_credentials.size());
    *pdwDefault            = CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = FALSE;

    // Если какая-то плитка готова к авто-входу — назначаем её умолчанием.
    for (size_t i = 0; i < _credentials.size(); ++i) {
        if (_credentials[i] && _credentials[i]->IsAutoLogonPending()) {
            *pdwDefault             = static_cast<DWORD>(i);
            *pbAutoLogonWithDefault = TRUE;
            break;
        }
    }
    return S_OK;
}

IFACEMETHODIMP CProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
{
    if (!ppcpc) return E_POINTER;
    *ppcpc = nullptr;

    std::lock_guard<std::recursive_mutex> lock(_mtx);
    if (dwIndex >= _credentials.size() || !_credentials[dwIndex]) return E_INVALIDARG;

    return _credentials[dwIndex]->QueryInterface(__uuidof(ICredentialProviderCredential),
                                                 reinterpret_cast<void**>(ppcpc));
}

// ---------------------------------------------------------------------------
void CProvider::NotifyCredentialsChanged(CCredential*)
{
    ComPtr<ICredentialProviderEvents> events;
    UINT_PTR ctx = 0;
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        events = _events;
        ctx    = _adviseContext;
    }
    if (events) events->CredentialsChanged(ctx);
}

} // namespace ecp
