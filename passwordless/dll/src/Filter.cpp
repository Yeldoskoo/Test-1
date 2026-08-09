#include "Filter.h"
#include "Config.h"
#include "Guids.h"
#include "Logger.h"
#include "Policy.h"

namespace ecp {

CFilter::CFilter() : _cRef(1) { DllAddRef(); }
CFilter::~CFilter() { DllRelease(); }

HRESULT CFilter::CreateInstance(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    CFilter* p = new (std::nothrow) CFilter();
    if (!p) return E_OUTOFMEMORY;

    HRESULT hr = p->QueryInterface(riid, ppv);
    p->Release();
    return hr;
}

IFACEMETHODIMP CFilter::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderFilter)) {
        *ppv = static_cast<ICredentialProviderFilter*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP_(ULONG) CFilter::AddRef() { return ::InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) CFilter::Release()
{
    LONG n = ::InterlockedDecrement(&_cRef);
    if (n == 0) delete this;
    return n;
}

IFACEMETHODIMP CFilter::Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD /*dwFlags*/,
                               GUID* rgclsidProviders, BOOL* rgbAllow, DWORD cProviders)
{
    if (!rgclsidProviders || !rgbAllow) return E_POINTER;

    Logger::Instance().Init();
    const Config& cfg = Config::Get();

    // По умолчанию разрешаем всё.
    for (DWORD i = 0; i < cProviders; ++i) rgbAllow[i] = TRUE;

    // Аварийный выключатель имеет приоритет над всеми политиками.
    if (!cfg.Enabled || !cfg.EnforceGracePolicy) return S_OK;

    // Фильтрация допустима ТОЛЬКО при разблокировке. На экране первичного
    // входа парольный провайдер обязан оставаться доступным (Local Admin Bypass).
    if (cpus != CPUS_UNLOCK_WORKSTATION) return S_OK;

    // Машина вне домена — политика не применяется.
    if (!Policy::IsMachineDomainJoined()) return S_OK;

    if (Policy::IsWithinGracePeriod(cfg.GracePeriodSeconds)) return S_OK;

    DWORD hidden = 0;
    for (DWORD i = 0; i < cProviders; ++i) {
        if (::IsEqualGUID(rgclsidProviders[i], CLSID_PasswordCredentialProvider) ||
            ::IsEqualGUID(rgclsidProviders[i], CLSID_PinCredentialProvider)) {
            rgbAllow[i] = FALSE;
            ++hidden;
        }
    }

    if (hidden) {
        ECP_LOG_INFO(EVT_GRACE_ENFORCED,
            Logger::Fmt(L"Грейс-период %u с истёк: скрыто провайдеров ввода пароля/PIN — %u. "
                        L"Разрешён вход только по QR или через альтернативную форму.",
                        cfg.GracePeriodSeconds, hidden));
    }
    return S_OK;
}

IFACEMETHODIMP CFilter::UpdateRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcsIn*/,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcsOut*/)
{
    return E_NOTIMPL;
}

} // namespace ecp
