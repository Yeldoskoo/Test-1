// Dll.cpp — экспорты COM-сервера, IClassFactory, само-регистрация.
#include "Common.h"
#include "Guids.h"
#include "Filter.h"
#include "Logger.h"
#include "Provider.h"

#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "Advapi32.lib")

namespace ecp { HINSTANCE g_hModule = nullptr; }

using namespace ecp;

namespace {

PCWSTR kProviderFriendlyName = L"Eurasian Bank QR Credential Provider";
PCWSTR kFilterFriendlyName   = L"Eurasian Bank QR Credential Provider Filter";

PCWSTR kProviderClsidText = L"{A1F3C6D2-5B84-4E7C-9E1A-7D0F2B6C4A11}";
PCWSTR kFilterClsidText   = L"{B2E4D7C3-6C95-4F8D-8F2B-8E1A3C7D5B22}";

PCWSTR kCpRegPath     = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers";
PCWSTR kFilterRegPath = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters";

// -------------------------------------------------------------------------
class CClassFactory final : public IClassFactory {
public:
    explicit CClassFactory(REFCLSID clsid) : _cRef(1), _clsid(clsid) { DllAddRef(); }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return ::InterlockedIncrement(&_cRef); }

    IFACEMETHODIMP_(ULONG) Release() override
    {
        LONG n = ::InterlockedDecrement(&_cRef);
        if (n == 0) delete this;
        return n;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;

        if (::IsEqualCLSID(_clsid, CLSID_EnterpriseCredentialProvider))
            return CProvider::CreateInstance(riid, ppv);
        if (::IsEqualCLSID(_clsid, CLSID_EnterpriseCredentialProviderFilter))
            return CFilter::CreateInstance(riid, ppv);

        return CLASS_E_CLASSNOTAVAILABLE;
    }

    IFACEMETHODIMP LockServer(BOOL bLock) override
    {
        if (bLock) DllAddRef(); else DllRelease();
        return S_OK;
    }

private:
    ~CClassFactory() { DllRelease(); }
    LONG   _cRef;
    CLSID  _clsid;
};

// -------------------------------------------------------------------------
LSTATUS SetRegString(HKEY hRoot, PCWSTR subKey, PCWSTR valueName, PCWSTR value)
{
    HKEY hKey = nullptr;
    LSTATUS st = ::RegCreateKeyExW(hRoot, subKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                   KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr);
    if (st != ERROR_SUCCESS) return st;

    const DWORD cb = static_cast<DWORD>((::wcslen(value) + 1) * sizeof(WCHAR));
    st = ::RegSetValueExW(hKey, valueName, 0, REG_SZ,
                          reinterpret_cast<const BYTE*>(value), cb);
    ::RegCloseKey(hKey);
    return st;
}

LSTATUS DeleteRegTree(HKEY hRoot, PCWSTR subKey)
{
    return ::RegDeleteTreeW(hRoot, subKey);
}

HRESULT RegisterClass(PCWSTR clsidText, PCWSTR friendlyName, PCWSTR regPath)
{
    const std::wstring dllPath = GetModulePathW();
    if (dllPath.empty()) return E_UNEXPECTED;

    std::wstring clsidKey = std::wstring(L"CLSID\\") + clsidText;
    LSTATUS st = SetRegString(HKEY_CLASSES_ROOT, clsidKey.c_str(), nullptr, friendlyName);
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    std::wstring inprocKey = clsidKey + L"\\InprocServer32";
    st = SetRegString(HKEY_CLASSES_ROOT, inprocKey.c_str(), nullptr, dllPath.c_str());
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    st = SetRegString(HKEY_CLASSES_ROOT, inprocKey.c_str(), L"ThreadingModel", L"Apartment");
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    std::wstring authKey = std::wstring(regPath) + L"\\" + clsidText;
    st = SetRegString(HKEY_LOCAL_MACHINE, authKey.c_str(), nullptr, friendlyName);
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    return S_OK;
}

HRESULT UnregisterClass_(PCWSTR clsidText, PCWSTR regPath)
{
    std::wstring clsidKey = std::wstring(L"CLSID\\") + clsidText;
    DeleteRegTree(HKEY_CLASSES_ROOT, clsidKey.c_str());

    std::wstring authKey = std::wstring(regPath) + L"\\" + clsidText;
    DeleteRegTree(HKEY_LOCAL_MACHINE, authKey.c_str());
    return S_OK;
}

} // anonymous namespace

// ===========================================================================
// Экспорты COM
// ===========================================================================
STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (!::IsEqualCLSID(rclsid, CLSID_EnterpriseCredentialProvider) &&
        !::IsEqualCLSID(rclsid, CLSID_EnterpriseCredentialProviderFilter)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    CClassFactory* factory = new (std::nothrow) CClassFactory(rclsid);
    if (!factory) return E_OUTOFMEMORY;

    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

STDAPI DllCanUnloadNow()
{
    return (DllRefCount() == 0) ? S_OK : S_FALSE;
}

STDAPI DllRegisterServer()
{
    HRESULT hr = RegisterClass(kProviderClsidText, kProviderFriendlyName, kCpRegPath);
    if (FAILED(hr)) return hr;

    hr = RegisterClass(kFilterClsidText, kFilterFriendlyName, kFilterRegPath);
    if (FAILED(hr)) return hr;

    return S_OK;
}

STDAPI DllUnregisterServer()
{
    UnregisterClass_(kProviderClsidText, kCpRegPath);
    UnregisterClass_(kFilterClsidText, kFilterRegPath);
    return S_OK;
}

BOOL APIENTRY DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID)
{
    switch (dwReason) {
    case DLL_PROCESS_ATTACH:
        ecp::g_hModule = hInstance;
        ::DisableThreadLibraryCalls(hInstance);
        break;
    case DLL_PROCESS_DETACH:
        Logger::Instance().Shutdown();
        break;
    default:
        break;
    }
    return TRUE;
}
