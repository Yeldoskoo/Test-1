// Provider.h — ICredentialProvider + ICredentialProviderSetUserArray.
#pragma once
#include "Common.h"
#include "Config.h"

namespace ecp {

class CCredential;

class CProvider final : public ICredentialProvider,
                        public ICredentialProviderSetUserArray {
public:
    static HRESULT CreateInstance(REFIID riid, void** ppv);

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex,
                                        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault,
                                      BOOL* pbAutoLogonWithDefault) override;
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

    // Вызывается плиткой при готовности материала для авто-входа.
    void NotifyCredentialsChanged(CCredential* pCredential);

private:
    CProvider();
    ~CProvider();
    CProvider(const CProvider&) = delete;
    CProvider& operator=(const CProvider&) = delete;

    void    ReleaseCredentials() noexcept;
    HRESULT EnumerateCredentials();
    bool    ShouldBypassForUser(ICredentialProviderUser* pUser) const;

    LONG                                _cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO  _cpus = CPUS_INVALID;
    DWORD                               _dwFlags = 0;
    Config                              _cfg;

    mutable std::recursive_mutex        _mtx;
    ComPtr<ICredentialProviderUserArray> _users;
    ComPtr<ICredentialProviderEvents>    _events;
    UINT_PTR                             _adviseContext = 0;

    std::vector<CCredential*>            _credentials;   // владеющие ссылки
    DWORD                                _defaultIndex = CREDENTIAL_PROVIDER_NO_DEFAULT;
    bool                                 _autoLogonWithDefault = false;
    bool                                 _enumerated = false;
};

} // namespace ecp
