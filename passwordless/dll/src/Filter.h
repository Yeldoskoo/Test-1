// Filter.h — ICredentialProviderFilter.
// Реализует «Политику 10 минут»: при разблокировке станции, заблокированной
// более GracePeriodSeconds назад, штатный парольный и PIN-провайдеры
// скрываются, вход возможен только по QR или через Fallback-плитку.
//
// На CPUS_LOGON фильтрация НИКОГДА не применяется — иначе локальный
// администратор потеряет возможность войти при отсутствии сети.
#pragma once
#include "Common.h"

namespace ecp {

class CFilter final : public ICredentialProviderFilter {
public:
    static HRESULT CreateInstance(REFIID riid, void** ppv);

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags,
                          GUID* rgclsidProviders, BOOL* rgbAllow, DWORD cProviders) override;

    IFACEMETHODIMP UpdateRemoteCredential(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsIn,
                                          CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsOut) override;

private:
    CFilter();
    ~CFilter();
    CFilter(const CFilter&) = delete;
    CFilter& operator=(const CFilter&) = delete;

    LONG _cRef;
};

} // namespace ecp
