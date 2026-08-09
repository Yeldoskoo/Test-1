#include "Credential.h"
#include "Provider.h"
#include "LsaAuth.h"
#include "Logger.h"
#include "Policy.h"
#include "Util.h"
#include "Guids.h"
#include <propkey.h>

namespace ecp {

// ---------------------------------------------------------------------------
// Описание полей плитки
// ---------------------------------------------------------------------------
const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR g_fieldDescriptors[FID_COUNT] = {
    { FID_TILEIMAGE,    CPFT_TILE_IMAGE,     const_cast<PWSTR>(L"QR"),                                CPFG_CREDENTIAL_PROVIDER_LOGO },
    { FID_LARGE_TEXT,   CPFT_LARGE_TEXT,     const_cast<PWSTR>(L"Пользователь"),                      GUID_NULL },
    { FID_STATUS,       CPFT_SMALL_TEXT,     const_cast<PWSTR>(L"Статус"),                            GUID_NULL },
    { FID_CMD_REGEN,    CPFT_COMMAND_LINK,   const_cast<PWSTR>(L"Сгенерировать QR-код"),              GUID_NULL },
    { FID_USERNAME,     CPFT_EDIT_TEXT,      const_cast<PWSTR>(L"Логин"),                             GUID_NULL },
    { FID_PASSWORD,     CPFT_PASSWORD_TEXT,  const_cast<PWSTR>(L"Пароль"),                            GUID_NULL },
    { FID_OTP,          CPFT_EDIT_TEXT,      const_cast<PWSTR>(L"Одноразовый код (OTP)"),             GUID_NULL },
    { FID_SUBMIT,       CPFT_SUBMIT_BUTTON,  const_cast<PWSTR>(L"Войти"),                             GUID_NULL },
    { FID_CMD_FALLBACK, CPFT_COMMAND_LINK,   const_cast<PWSTR>(L"Альтернативный вход (Логин + Пароль + OTP)"), GUID_NULL },
};

namespace {

PCWSTR kStatusIdle       = L"Инициализация защищённого канала...";
PCWSTR kStatusConnecting = L"Установка mTLS-соединения с сервером аутентификации...";
PCWSTR kStatusQr         = L"Отсканируйте QR-код в мобильном приложении";
PCWSTR kStatusScanned    = L"Подтвердите вход на смартфоне...";
PCWSTR kStatusAuthorize  = L"Проверка подписи и выдача билета Kerberos...";
PCWSTR kStatusExpired    = L"Срок действия QR-кода истёк";
PCWSTR kStatusDenied     = L"Вход отклонён на мобильном устройстве";
PCWSTR kStatusNoServer   = L"Сервер аутентификации недоступен";

// Глобальная таблица интерфейсов для маршалинга callback-вызовов из
// фоновых потоков в апартамент LogonUI.
HRESULT GetGit(ComPtr<IGlobalInterfaceTable>& git)
{
    return ::CoCreateInstance(CLSID_StdGlobalInterfaceTable, nullptr, CLSCTX_INPROC_SERVER,
                              IID_PPV_ARGS(git.GetAddressOf()));
}

} // anonymous namespace

// ---------------------------------------------------------------------------
CCredential::CCredential() : _cRef(1)
{
    DllAddRef();
}

CCredential::~CCredential()
{
    StopSession();
    ClearSensitive();

    if (_hQrBitmap)   { ::DeleteObject(_hQrBitmap);   _hQrBitmap = nullptr; }
    if (_hPlaceholder){ ::DeleteObject(_hPlaceholder); _hPlaceholder = nullptr; }

    DllRelease();
}

HRESULT CCredential::Create(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                            CProvider* pProvider,
                            ICredentialProviderUser* pUser,
                            bool allowFallbackOnly,
                            CCredential** ppCredential)
{
    if (!ppCredential) return E_POINTER;
    *ppCredential = nullptr;

    CCredential* p = new (std::nothrow) CCredential();
    if (!p) return E_OUTOFMEMORY;

    HRESULT hr = p->Initialize(cpus, pProvider, pUser, allowFallbackOnly);
    if (FAILED(hr)) { p->Release(); return hr; }

    *ppCredential = p;
    return S_OK;
}

HRESULT CCredential::Initialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                CProvider* pProvider,
                                ICredentialProviderUser* pUser,
                                bool allowFallbackOnly)
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);

    _cpus          = cpus;
    _pProvider     = pProvider;
    _cfg           = Config::Get();
    _fallbackOnly  = allowFallbackOnly;
    _isGenericTile = (pUser == nullptr);
    _mode          = (allowFallbackOnly || _isGenericTile) ? TileMode::Fallback : TileMode::Qr;

    if (pUser) {
        PWSTR sid = nullptr;
        if (SUCCEEDED(pUser->GetSid(&sid)) && sid) { _userSid = sid; ::CoTaskMemFree(sid); }

        PWSTR qualified = nullptr;
        if (SUCCEEDED(pUser->GetStringValue(PKEY_Identity_QualifiedUserName, &qualified)) && qualified) {
            _qualifiedUserName = qualified;
            ::CoTaskMemFree(qualified);
        }
        PWSTR display = nullptr;
        if (SUCCEEDED(pUser->GetStringValue(PKEY_Identity_DisplayName, &display)) && display) {
            _displayName = display;
            ::CoTaskMemFree(display);
        }
    }

    if (_displayName.empty())
        _displayName = _qualifiedUserName.empty() ? std::wstring(L"Вход по QR-коду") : _qualifiedUserName;

    _fieldStrings[FID_TILEIMAGE]    = L"";
    _fieldStrings[FID_LARGE_TEXT]   = _displayName;
    _fieldStrings[FID_STATUS]       = kStatusIdle;
    _fieldStrings[FID_CMD_REGEN]    = L"Сгенерировать QR-код";
    _fieldStrings[FID_USERNAME]     = _qualifiedUserName;
    _fieldStrings[FID_PASSWORD]     = L"";
    _fieldStrings[FID_OTP]          = L"";
    _fieldStrings[FID_SUBMIT]       = L"Войти";
    _fieldStrings[FID_CMD_FALLBACK] = (_mode == TileMode::Qr)
                                        ? L"Альтернативный вход (Логин + Пароль + OTP)"
                                        : L"Вернуться ко входу по QR-коду";

    _hPlaceholder = qr::RenderPlaceholder(static_cast<int>(_cfg.QrBitmapPixels), RGB(240, 240, 240));
    _state = SessionState::Idle;
    return S_OK;
}

// ---------------------------------------------------------------------------
// IUnknown
// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (riid == __uuidof(IUnknown) ||
        riid == __uuidof(ICredentialProviderCredential) ||
        riid == __uuidof(ICredentialProviderCredential2)) {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP_(ULONG) CCredential::AddRef() { return ::InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) CCredential::Release()
{
    LONG n = ::InterlockedDecrement(&_cRef);
    if (n == 0) delete this;
    return n;
}

// ---------------------------------------------------------------------------
// Advise / UnAdvise — регистрация events в GIT для доступа из фоновых потоков
// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
{
    if (!pcpce) return E_INVALIDARG;

    std::lock_guard<std::recursive_mutex> lock(_mtx);

    ComPtr<IGlobalInterfaceTable> git;
    HRESULT hr = GetGit(git);
    if (FAILED(hr)) return hr;

    if (_eventsCookie) {
        git->RevokeInterfaceFromGlobal(_eventsCookie);
        _eventsCookie = 0;
    }

    hr = git->RegisterInterfaceInGlobal(pcpce, __uuidof(ICredentialProviderCredentialEvents),
                                        &_eventsCookie);
    if (FAILED(hr)) {
        ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"RegisterInterfaceInGlobal: " + Logger::HrToString(hr));
        return hr;
    }

    return S_OK;
}

IFACEMETHODIMP CCredential::UnAdvise()
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    if (_eventsCookie) {
        ComPtr<IGlobalInterfaceTable> git;
        if (SUCCEEDED(GetGit(git))) git->RevokeInterfaceFromGlobal(_eventsCookie);
        _eventsCookie = 0;
    }
    return S_OK;
}

HRESULT CCredential::GetEventsProxy(ComPtr<ICredentialProviderCredentialEvents>& out)
{
    DWORD cookie = 0;
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        cookie = _eventsCookie;
    }
    if (!cookie) return E_NOT_VALID_STATE;

    ComPtr<IGlobalInterfaceTable> git;
    HRESULT hr = GetGit(git);
    if (FAILED(hr)) return hr;

    return git->GetInterfaceFromGlobal(cookie, __uuidof(ICredentialProviderCredentialEvents),
                                       reinterpret_cast<void**>(out.GetAddressOf()));
}

// ---------------------------------------------------------------------------
// Выбор / снятие выбора плитки
// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::SetSelected(BOOL* pbAutoLogon)
{
    if (!pbAutoLogon) return E_POINTER;
    *pbAutoLogon = FALSE;

    std::lock_guard<std::recursive_mutex> lock(_mtx);
    _lastActivityMs = util::NowMonotonicMs();

    if (_autoLogonPending.load()) {
        *pbAutoLogon = TRUE;
        return S_OK;
    }

    if (_mode == TileMode::Qr && !_fallbackOnly)
        StartSession();

    PushFieldStates();
    return S_OK;
}

IFACEMETHODIMP CCredential::SetDeselected()
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);

    // Пароль/OTP не должны пережить снятие выбора плитки.
    SecureWipe(_fieldStrings[FID_PASSWORD]);
    SecureWipe(_fieldStrings[FID_OTP]);

    ComPtr<ICredentialProviderCredentialEvents> ev;
    if (SUCCEEDED(GetEventsProxy(ev)) && ev) {
        ev->SetFieldString(this, FID_PASSWORD, L"");
        ev->SetFieldString(this, FID_OTP, L"");
    }

    if (!_autoLogonPending.load()) StopSession();
    return S_OK;
}

// ---------------------------------------------------------------------------
// Поля
// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::GetFieldState(DWORD dwFieldID,
                                          CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                          CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (dwFieldID >= FID_COUNT || !pcpfs || !pcpfis) return E_INVALIDARG;

    std::lock_guard<std::recursive_mutex> lock(_mtx);

    *pcpfs  = CPFS_HIDDEN;
    *pcpfis = CPFIS_NONE;

    const bool qrMode      = (_mode == TileMode::Qr) && !_fallbackOnly;
    const bool qrVisible   = qrMode && (_state == SessionState::QrActive);
    const bool regenVisible= qrMode && (_state == SessionState::Expired ||
                                        _state == SessionState::Error   ||
                                        _state == SessionState::Denied);

    switch (dwFieldID) {
    case FID_TILEIMAGE:
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
        break;

    case FID_LARGE_TEXT:
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
        break;

    case FID_STATUS:
        *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        break;

    case FID_CMD_REGEN:
        *pcpfs = regenVisible ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
        break;

    case FID_USERNAME:
        if (!qrMode) {
            *pcpfs  = CPFS_DISPLAY_IN_SELECTED_TILE;
            // При разблокировке имя фиксировано.
            *pcpfis = (_cpus == CPUS_UNLOCK_WORKSTATION && !_qualifiedUserName.empty())
                          ? CPFIS_READONLY : CPFIS_FOCUSED;
        }
        break;

    case FID_PASSWORD:
        if (!qrMode) {
            *pcpfs  = CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = CPFIS_NONE;
        }
        break;

    case FID_OTP:
        if (!qrMode && _cfg.EnableFallbackTile) {
            *pcpfs  = CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = CPFIS_NONE;
        }
        break;

    case FID_SUBMIT:
        *pcpfs = qrMode ? CPFS_HIDDEN : CPFS_DISPLAY_IN_SELECTED_TILE;
        break;

    case FID_CMD_FALLBACK:
        *pcpfs = (_cfg.EnableFallbackTile && !_fallbackOnly)
                     ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
        break;

    default:
        return E_INVALIDARG;
    }

    (void)qrVisible;
    return S_OK;
}

IFACEMETHODIMP CCredential::GetStringValue(DWORD dwFieldID, PWSTR* ppwsz)
{
    if (dwFieldID >= FID_COUNT || !ppwsz) return E_INVALIDARG;
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    return CoTaskStringCopy(_fieldStrings[dwFieldID].c_str(), ppwsz);
}

IFACEMETHODIMP CCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
{
    if (dwFieldID != FID_TILEIMAGE || !phbmp) return E_INVALIDARG;
    *phbmp = nullptr;

    std::lock_guard<std::recursive_mutex> lock(_mtx);

    HBITMAP src = (_state == SessionState::QrActive && _hQrBitmap) ? _hQrBitmap : _hPlaceholder;
    if (!src) return E_FAIL;

    // LogonUI берёт владение возвращённым HBITMAP — отдаём копию.
    HBITMAP copy = static_cast<HBITMAP>(::CopyImage(src, IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION));
    if (!copy) return HRESULT_FROM_WIN32(::GetLastError());

    *phbmp = copy;
    return S_OK;
}

IFACEMETHODIMP CCredential::GetCheckboxValue(DWORD, BOOL*, PWSTR*) { return E_NOTIMPL; }

IFACEMETHODIMP CCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo)
{
    if (dwFieldID != FID_SUBMIT || !pdwAdjacentTo) return E_INVALIDARG;
    *pdwAdjacentTo = FID_OTP;
    return S_OK;
}

IFACEMETHODIMP CCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
IFACEMETHODIMP CCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*)     { return E_NOTIMPL; }
IFACEMETHODIMP CCredential::SetCheckboxValue(DWORD, BOOL)                { return E_NOTIMPL; }
IFACEMETHODIMP CCredential::SetComboBoxSelectedValue(DWORD, DWORD)       { return E_NOTIMPL; }

IFACEMETHODIMP CCredential::SetStringValue(DWORD dwFieldID, PCWSTR pwz)
{
    if (dwFieldID >= FID_COUNT) return E_INVALIDARG;

    const CREDENTIAL_PROVIDER_FIELD_TYPE type = g_fieldDescriptors[dwFieldID].cpft;
    if (type != CPFT_EDIT_TEXT && type != CPFT_PASSWORD_TEXT) return E_INVALIDARG;

    std::lock_guard<std::recursive_mutex> lock(_mtx);
    SecureWipe(_fieldStrings[dwFieldID]);
    _fieldStrings[dwFieldID] = pwz ? pwz : L"";
    _lastActivityMs = util::NowMonotonicMs();
    return S_OK;
}

IFACEMETHODIMP CCredential::GetUserSid(PWSTR* ppszSid)
{
    if (!ppszSid) return E_POINTER;
    *ppszSid = nullptr;

    std::lock_guard<std::recursive_mutex> lock(_mtx);
    if (_userSid.empty()) return S_FALSE;   // generic-плитка («Другой пользователь»)
    return CoTaskStringCopy(_userSid.c_str(), ppszSid);
}

// ---------------------------------------------------------------------------
// Командные ссылки
// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::CommandLinkClicked(DWORD dwFieldID)
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    _lastActivityMs = util::NowMonotonicMs();

    switch (dwFieldID) {
    case FID_CMD_REGEN: {
        const uint64_t now = util::NowMonotonicMs();
        const uint64_t cooldownMs = static_cast<uint64_t>(_cfg.RegenCooldownSeconds) * 1000;
        if (_lastRegenMs != 0 && now - _lastRegenMs < cooldownMs) {
            const uint64_t left = (cooldownMs - (now - _lastRegenMs) + 999) / 1000;
            SetStatusText(Logger::Fmt(L"Повторная генерация доступна через %llu с",
                                      static_cast<unsigned long long>(left)));
            return S_OK;
        }
        _lastRegenMs = now;
        SetStatusText(kStatusConnecting);
        _state = SessionState::Connecting;
        PushFieldStates();
        HRESULT hr = RequestNewQrSession();
        if (FAILED(hr)) ResetSession(SessionState::Error, kStatusNoServer);
        ECP_LOG_INFO(EVT_QR_REGENERATED, L"Пользователь запросил новый QR-код");
        return S_OK;
    }

    case FID_CMD_FALLBACK: {
        _mode = (_mode == TileMode::Qr) ? TileMode::Fallback : TileMode::Qr;
        _fieldStrings[FID_CMD_FALLBACK] = (_mode == TileMode::Qr)
            ? L"Альтернативный вход (Логин + Пароль + OTP)"
            : L"Вернуться ко входу по QR-коду";

        if (_mode == TileMode::Fallback) {
            StopSession();
            SetStatusText(L"Введите логин, пароль и одноразовый код");
        } else {
            StartSession();
        }

        ComPtr<ICredentialProviderCredentialEvents> ev;
        if (SUCCEEDED(GetEventsProxy(ev)) && ev)
            ev->SetFieldString(this, FID_CMD_FALLBACK, _fieldStrings[FID_CMD_FALLBACK].c_str());

        PushFieldStates();
        return S_OK;
    }

    default:
        return E_INVALIDARG;
    }
}

} // namespace ecp
