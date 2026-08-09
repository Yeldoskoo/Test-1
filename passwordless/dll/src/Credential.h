// Credential.h — ICredentialProviderCredential2: плитка QR + Fallback.
#pragma once
#include "Common.h"
#include "CngManager.h"
#include "Config.h"
#include "NetworkManager.h"
#include "QrEncoder.h"

namespace ecp {

// Индексы полей плитки. Порядок важен: CPFT_SUBMIT_BUTTON должен следовать
// за полем, к которому он привязан (SetSubmitButtonValue).
enum FieldId : DWORD {
    FID_TILEIMAGE = 0,   // CPFT_TILE_IMAGE      — QR-код или логотип
    FID_LARGE_TEXT,      // CPFT_LARGE_TEXT      — отображаемое имя пользователя
    FID_STATUS,          // CPFT_SMALL_TEXT      — статус сессии
    FID_CMD_REGEN,       // CPFT_COMMAND_LINK    — «Сгенерировать QR-код»
    FID_USERNAME,        // CPFT_EDIT_TEXT       — Fallback: логин
    FID_PASSWORD,        // CPFT_PASSWORD_TEXT   — Fallback: пароль
    FID_OTP,             // CPFT_EDIT_TEXT       — Fallback: OTP
    FID_SUBMIT,          // CPFT_SUBMIT_BUTTON
    FID_CMD_FALLBACK,    // CPFT_COMMAND_LINK    — переключение режима
    FID_COUNT
};

// Описание полей плитки (определено в Credential.cpp).
extern const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR g_fieldDescriptors[FID_COUNT];

enum class TileMode { Qr, Fallback };

enum class SessionState {
    Idle,          // соединения нет / QR не запрошен
    Connecting,    // идёт mTLS handshake
    QrActive,      // QR отображается, идёт отсчёт TTL
    Scanned,       // телефон отсканировал, ждём подпись
    Authorizing,   // получен материал, готовим сериализацию
    Expired,       // TTL истёк, показана кнопка регенерации
    Denied,        // сервер отклонил
    Error          // сетевая/криптографическая ошибка
};

class CProvider;

class CCredential final : public ICredentialProviderCredential2 {
public:
    static HRESULT Create(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                          CProvider* pProvider,
                          ICredentialProviderUser* pUser,     // может быть nullptr (generic tile)
                          bool allowFallbackOnly,
                          CCredential** ppCredential);

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override;
    IFACEMETHODIMP SetDeselected() override;
    IFACEMETHODIMP GetFieldState(DWORD dwFieldID,
                                 CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                 CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) override;
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override;
    IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, PWSTR* ppwszLabel) override;
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
    IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) override;
    IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, PWSTR* ppwszItem) override;
    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, PCWSTR pwz) override;
    IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) override;
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) override;
    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override;
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                    PWSTR* ppwszOptionalStatusText,
                                    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus,
                                PWSTR* ppwszOptionalStatusText,
                                CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(PWSTR* ppszSid) override;

    bool IsAutoLogonPending() const noexcept { return _autoLogonPending.load(); }

private:
    CCredential();
    ~CCredential();
    CCredential(const CCredential&) = delete;
    CCredential& operator=(const CCredential&) = delete;

    HRESULT Initialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                       CProvider* pProvider,
                       ICredentialProviderUser* pUser,
                       bool allowFallbackOnly);

    // --- сессия ---
    void StartSession();
    void StopSession() noexcept;
    HRESULT RequestNewQrSession();
    void OnServerMessage(const std::string& json);
    void OnLinkState(LinkState state, DWORD err);
    void TimerLoop();
    void ResetSession(SessionState newState, const std::wstring& statusText);

    // --- обработка авторизации ---
    void HandleAuthApproved(const std::string& json);
    void SubmitFallbackAsync();

    // --- UI ---
    void SetStatusText(const std::wstring& text);
    void PushFieldStates();
    void TriggerAutoLogon();
    HRESULT GetEventsProxy(ComPtr<ICredentialProviderCredentialEvents>& out);

    void ClearSensitive() noexcept;

    // ---------------- состояние ----------------
    LONG                                _cRef;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO  _cpus = CPUS_INVALID;
    CProvider*                          _pProvider = nullptr;  // слабая ссылка (владеет провайдер)

    Config                              _cfg;

    // GIT-куки для маршалинга ICredentialProviderCredentialEvents между потоками.
    DWORD                               _eventsCookie = 0;
    UINT_PTR                            _adviseContext = 0;

    mutable std::recursive_mutex        _mtx;

    // Идентификация пользователя
    std::wstring                        _userSid;
    std::wstring                        _qualifiedUserName;   // DOMAIN\user
    std::wstring                        _displayName;
    bool                                _isGenericTile = false;
    bool                                _fallbackOnly  = false;

    // UI
    TileMode                            _mode = TileMode::Qr;
    std::wstring                        _fieldStrings[FID_COUNT];
    HBITMAP                             _hQrBitmap = nullptr;
    HBITMAP                             _hPlaceholder = nullptr;

    // Сессия
    SessionState                        _state = SessionState::Idle;
    std::wstring                        _sessionId;
    uint64_t                            _qrIssuedAtMs   = 0;
    uint64_t                            _lastRegenMs    = 0;
    uint64_t                            _scannedAtMs    = 0;
    uint64_t                            _lastActivityMs = 0;

    std::unique_ptr<NetworkManager>     _net;
    SessionKeyPair                      _sessionKeys;

    std::thread                         _timerThread;
    std::atomic<bool>                   _timerStop{ true };
    std::condition_variable_any         _timerCv;

    // Результат авторизации
    std::vector<BYTE>                   _serializationBlob;
    ULONG                               _authPackage = 0;
    EphemeralCertContext                _ephemeralCert;
    std::atomic<bool>                   _autoLogonPending{ false };
    std::wstring                        _lastErrorText;
};

} // namespace ecp
