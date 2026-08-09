// CredentialSession.cpp — сессия QR, обработка WSS-событий, сериализация LSA.
#include "Credential.h"
#include "Provider.h"
#include "LsaAuth.h"
#include "Logger.h"
#include "Policy.h"
#include "Util.h"
#include "Guids.h"

namespace ecp {

namespace {

PCWSTR kStatusConnecting2 = L"Установка mTLS-соединения с сервером аутентификации...";
PCWSTR kStatusQr2         = L"Отсканируйте QR-код в мобильном приложении";
PCWSTR kStatusScanned2    = L"Подтвердите вход на смартфоне...";
PCWSTR kStatusAuthorize2  = L"Проверка подписи и выдача билета Kerberos...";
PCWSTR kStatusExpired2    = L"Срок действия QR-кода истёк";
PCWSTR kStatusDenied2     = L"Вход отклонён на мобильном устройстве";
PCWSTR kStatusNoServer2   = L"Контроллер домена или сервер аутентификации недоступен";

} // anonymous namespace

// ---------------------------------------------------------------------------
// UI-помощники
// ---------------------------------------------------------------------------
void CCredential::SetStatusText(const std::wstring& text)
{
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        _fieldStrings[FID_STATUS] = text;
    }
    ComPtr<ICredentialProviderCredentialEvents> ev;
    if (SUCCEEDED(GetEventsProxy(ev)) && ev)
        ev->SetFieldString(this, FID_STATUS, text.c_str());
}

void CCredential::PushFieldStates()
{
    ComPtr<ICredentialProviderCredentialEvents> ev;
    if (FAILED(GetEventsProxy(ev)) || !ev) return;

    for (DWORD i = 0; i < FID_COUNT; ++i) {
        CREDENTIAL_PROVIDER_FIELD_STATE fs = CPFS_HIDDEN;
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE is = CPFIS_NONE;
        if (SUCCEEDED(GetFieldState(i, &fs, &is))) {
            ev->SetFieldState(this, i, fs);
            if (g_fieldDescriptors[i].cpft == CPFT_EDIT_TEXT ||
                g_fieldDescriptors[i].cpft == CPFT_PASSWORD_TEXT)
                ev->SetFieldInteractiveState(this, i, is);
        }
    }
    // Перерисовка тайла (QR-битмап).
    ev->SetFieldBitmap(this, FID_TILEIMAGE,
                       (_state == SessionState::QrActive && _hQrBitmap) ? _hQrBitmap : _hPlaceholder);
}

void CCredential::TriggerAutoLogon()
{
    _autoLogonPending.store(true);
    if (_pProvider) _pProvider->NotifyCredentialsChanged(this);
}

// ---------------------------------------------------------------------------
// Жизненный цикл сессии
// ---------------------------------------------------------------------------
void CCredential::StartSession()
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);

    if (_fallbackOnly) return;
    if (_net) return;                    // уже запущена

    _state = SessionState::Connecting;
    _fieldStrings[FID_STATUS] = kStatusConnecting2;
    _lastActivityMs = util::NowMonotonicMs();

    HRESULT hr = _sessionKeys.Generate();
    if (FAILED(hr)) {
        ECP_LOG_ERR(EVT_ERR_CNG, L"Генерация сессионной пары RSA-2048 не удалась: " +
                    Logger::HrToString(hr));
        _state = SessionState::Error;
        _fieldStrings[FID_STATUS] = L"Ошибка инициализации криптографии";
        return;
    }

    _net = std::make_unique<NetworkManager>();

    // Плитка удерживается ссылкой на время работы фоновых колбэков.
    AddRef();
    auto self = this;

    hr = _net->Start(_cfg,
        [self](const std::string& json) { self->OnServerMessage(json); },
        [self](LinkState st, DWORD err) { self->OnLinkState(st, err); });

    if (FAILED(hr)) {
        _net.reset();
        Release();
        _state = SessionState::Error;
        _fieldStrings[FID_STATUS] = kStatusNoServer2;
        return;
    }

    _timerStop.store(false);
    try {
        _timerThread = std::thread([this] { this->TimerLoop(); });
    } catch (const std::system_error&) {
        _timerStop.store(true);
        ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Не удалось создать поток таймеров");
    }

    ECP_LOG_INFO(EVT_SESSION_CREATED,
        L"Инициализирована сессия входа по QR для " +
        (_qualifiedUserName.empty() ? std::wstring(L"<generic tile>") : _qualifiedUserName));
}

void CCredential::StopSession() noexcept
{
    std::unique_ptr<NetworkManager> net;
    bool hadNet = false;

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        _timerStop.store(true);
        net = std::move(_net);
        hadNet = (net != nullptr);
    }
    _timerCv.notify_all();

    if (_timerThread.joinable()) {
        try { _timerThread.join(); } catch (...) {}
    }
    if (net) net->Stop();
    net.reset();

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        _sessionId.clear();
        _qrIssuedAtMs = 0;
        _scannedAtMs = 0;
        if (_hQrBitmap) { ::DeleteObject(_hQrBitmap); _hQrBitmap = nullptr; }
        if (_state != SessionState::Authorizing) _state = SessionState::Idle;
    }

    _sessionKeys.Destroy();

    if (hadNet) Release();   // парная AddRef из StartSession
}

void CCredential::ResetSession(SessionState newState, const std::wstring& statusText)
{
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        _state = newState;
        _sessionId.clear();
        _qrIssuedAtMs = 0;
        _scannedAtMs = 0;
        if (_hQrBitmap) { ::DeleteObject(_hQrBitmap); _hQrBitmap = nullptr; }
    }
    SetStatusText(statusText);
    PushFieldStates();
    ECP_LOG_INFO(EVT_SESSION_RESET, L"Сессия сброшена: " + statusText);
}

// ---------------------------------------------------------------------------
// Запрос новой QR-сессии
// ---------------------------------------------------------------------------
HRESULT CCredential::RequestNewQrSession()
{
    NetworkManager* net = nullptr;
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        net = _net.get();
    }
    if (!net || !net->IsConnected()) return HRESULT_FROM_WIN32(ERROR_NOT_CONNECTED);

    if (!_sessionKeys.IsValid()) {
        HRESULT hr = _sessionKeys.Generate();
        if (FAILED(hr)) return hr;
    }

    std::vector<BYTE> spki;
    HRESULT hr = _sessionKeys.ExportPublicKeySpki(spki);
    if (FAILED(hr)) {
        ECP_LOG_ERR(EVT_ERR_CNG, L"Экспорт публичного ключа: " + Logger::HrToString(hr));
        return hr;
    }

    const std::wstring sessionId = util::NewGuidStringW();
    const std::wstring pcName    = util::GetComputerNameW_();
    if (sessionId.empty()) return E_FAIL;

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        _sessionId = sessionId;
    }

    util::JsonBuilder jb;
    jb.AddString("type",      "PC_HELLO")
      .AddString("sessionId", util::WideToUtf8(sessionId))
      .AddString("pcName",    util::WideToUtf8(pcName))
      .AddString("pcPubKey",  util::Base64Encode(spki.data(), spki.size()));

    // Имя пользователя НЕ передаётся: до скана QR оно неизвестно и не нужно.
    // Учётную запись определяет сервер по ключу телефона (altSecurityIdentities)
    // и возвращает в AUTH_APPROVED (domain / samAccountName).

    SecureWipe(spki);
    return net->SendText(jb.Build());
}

// ---------------------------------------------------------------------------
// События транспорта
// ---------------------------------------------------------------------------
void CCredential::OnLinkState(LinkState state, DWORD err)
{
    switch (state) {
    case LinkState::Connecting:
        SetStatusText(kStatusConnecting2);
        break;

    case LinkState::Connected: {
        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            _state = SessionState::Connecting;
        }
        HRESULT hr = RequestNewQrSession();
        if (FAILED(hr)) ResetSession(SessionState::Error, kStatusNoServer2);
        break;
    }

    case LinkState::Failed:
        ECP_LOG_ERR(EVT_ERR_MTLS,
            Logger::Fmt(L"Соединение с сервером аутентификации не установлено: 0x%08X", err));
        ResetSession(SessionState::Error, kStatusNoServer2);
        break;

    case LinkState::Disconnected:
    default:
        break;
    }
}

void CCredential::OnServerMessage(const std::string& json)
{
    util::JsonObject obj;
    if (!util::JsonObject::Parse(json, obj)) {
        ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Некорректный JSON от сервера аутентификации");
        return;
    }

    const std::string evt = obj.GetString("event", obj.GetString("type"));
    const std::wstring incomingSession = util::Utf8ToWide(obj.GetString("sessionId"));

    // Все события, кроме подтверждения выпуска сессии, обязаны совпадать по sessionId.
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        if (!incomingSession.empty() && !_sessionId.empty() && incomingSession != _sessionId) {
            ECP_LOG_WARN(EVT_ERR_PROTOCOL, L"Событие с чужим sessionId проигнорировано");
            return;
        }
    }

    if (evt == "SESSION_READY") {
        // Сервер зарегистрировал сессию — рисуем QR.
        std::wstring sid, pcName = util::GetComputerNameW_();
        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            sid = _sessionId;
        }
        if (sid.empty()) return;

        util::JsonBuilder payload;
        payload.AddString("sessionId", util::WideToUtf8(sid))
               .AddString("pcName",    util::WideToUtf8(pcName));
        const std::string qrPayload = payload.Build();

        qr::QrCode code;
        if (!qr::QrCode::Encode(qrPayload, code)) {
            ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Не удалось закодировать QR-полезную нагрузку");
            ResetSession(SessionState::Error, L"Ошибка формирования QR-кода");
            return;
        }

        HBITMAP bmp = qr::RenderToBitmap(code, static_cast<int>(_cfg.QrBitmapPixels));
        if (!bmp) {
            ResetSession(SessionState::Error, L"Ошибка отрисовки QR-кода");
            return;
        }

        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            if (_hQrBitmap) ::DeleteObject(_hQrBitmap);
            _hQrBitmap      = bmp;
            _state          = SessionState::QrActive;
            _qrIssuedAtMs   = util::NowMonotonicMs();
            _lastActivityMs = _qrIssuedAtMs;
        }
        SetStatusText(kStatusQr2);
        PushFieldStates();
        ECP_LOG_INFO(EVT_SESSION_CREATED, L"QR-код отображён, sessionId=" + sid);
        return;
    }

    if (evt == "SESSION_SCANNED") {
        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            if (_state != SessionState::QrActive) return;
            _state          = SessionState::Scanned;
            _scannedAtMs    = util::NowMonotonicMs();
            _lastActivityMs = _scannedAtMs;
            if (_hQrBitmap) { ::DeleteObject(_hQrBitmap); _hQrBitmap = nullptr; }
        }
        SetStatusText(kStatusScanned2);
        PushFieldStates();
        ECP_LOG_INFO(EVT_SESSION_SCANNED, L"Мобильное устройство отсканировало QR-код");
        return;
    }

    if (evt == "AUTH_APPROVED") {
        HandleAuthApproved(json);
        return;
    }

    if (evt == "AUTH_DENIED" || evt == "SESSION_EXPIRED" || evt == "BIOMETRY_FAILED") {
        const std::wstring reason = util::Utf8ToWide(obj.GetString("reason"));
        ResetSession(SessionState::Denied,
                     reason.empty() ? std::wstring(kStatusDenied2) : reason);
        return;
    }

    if (evt == "ERROR") {
        const std::wstring msg = util::Utf8ToWide(obj.GetString("message"));
        ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Сервер вернул ошибку: " + msg);
        ResetSession(SessionState::Error, msg.empty() ? std::wstring(kStatusNoServer2) : msg);
        return;
    }
}

// ---------------------------------------------------------------------------
// Обработка подтверждённой аутентификации
// ---------------------------------------------------------------------------
void CCredential::HandleAuthApproved(const std::string& json)
{
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        _state = SessionState::Authorizing;
    }
    SetStatusText(kStatusAuthorize2);
    PushFieldStates();

    util::JsonObject obj;
    if (!util::JsonObject::Parse(json, obj)) {
        ResetSession(SessionState::Error, L"Некорректный ответ сервера");
        return;
    }

    // Сервер проверил подпись мобильного устройства по altSecurityIdentities
    // и выпустил короткоживущий сертификат Client Authentication (UPN в SAN).
    // PFX передаётся открыто, пароль PFX — RSA-OAEP(SHA-256) на PC_PubKey.
    std::vector<BYTE> pfx;
    std::vector<BYTE> encPassword;
    if (!util::Base64Decode(obj.GetString("pfx"), pfx) ||
        !util::Base64Decode(obj.GetString("pfxPasswordEnc"), encPassword)) {
        ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"AUTH_APPROVED: отсутствует pfx/pfxPasswordEnc");
        ResetSession(SessionState::Error, L"Некорректный ответ сервера");
        return;
    }

    std::vector<BYTE> plainPwd;
    HRESULT hr = _sessionKeys.DecryptOaep(encPassword, plainPwd);
    SecureWipe(encPassword);

    if (FAILED(hr)) {
        SecureWipe(pfx);
        ECP_LOG_ERR(EVT_ERR_CNG, L"Расшифрование пароля PFX не удалось: " + Logger::HrToString(hr));
        ResetSession(SessionState::Error, L"Ошибка расшифрования материала входа");
        return;
    }

    // Пароль приходит как UTF-8.
    std::wstring pfxPassword = util::Utf8ToWide(
        std::string(reinterpret_cast<const char*>(plainPwd.data()), plainPwd.size()));
    SecureWipe(plainPwd);

    EphemeralCertContext certCtx;
    hr = CertManager::ImportEphemeralPfx(pfx, pfxPassword, certCtx);
    SecureWipe(pfx);
    SecureWipe(pfxPassword);

    if (FAILED(hr)) {
        ECP_LOG_ERR(EVT_ERR_CERT, L"Импорт короткоживущего сертификата: " + Logger::HrToString(hr));
        ResetSession(SessionState::Error, L"Не удалось установить сертификат входа");
        return;
    }

    // Имя учётной записи.
    std::wstring domain = util::Utf8ToWide(obj.GetString("domain"));
    std::wstring user   = util::Utf8ToWide(obj.GetString("samAccountName"));
    if (user.empty()) {
        std::wstring qualified;
        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            qualified = _qualifiedUserName;
        }
        LsaAuth::SplitAccountName(qualified, domain, user);
    }

    if (user.empty()) {
        CertManager::DestroyEphemeralCert(certCtx);
        ResetSession(SessionState::Error, L"Сервер не указал учётную запись");
        return;
    }

    CertificateLogonRequest req;
    req.IsUnlock      = (_cpus == CPUS_UNLOCK_WORKSTATION);
    req.DomainName    = domain;
    req.UserName      = user;
    req.ContainerName = certCtx.ContainerName;
    req.ProviderName  = certCtx.ProviderName;
    req.KeySpec       = certCtx.KeySpec;
    // LogonId заполняется LogonUI при разблокировке (нулевой LUID допустим).

    std::vector<BYTE> blob;
    ULONG authPkg = 0;
    hr = LsaAuth::BuildCertificateLogonBlob(req, blob, authPkg);
    if (FAILED(hr)) {
        CertManager::DestroyEphemeralCert(certCtx);
        ECP_LOG_ERR(EVT_ERR_LSA, L"Сборка KERB_CERTIFICATE_LOGON: " + Logger::HrToString(hr));
        ResetSession(SessionState::Error, L"Ошибка подготовки Kerberos PKINIT");
        return;
    }

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        SecureWipe(_serializationBlob);
        _serializationBlob = std::move(blob);
        _authPackage       = authPkg;
        _ephemeralCert     = certCtx;
        _state             = SessionState::Authorizing;
        _timerStop.store(true);
    }
    _timerCv.notify_all();

    ECP_LOG_INFO(EVT_LOGON_SUCCESS,
        L"Подпись подтверждена, передаём учётные данные в LSA для " + domain + L"\\" + user);

    TriggerAutoLogon();
}

// ---------------------------------------------------------------------------
// Fallback: логин + пароль + OTP
// ---------------------------------------------------------------------------
void CCredential::SubmitFallbackAsync()
{
    std::wstring userRaw, password, otp;
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        userRaw  = _fieldStrings[FID_USERNAME];
        password = _fieldStrings[FID_PASSWORD];
        otp      = _fieldStrings[FID_OTP];
    }

    if (userRaw.empty() || password.empty() || otp.empty()) {
        SetStatusText(L"Заполните логин, пароль и одноразовый код");
        SecureWipe(password);
        SecureWipe(otp);
        return;
    }

    std::wstring domain, user;
    LsaAuth::SplitAccountName(userRaw, domain, user);
    if (domain.empty()) {
        // Домен по умолчанию — из уже известного qualified-имени.
        std::wstring d2, u2;
        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            LsaAuth::SplitAccountName(_qualifiedUserName, d2, u2);
        }
        domain = d2;
    }

    // Проверка OTP выполняется Go-сервером (privacyIDEA) по mTLS.
    NetworkManager verifier;
    util::JsonBuilder jb;
    jb.AddString("domain",   util::WideToUtf8(domain))
      .AddString("username", util::WideToUtf8(user))
      .AddString("password", util::WideToUtf8(password))
      .AddString("otp",      util::WideToUtf8(otp));
    std::string body = jb.Build();

    std::string response;
    DWORD status = 0;
    HRESULT hr = verifier.PostJson(_cfg.EnrollFallbackPath, body, response, status);
    SecureZeroMemory(&body[0], body.size());
    body.clear();
    SecureWipe(otp);

    if (FAILED(hr)) {
        SecureWipe(password);
        ECP_LOG_ERR(EVT_ERR_NETWORK, L"Fallback-проверка недоступна: " + Logger::HrToString(hr));
        SetStatusText(kStatusNoServer2);
        return;
    }
    if (status != 200) {
        SecureWipe(password);
        ECP_LOG_WARN(EVT_FALLBACK_USED, Logger::Fmt(L"Fallback отклонён сервером, HTTP %u", status));
        SetStatusText(L"Неверный логин, пароль или OTP-код");
        return;
    }

    std::vector<BYTE> blob;
    ULONG authPkg = 0;
    hr = LsaAuth::BuildInteractiveLogonBlob(_cpus, domain, user, password, blob, authPkg);
    SecureWipe(password);

    if (FAILED(hr)) {
        ECP_LOG_ERR(EVT_ERR_LSA, L"Сборка KERB_INTERACTIVE_UNLOCK_LOGON: " + Logger::HrToString(hr));
        SetStatusText(L"Ошибка подготовки учётных данных");
        return;
    }

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        SecureWipe(_serializationBlob);
        _serializationBlob = std::move(blob);
        _authPackage       = authPkg;
        _ephemeralCert     = EphemeralCertContext{};
        _state             = SessionState::Authorizing;
    }

    ECP_LOG_INFO(EVT_FALLBACK_USED, L"Использован альтернативный вход для " + domain + L"\\" + user);
    TriggerAutoLogon();
}

// ---------------------------------------------------------------------------
// Таймеры: TTL QR, ожидание подписи, Idle-сброс
// ---------------------------------------------------------------------------
void CCredential::TimerLoop()
{
    HRESULT hrCo = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    std::mutex waitMtx;
    while (!_timerStop.load()) {
        {
            std::unique_lock<std::mutex> lk(waitMtx);
            _timerCv.wait_for(lk, std::chrono::milliseconds(1000),
                              [this] { return _timerStop.load(); });
        }
        if (_timerStop.load()) break;

        const uint64_t now = util::NowMonotonicMs();

        SessionState state;
        uint64_t issued, scanned, activity;
        {
            std::lock_guard<std::recursive_mutex> lock(_mtx);
            state    = _state;
            issued   = _qrIssuedAtMs;
            scanned  = _scannedAtMs;
            activity = _lastActivityMs;
        }

        // 1) Idle-сброс (5 минут).
        if (activity != 0 && now - activity >= static_cast<uint64_t>(_cfg.IdleResetSeconds) * 1000) {
            ECP_LOG_INFO(EVT_SESSION_RESET,
                L"Простой на экране входа — сессия аннулирована. Возврат к экрану Ctrl+Alt+Del "
                L"выполняется системной политикой «Interactive logon: Machine inactivity limit».");
            ResetSession(SessionState::Expired, kStatusExpired2);
            {
                std::lock_guard<std::recursive_mutex> lock(_mtx);
                _lastActivityMs = now;
            }
            continue;
        }

        // 2) TTL QR-кода (60 секунд) — приостанавливается после SESSION_SCANNED.
        if (state == SessionState::QrActive && issued != 0 &&
            now - issued >= static_cast<uint64_t>(_cfg.QrTtlSeconds) * 1000) {
            ResetSession(SessionState::Expired, kStatusExpired2);
            continue;
        }

        // 3) Ожидание подписи (30 секунд) после сканирования.
        if (state == SessionState::Scanned && scanned != 0 &&
            now - scanned >= static_cast<uint64_t>(_cfg.SignatureWaitSeconds) * 1000) {
            ResetSession(SessionState::Expired,
                         L"Истекло время ожидания подтверждения на смартфоне");
            continue;
        }

        // 4) Обновление обратного отсчёта в статусе.
        if (state == SessionState::QrActive && issued != 0) {
            const uint64_t elapsed = (now - issued) / 1000;
            const uint64_t left = (_cfg.QrTtlSeconds > elapsed) ? (_cfg.QrTtlSeconds - elapsed) : 0;
            SetStatusText(Logger::Fmt(L"Отсканируйте QR-код в мобильном приложении (%llu с)",
                                      static_cast<unsigned long long>(left)));
        }
    }

    if (SUCCEEDED(hrCo)) ::CoUninitialize();
}

// ---------------------------------------------------------------------------
// Сериализация для winlogon
// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                             CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                             PWSTR* ppwszOptionalStatusText,
                                             CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs) return E_POINTER;

    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ::ZeroMemory(pcpcs, sizeof(*pcpcs));
    if (ppwszOptionalStatusText)   *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon)   *pcpsiOptionalStatusIcon = CPSI_NONE;

    std::vector<BYTE> blob;
    ULONG authPkg = 0;
    TileMode mode;

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        mode    = _mode;
        blob    = _serializationBlob;
        authPkg = _authPackage;
    }

    // Fallback: пользователь нажал «Войти», материал ещё не готов —
    // проверяем учётные данные асинхронно, чтобы не блокировать LogonUI.
    if (blob.empty()) {
        if (mode == TileMode::Fallback) {
            SetStatusText(L"Проверка учётных данных...");
            try {
                std::thread([this] {
                    this->AddRef();
                    this->SubmitFallbackAsync();
                    this->Release();
                }).detach();
            } catch (const std::system_error&) {
                SetStatusText(L"Внутренняя ошибка: не удалось запустить проверку");
            }
        }
        return S_OK;   // CPGSR_NO_CREDENTIAL_NOT_FINISHED
    }

    // Материал готов — передаём в winlogon.
    pcpcs->ulAuthenticationPackage = authPkg;
    pcpcs->clsidCredentialProvider = CLSID_EnterpriseCredentialProvider;
    pcpcs->cbSerialization         = static_cast<ULONG>(blob.size());
    pcpcs->rgbSerialization        = static_cast<BYTE*>(::CoTaskMemAlloc(blob.size()));
    if (!pcpcs->rgbSerialization) {
        SecureWipe(blob);
        return E_OUTOFMEMORY;
    }
    ::memcpy(pcpcs->rgbSerialization, blob.data(), blob.size());
    SecureWipe(blob);

    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        SecureWipe(_serializationBlob);
        _authPackage = 0;
    }

    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

// ---------------------------------------------------------------------------
IFACEMETHODIMP CCredential::ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus,
                                         PWSTR* ppwszOptionalStatusText,
                                         CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    _autoLogonPending.store(false);

    // Короткоживущий сертификат больше не нужен — уничтожаем ключ и сертификат.
    EphemeralCertContext ctx;
    {
        std::lock_guard<std::recursive_mutex> lock(_mtx);
        ctx = _ephemeralCert;
        _ephemeralCert = EphemeralCertContext{};
        SecureWipe(_serializationBlob);
        SecureWipe(_fieldStrings[FID_PASSWORD]);
        SecureWipe(_fieldStrings[FID_OTP]);
    }
    if (ctx.Valid) CertManager::DestroyEphemeralCert(ctx);

    // Очистка сессионного приватного ключа.
    _sessionKeys.Destroy();

    if (ntsStatus == STATUS_SUCCESS) {
        ECP_LOG_INFO(EVT_LOGON_SUCCESS, L"Вход выполнен, сессионный материал уничтожен");
        return S_OK;
    }

    ECP_LOG_ERR(EVT_ERR_LSA, L"LSA отклонила учётные данные: " + Logger::NtToString(ntsStatus) +
                L" substatus=" + Logger::NtToString(ntsSubstatus));

    std::wstring text;
    switch (ntsStatus) {
    case STATUS_LOGON_FAILURE:      text = L"Неверные учётные данные";                       break;
    case STATUS_ACCOUNT_RESTRICTION:text = L"Учётной записи запрещён вход на эту станцию";    break;
    case STATUS_ACCOUNT_DISABLED:   text = L"Учётная запись отключена";                       break;
    case STATUS_ACCOUNT_LOCKED_OUT: text = L"Учётная запись заблокирована";                   break;
    case STATUS_PASSWORD_EXPIRED:   text = L"Срок действия пароля истёк";                     break;
    case STATUS_NO_LOGON_SERVERS:   text = L"Контроллер домена недоступен";                   break;
    case STATUS_PKINIT_FAILURE:     text = L"Ошибка Kerberos PKINIT: сертификат не принят KDC";break;
    default:                        text = L"Вход не выполнен";                               break;
    }

    ResetSession(SessionState::Error, text);

    if (ppwszOptionalStatusText) CoTaskStringCopy(text.c_str(), ppwszOptionalStatusText);
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
    return S_OK;
}

// ---------------------------------------------------------------------------
void CCredential::ClearSensitive() noexcept
{
    std::lock_guard<std::recursive_mutex> lock(_mtx);
    SecureWipe(_serializationBlob);
    for (DWORD i = 0; i < FID_COUNT; ++i) SecureWipe(_fieldStrings[i]);
    _authPackage = 0;
}

} // namespace ecp
