#include "NetworkManager.h"
#include "CngManager.h"
#include "Logger.h"
#include "Util.h"

#pragma comment(lib, "Winhttp.lib")
#pragma comment(lib, "Crypt32.lib")

namespace ecp {

namespace {

constexpr DWORD kMaxFrameBytes   = 256 * 1024;   // защита от переполнения
constexpr DWORD kRecvChunkBytes  = 8 * 1024;

PCWSTR kUserAgent = L"EnterpriseCredentialProvider/1.0";

} // anonymous namespace

NetworkManager::NetworkManager() = default;

NetworkManager::~NetworkManager() { Stop(); }

bool NetworkManager::IsConnected() const noexcept { return _connected.load(); }

void NetworkManager::SetState(LinkState s, DWORD err)
{
    StateHandler handler;
    {
        std::lock_guard<std::mutex> lock(_stateMtx);
        if (_state == s && s != LinkState::Failed) return;
        _state = s;
        handler = _onState;
    }
    if (handler) {
        // Обработчик не должен ронять winlogon.exe.
        try { handler(s, err); } catch (...) {}
    }
}

HRESULT NetworkManager::Start(const Config& cfg, MessageHandler onMessage, StateHandler onState)
{
    if (_worker.joinable()) return S_FALSE;   // уже запущен

    _cfg       = cfg;
    _onMessage = std::move(onMessage);
    _onState   = std::move(onState);
    _stopRequested.store(false);

    try {
        _worker = std::thread([this] { this->WorkerLoop(); });
    } catch (const std::system_error& e) {
        ECP_LOG_ERR(EVT_ERR_NETWORK, Logger::Fmt(L"Не удалось создать сетевой поток: %d", e.code().value()));
        return E_FAIL;
    }
    return S_OK;
}

void NetworkManager::Stop() noexcept
{
    _stopRequested.store(true);
    _stopCv.notify_all();

    // Закрытие хэндлов прерывает блокирующий WinHttpWebSocketReceive.
    TeardownSocket();

    if (_worker.joinable()) {
        try { _worker.join(); } catch (...) {}
    }

    std::lock_guard<std::mutex> lock(_handleMtx);
    if (_hSession) { ::WinHttpCloseHandle(_hSession); _hSession = nullptr; }
    _connected.store(false);
}

void NetworkManager::TeardownSocket() noexcept
{
    std::lock_guard<std::mutex> lock(_handleMtx);
    if (_hWebSocket) {
        // Закрытие хэндла немедленно прерывает блокирующий Receive в рабочем
        // потоке. Graceful-close кадр здесь намеренно не отправляется, чтобы
        // Stop() не мог заблокироваться на ожидании ответа сервера.
        ::WinHttpCloseHandle(_hWebSocket);
        _hWebSocket = nullptr;
    }
    if (_hRequest) { ::WinHttpCloseHandle(_hRequest); _hRequest = nullptr; }
    if (_hConnect) { ::WinHttpCloseHandle(_hConnect); _hConnect = nullptr; }
    _connected.store(false);
}

HRESULT NetworkManager::ApplyClientCertificate(HINTERNET hRequest)
{
    PCCERT_CONTEXT pCert = CertManager::FindMachineClientCert(_cfg.ClientCertThumbprint,
                                                             _cfg.ClientCertSubjectHint);
    if (!pCert) {
        ECP_LOG_ERR(EVT_ERR_MTLS, L"mTLS: клиентский сертификат компьютера не найден");
        return HRESULT_FROM_WIN32(CRYPT_E_NOT_FOUND);
    }

    BOOL ok = ::WinHttpSetOption(hRequest, WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                                 const_cast<PCERT_CONTEXT>(pCert), sizeof(CERT_CONTEXT));
    DWORD err = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CertFreeCertificateContext(pCert);

    if (!ok) {
        ECP_LOG_ERR(EVT_ERR_MTLS, L"WinHttpSetOption(CLIENT_CERT_CONTEXT): " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }
    return S_OK;
}

HRESULT NetworkManager::ConnectOnce()
{
    HINTERNET hSession = nullptr;
    {
        std::lock_guard<std::mutex> lock(_handleMtx);
        hSession = _hSession;
    }

    if (!hSession) {
        hSession = ::WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) {
            DWORD err = ::GetLastError();
            ECP_LOG_ERR(EVT_ERR_NETWORK, L"WinHttpOpen: " + Logger::Win32ToString(err));
            return HRESULT_FROM_WIN32(err);
        }
        // Только TLS 1.2/1.3.
        DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
        protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
        ::WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
        ::WinHttpSetTimeouts(hSession,
                             static_cast<int>(_cfg.ConnectTimeoutMs),
                             static_cast<int>(_cfg.ConnectTimeoutMs),
                             static_cast<int>(_cfg.ConnectTimeoutMs),
                             static_cast<int>(_cfg.ReceiveTimeoutMs));
        std::lock_guard<std::mutex> lock(_handleMtx);
        _hSession = hSession;
    }

    HINTERNET hConnect = ::WinHttpConnect(hSession, _cfg.ServerHost.c_str(), _cfg.ServerPort, 0);
    if (!hConnect) {
        DWORD err = ::GetLastError();
        ECP_LOG_ERR(EVT_ERR_NETWORK, L"WinHttpConnect: " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    HINTERNET hRequest = ::WinHttpOpenRequest(hConnect, L"GET", _cfg.WsPath.c_str(), nullptr,
                                              WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                              WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        DWORD err = ::GetLastError();
        ::WinHttpCloseHandle(hConnect);
        ECP_LOG_ERR(EVT_ERR_NETWORK, L"WinHttpOpenRequest: " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    if (_cfg.AllowSelfSignedServer) {
        DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                      SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                      SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        ::WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    }

    HRESULT hr = ApplyClientCertificate(hRequest);
    if (FAILED(hr)) {
        ::WinHttpCloseHandle(hRequest);
        ::WinHttpCloseHandle(hConnect);
        return hr;
    }

    if (!::WinHttpSetOption(hRequest, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
        DWORD err = ::GetLastError();
        ::WinHttpCloseHandle(hRequest);
        ::WinHttpCloseHandle(hConnect);
        ECP_LOG_ERR(EVT_ERR_NETWORK, L"UPGRADE_TO_WEB_SOCKET: " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    if (!::WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                              WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        DWORD err = ::GetLastError();
        ::WinHttpCloseHandle(hRequest);
        ::WinHttpCloseHandle(hConnect);
        ECP_LOG_ERR(EVT_ERR_MTLS, L"WinHttpSendRequest (mTLS handshake): " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    if (!::WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD err = ::GetLastError();
        ::WinHttpCloseHandle(hRequest);
        ::WinHttpCloseHandle(hConnect);
        ECP_LOG_ERR(EVT_ERR_MTLS, L"WinHttpReceiveResponse: " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    DWORD status = 0, cbStatus = sizeof(status);
    ::WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                          WINHTTP_HEADER_NAME_BY_INDEX, &status, &cbStatus, WINHTTP_NO_HEADER_INDEX);
    if (status != 101) {
        ::WinHttpCloseHandle(hRequest);
        ::WinHttpCloseHandle(hConnect);
        ECP_LOG_ERR(EVT_ERR_MTLS, Logger::Fmt(L"WebSocket upgrade отклонён сервером, HTTP %u", status));
        return E_FAIL;
    }

    HINTERNET hWs = ::WinHttpWebSocketCompleteUpgrade(hRequest, 0);
    if (!hWs) {
        DWORD err = ::GetLastError();
        ::WinHttpCloseHandle(hRequest);
        ::WinHttpCloseHandle(hConnect);
        ECP_LOG_ERR(EVT_ERR_NETWORK, L"WinHttpWebSocketCompleteUpgrade: " + Logger::Win32ToString(err));
        return HRESULT_FROM_WIN32(err);
    }

    {
        std::lock_guard<std::mutex> lock(_handleMtx);
        _hConnect   = hConnect;
        _hRequest   = hRequest;
        _hWebSocket = hWs;
    }
    _connected.store(true);
    return S_OK;
}

void NetworkManager::WorkerLoop()
{
    HRESULT hrCo = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    DWORD backoff = _cfg.ReconnectBackoffMs;

    while (!_stopRequested.load()) {
        SetState(LinkState::Connecting, 0);
        HRESULT hr = ConnectOnce();

        if (FAILED(hr)) {
            SetState(LinkState::Failed, static_cast<DWORD>(hr));
            std::unique_lock<std::mutex> lk(_stateMtx);
            _stopCv.wait_for(lk, std::chrono::milliseconds(backoff),
                             [this] { return _stopRequested.load(); });
            backoff = (std::min)(backoff * 2, _cfg.ReconnectBackoffMax);
            continue;
        }

        backoff = _cfg.ReconnectBackoffMs;
        SetState(LinkState::Connected, 0);

        // -------- цикл приёма --------
        std::string assembled;
        std::vector<BYTE> chunk(kRecvChunkBytes);

        while (!_stopRequested.load()) {
            HINTERNET hWs = nullptr;
            {
                std::lock_guard<std::mutex> lock(_handleMtx);
                hWs = _hWebSocket;
            }
            if (!hWs) break;

            DWORD cbRead = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;

            DWORD rc = ::WinHttpWebSocketReceive(hWs, chunk.data(),
                                                 static_cast<DWORD>(chunk.size()), &cbRead, &type);
            if (rc != ERROR_SUCCESS) {
                if (!_stopRequested.load())
                    ECP_LOG_WARN(EVT_ERR_NETWORK, L"WinHttpWebSocketReceive: " + Logger::Win32ToString(rc));
                break;
            }

            if (type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) break;

            if (type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
                type == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE) {

                if (assembled.size() + cbRead > kMaxFrameBytes) {
                    ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Превышен допустимый размер WSS-сообщения");
                    assembled.clear();
                    break;
                }
                assembled.append(reinterpret_cast<const char*>(chunk.data()), cbRead);

                if (type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) {
                    MessageHandler handler;
                    {
                        std::lock_guard<std::mutex> lock(_stateMtx);
                        handler = _onMessage;
                    }
                    if (handler && !assembled.empty()) {
                        try { handler(assembled); }
                        catch (...) {
                            ECP_LOG_ERR(EVT_ERR_PROTOCOL, L"Исключение в обработчике WSS-сообщения");
                        }
                    }
                    assembled.clear();
                }
            }
            // Бинарные кадры протоколом не используются — игнорируем.
        }

        TeardownSocket();
        SetState(LinkState::Disconnected, 0);

        if (!_stopRequested.load()) {
            std::unique_lock<std::mutex> lk(_stateMtx);
            _stopCv.wait_for(lk, std::chrono::milliseconds(_cfg.ReconnectBackoffMs),
                             [this] { return _stopRequested.load(); });
        }
    }

    if (SUCCEEDED(hrCo)) ::CoUninitialize();
}

HRESULT NetworkManager::SendText(const std::string& utf8)
{
    if (utf8.empty()) return E_INVALIDARG;

    std::lock_guard<std::mutex> sendLock(_sendMtx);

    HINTERNET hWs = nullptr;
    {
        std::lock_guard<std::mutex> lock(_handleMtx);
        hWs = _hWebSocket;
    }
    if (!hWs) return HRESULT_FROM_WIN32(ERROR_NOT_CONNECTED);

    DWORD rc = ::WinHttpWebSocketSend(hWs, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                      const_cast<char*>(utf8.data()),
                                      static_cast<DWORD>(utf8.size()));
    if (rc != ERROR_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_NETWORK, L"WinHttpWebSocketSend: " + Logger::Win32ToString(rc));
        return HRESULT_FROM_WIN32(rc);
    }
    return S_OK;
}

HRESULT NetworkManager::PostJson(const std::wstring& path,
                                 const std::string& requestBody,
                                 std::string& responseBody,
                                 DWORD& httpStatus)
{
    responseBody.clear();
    httpStatus = 0;

    HINTERNET hSession = ::WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                       WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return HRESULT_FROM_WIN32(::GetLastError());

    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
    protocols |= WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
    ::WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
    ::WinHttpSetTimeouts(hSession,
                         static_cast<int>(_cfg.ConnectTimeoutMs),
                         static_cast<int>(_cfg.ConnectTimeoutMs),
                         static_cast<int>(_cfg.ConnectTimeoutMs),
                         static_cast<int>(_cfg.ReceiveTimeoutMs));

    HRESULT hr = E_FAIL;
    HINTERNET hConnect = ::WinHttpConnect(hSession, _cfg.ServerHost.c_str(), _cfg.ServerPort, 0);
    HINTERNET hRequest = nullptr;

    do {
        if (!hConnect) { hr = HRESULT_FROM_WIN32(::GetLastError()); break; }

        hRequest = ::WinHttpOpenRequest(hConnect, L"POST", path.c_str(), nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        WINHTTP_FLAG_SECURE);
        if (!hRequest) { hr = HRESULT_FROM_WIN32(::GetLastError()); break; }

        if (_cfg.AllowSelfSignedServer) {
            DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                          SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            ::WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
        }

        hr = ApplyClientCertificate(hRequest);
        if (FAILED(hr)) break;

        static PCWSTR kHeaders = L"Content-Type: application/json; charset=utf-8\r\n";
        if (!::WinHttpSendRequest(hRequest, kHeaders, static_cast<DWORD>(-1),
                                  const_cast<char*>(requestBody.data()),
                                  static_cast<DWORD>(requestBody.size()),
                                  static_cast<DWORD>(requestBody.size()), 0)) {
            hr = HRESULT_FROM_WIN32(::GetLastError());
            break;
        }

        if (!::WinHttpReceiveResponse(hRequest, nullptr)) {
            hr = HRESULT_FROM_WIN32(::GetLastError());
            break;
        }

        DWORD cbStatus = sizeof(httpStatus);
        ::WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              WINHTTP_HEADER_NAME_BY_INDEX, &httpStatus, &cbStatus,
                              WINHTTP_NO_HEADER_INDEX);

        DWORD avail = 0;
        while (::WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            if (responseBody.size() + avail > kMaxFrameBytes) { hr = E_OUTOFMEMORY; break; }
            std::vector<char> buf(avail);
            DWORD cbRead = 0;
            if (!::WinHttpReadData(hRequest, buf.data(), avail, &cbRead)) {
                hr = HRESULT_FROM_WIN32(::GetLastError());
                break;
            }
            if (cbRead == 0) break;
            responseBody.append(buf.data(), cbRead);
        }
        if (FAILED(hr)) break;
        hr = S_OK;
    } while (false);

    if (hRequest) ::WinHttpCloseHandle(hRequest);
    if (hConnect) ::WinHttpCloseHandle(hConnect);
    if (hSession) ::WinHttpCloseHandle(hSession);
    return hr;
}

} // namespace ecp
