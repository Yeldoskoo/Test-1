// NetworkManager.h — mTLS WebSocket (WinHTTP) к Go-серверу + синхронный REST.
// Работает в контексте NT AUTHORITY\SYSTEM (winlogon.exe), клиентский
// сертификат берётся из Cert:\LocalMachine\My.
#pragma once
#include "Common.h"
#include "Config.h"

namespace ecp {

enum class LinkState {
    Disconnected,
    Connecting,
    Connected,
    Failed
};

class NetworkManager {
public:
    using MessageHandler = std::function<void(const std::string& jsonUtf8)>;
    using StateHandler   = std::function<void(LinkState state, DWORD win32Error)>;

    NetworkManager();
    ~NetworkManager();
    NetworkManager(const NetworkManager&) = delete;
    NetworkManager& operator=(const NetworkManager&) = delete;

    // Запускает фоновый поток: mTLS handshake -> upgrade -> цикл приёма.
    // При обрыве выполняется переподключение с экспоненциальной задержкой.
    HRESULT Start(const Config& cfg, MessageHandler onMessage, StateHandler onState);

    // Останавливает поток и закрывает все хэндлы. Идемпотентно, блокирующий.
    void Stop() noexcept;

    bool IsConnected() const noexcept;

    // Отправляет UTF-8 текстовый кадр. Потокобезопасно.
    HRESULT SendText(const std::string& utf8);

    // Синхронный POST с mTLS (для Fallback-проверки логин/пароль/OTP).
    // Вызывается из фонового потока, не из UI-потока LogonUI.
    HRESULT PostJson(const std::wstring& path,
                     const std::string& requestBody,
                     std::string& responseBody,
                     DWORD& httpStatus);

private:
    void   WorkerLoop();
    HRESULT ConnectOnce();
    void   TeardownSocket() noexcept;
    HRESULT ApplyClientCertificate(HINTERNET hRequest);
    void   SetState(LinkState s, DWORD err);

    Config          _cfg;
    MessageHandler  _onMessage;
    StateHandler    _onState;

    std::thread             _worker;
    std::atomic<bool>       _stopRequested{ false };
    std::atomic<bool>       _connected{ false };

    mutable std::mutex      _handleMtx;
    HINTERNET               _hSession = nullptr;
    HINTERNET               _hConnect = nullptr;
    HINTERNET               _hRequest = nullptr;
    HINTERNET               _hWebSocket = nullptr;

    std::mutex              _sendMtx;
    std::mutex              _stateMtx;
    std::condition_variable _stopCv;
    LinkState               _state = LinkState::Disconnected;
};

} // namespace ecp
