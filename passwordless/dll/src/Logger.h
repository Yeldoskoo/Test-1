// Logger.h — обёртка над Windows Event Log + OutputDebugString.
#pragma once
#include "Common.h"

namespace ecp {

// Идентификаторы событий (совпадают с разделом 5.2 спецификации).
enum EventId : DWORD {
    EVT_SESSION_CREATED    = 1001,
    EVT_LOGON_SUCCESS      = 1002,
    EVT_QR_REGENERATED     = 1003,
    EVT_SESSION_SCANNED    = 1004,
    EVT_SESSION_RESET      = 1005,
    EVT_FALLBACK_USED      = 1006,
    EVT_LOCAL_BYPASS       = 1007,
    EVT_GRACE_ENFORCED     = 1008,

    EVT_ERR_MTLS           = 4001,
    EVT_ERR_LSA            = 4002,
    EVT_ERR_CNG            = 4003,
    EVT_ERR_NETWORK        = 4004,
    EVT_ERR_PROTOCOL       = 4005,
    EVT_ERR_CERT           = 4006,
    EVT_ERR_CONFIG         = 4007,
};

class Logger {
public:
    static Logger& Instance();

    void Init();      // регистрирует источник событий (идемпотентно)
    void Shutdown();

    void Info (DWORD eventId, const std::wstring& message) noexcept;
    void Warn (DWORD eventId, const std::wstring& message) noexcept;
    void Error(DWORD eventId, const std::wstring& message) noexcept;

    // Форматирование помощников
    static std::wstring Fmt(PCWSTR format, ...) noexcept;
    static std::wstring HrToString(HRESULT hr) noexcept;
    static std::wstring Win32ToString(DWORD err) noexcept;
    static std::wstring NtToString(NTSTATUS st) noexcept;

private:
    Logger() = default;
    ~Logger();
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void Report(WORD type, DWORD eventId, const std::wstring& message) noexcept;

    std::mutex _mtx;
    HANDLE     _hSource = nullptr;
};

#define ECP_LOG_INFO(id, msg)  ::ecp::Logger::Instance().Info((id), (msg))
#define ECP_LOG_WARN(id, msg)  ::ecp::Logger::Instance().Warn((id), (msg))
#define ECP_LOG_ERR(id, msg)   ::ecp::Logger::Instance().Error((id), (msg))

} // namespace ecp
