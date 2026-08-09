#include "Logger.h"
#include <cstdarg>

#pragma comment(lib, "Advapi32.lib")

namespace ecp {

static PCWSTR kEventSource = L"EnterpriseQRAuth";

Logger& Logger::Instance()
{
    static Logger inst;
    return inst;
}

Logger::~Logger() { Shutdown(); }

void Logger::Init()
{
    std::lock_guard<std::mutex> lock(_mtx);
    if (_hSource) return;
    _hSource = ::RegisterEventSourceW(nullptr, kEventSource);
    // Отсутствие источника не является фатальной ошибкой: продолжаем работу
    // только с OutputDebugString.
}

void Logger::Shutdown()
{
    std::lock_guard<std::mutex> lock(_mtx);
    if (_hSource) {
        ::DeregisterEventSource(_hSource);
        _hSource = nullptr;
    }
}

void Logger::Report(WORD type, DWORD eventId, const std::wstring& message) noexcept
{
    // Отладочный вывод — всегда.
    {
        std::wstring dbg = L"[ECP][" + std::to_wstring(eventId) + L"] " + message + L"\n";
        ::OutputDebugStringW(dbg.c_str());
    }

    std::lock_guard<std::mutex> lock(_mtx);
    if (!_hSource) {
        _hSource = ::RegisterEventSourceW(nullptr, kEventSource);
        if (!_hSource) return;
    }

    PCWSTR strings[1] = { message.c_str() };
    ::ReportEventW(_hSource, type, 0 /*category*/, eventId, nullptr /*user SID*/,
                   1 /*numStrings*/, 0 /*dataSize*/, strings, nullptr);
}

void Logger::Info (DWORD id, const std::wstring& m) noexcept { Report(EVENTLOG_INFORMATION_TYPE, id, m); }
void Logger::Warn (DWORD id, const std::wstring& m) noexcept { Report(EVENTLOG_WARNING_TYPE,     id, m); }
void Logger::Error(DWORD id, const std::wstring& m) noexcept { Report(EVENTLOG_ERROR_TYPE,       id, m); }

std::wstring Logger::Fmt(PCWSTR format, ...) noexcept
{
    WCHAR buf[1024] = {};
    va_list args;
    va_start(args, format);
    HRESULT hr = ::StringCchVPrintfW(buf, ARRAYSIZE(buf), format, args);
    va_end(args);
    if (FAILED(hr) && hr != STRSAFE_E_INSUFFICIENT_BUFFER) return std::wstring(L"<format error>");
    return std::wstring(buf);
}

std::wstring Logger::Win32ToString(DWORD err) noexcept
{
    LPWSTR msg = nullptr;
    DWORD n = ::FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                               FORMAT_MESSAGE_IGNORE_INSERTS,
                               nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                               reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::wstring out = Fmt(L"0x%08X", err);
    if (n && msg) {
        std::wstring text(msg, n);
        while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n')) text.pop_back();
        out += L" (" + text + L")";
    }
    if (msg) ::LocalFree(msg);
    return out;
}

std::wstring Logger::HrToString(HRESULT hr) noexcept
{
    return Win32ToString(static_cast<DWORD>(hr));
}

std::wstring Logger::NtToString(NTSTATUS st) noexcept
{
    ULONG win32 = ::LsaNtStatusToWinError(st);
    return Fmt(L"NTSTATUS=0x%08X -> ", static_cast<DWORD>(st)) + Win32ToString(win32);
}

} // namespace ecp
