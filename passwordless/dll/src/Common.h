// Common.h — общие включения, RAII-обёртки, константы.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <unknwn.h>
#include <objbase.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <strsafe.h>
#include <rpc.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <new>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

// Коды NTSTATUS, отсутствующие в ntsecapi.h (объявлены в ntstatus.h, который
// конфликтует с winnt.h без WIN32_NO_STATUS).
#ifndef STATUS_LOGON_FAILURE
#define STATUS_LOGON_FAILURE        ((NTSTATUS)0xC000006DL)
#endif
#ifndef STATUS_ACCOUNT_RESTRICTION
#define STATUS_ACCOUNT_RESTRICTION  ((NTSTATUS)0xC000006EL)
#endif
#ifndef STATUS_ACCOUNT_DISABLED
#define STATUS_ACCOUNT_DISABLED     ((NTSTATUS)0xC0000072L)
#endif
#ifndef STATUS_ACCOUNT_LOCKED_OUT
#define STATUS_ACCOUNT_LOCKED_OUT   ((NTSTATUS)0xC0000234L)
#endif
#ifndef STATUS_PASSWORD_EXPIRED
#define STATUS_PASSWORD_EXPIRED     ((NTSTATUS)0xC0000071L)
#endif
#ifndef STATUS_NO_LOGON_SERVERS
#define STATUS_NO_LOGON_SERVERS     ((NTSTATUS)0xC000005EL)
#endif
#ifndef STATUS_PKINIT_FAILURE
#define STATUS_PKINIT_FAILURE       ((NTSTATUS)0xC0000320L)
#endif
#ifndef STATUS_SMARTCARD_SUBSYSTEM_FAILURE
#define STATUS_SMARTCARD_SUBSYSTEM_FAILURE ((NTSTATUS)0xC0000321L)
#endif

namespace ecp {

// ---------------------------------------------------------------------------
// Минимальный intrusive smart pointer для COM (без зависимости от ATL/WRL).
// ---------------------------------------------------------------------------
template <typename T>
class ComPtr {
public:
    ComPtr() noexcept = default;
    ComPtr(std::nullptr_t) noexcept {}
    explicit ComPtr(T* p) noexcept : _p(p) { if (_p) _p->AddRef(); }
    ComPtr(const ComPtr& o) noexcept : _p(o._p) { if (_p) _p->AddRef(); }
    ComPtr(ComPtr&& o) noexcept : _p(o._p) { o._p = nullptr; }
    ~ComPtr() { Reset(); }

    ComPtr& operator=(const ComPtr& o) noexcept {
        if (this != &o) { Reset(); _p = o._p; if (_p) _p->AddRef(); }
        return *this;
    }
    ComPtr& operator=(ComPtr&& o) noexcept {
        if (this != &o) { Reset(); _p = o._p; o._p = nullptr; }
        return *this;
    }

    void Reset() noexcept { if (_p) { _p->Release(); _p = nullptr; } }
    T*   Get() const noexcept { return _p; }
    T**  GetAddressOf() noexcept { Reset(); return &_p; }
    T*   operator->() const noexcept { return _p; }
    explicit operator bool() const noexcept { return _p != nullptr; }

    void Attach(T* p) noexcept { Reset(); _p = p; }
    T*   Detach() noexcept { T* t = _p; _p = nullptr; return t; }

private:
    T* _p = nullptr;
};

// ---------------------------------------------------------------------------
// RAII для системных хэндлов
// ---------------------------------------------------------------------------
struct HandleDeleter { void operator()(HANDLE h) const noexcept { if (h && h != INVALID_HANDLE_VALUE) ::CloseHandle(h); } };

class ScopedHandle {
public:
    ScopedHandle() noexcept = default;
    explicit ScopedHandle(HANDLE h) noexcept : _h(h) {}
    ~ScopedHandle() { Close(); }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& o) noexcept : _h(o._h) { o._h = nullptr; }

    void Close() noexcept { if (_h && _h != INVALID_HANDLE_VALUE) { ::CloseHandle(_h); } _h = nullptr; }
    HANDLE Get() const noexcept { return _h; }
    HANDLE* Put() noexcept { Close(); return &_h; }
    bool Valid() const noexcept { return _h && _h != INVALID_HANDLE_VALUE; }

private:
    HANDLE _h = nullptr;
};

// Безопасная очистка std::string / std::wstring / vector<BYTE>
template <typename Container>
inline void SecureWipe(Container& c) noexcept {
    if (!c.empty()) {
        ::SecureZeroMemory(&c[0], c.size() * sizeof(typename Container::value_type));
        c.clear();
    }
}

// CoTaskMemAlloc-копия строки (обязательный контракт CredentialProvider API)
HRESULT CoTaskStringCopy(_In_opt_ PCWSTR src, _Outptr_result_nullonfailure_ PWSTR* dst) noexcept;

// ---------------------------------------------------------------------------
// Глобальный счётчик ссылок DLL
// ---------------------------------------------------------------------------
void DllAddRef() noexcept;
void DllRelease() noexcept;
LONG DllRefCount() noexcept;

// Путь к текущему модулю (DLL)
std::wstring GetModulePathW() noexcept;

} // namespace ecp
