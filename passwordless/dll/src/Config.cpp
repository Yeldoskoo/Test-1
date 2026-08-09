#include "Config.h"
#include "Logger.h"

namespace ecp {

static PCWSTR kConfigKey = L"SOFTWARE\\EurasianBank\\EnterpriseCredentialProvider";

namespace {

bool ReadStringValue(HKEY hKey, PCWSTR name, std::wstring& out)
{
    DWORD type = 0, cb = 0;
    if (::RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS) return false;
    if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
    if (cb == 0 || cb > 64 * 1024) return false;

    std::wstring buf(cb / sizeof(WCHAR) + 1, L'\0');
    if (::RegQueryValueExW(hKey, name, nullptr, &type,
                           reinterpret_cast<LPBYTE>(&buf[0]), &cb) != ERROR_SUCCESS) return false;
    buf.resize(::wcsnlen(buf.c_str(), buf.size()));
    out = buf;
    return true;
}

bool ReadDwordValue(HKEY hKey, PCWSTR name, DWORD& out)
{
    DWORD type = 0, cb = sizeof(DWORD), value = 0;
    if (::RegQueryValueExW(hKey, name, nullptr, &type,
                           reinterpret_cast<LPBYTE>(&value), &cb) != ERROR_SUCCESS) return false;
    if (type != REG_DWORD) return false;
    out = value;
    return true;
}

bool ReadBoolValue(HKEY hKey, PCWSTR name, bool& out)
{
    DWORD v = 0;
    if (!ReadDwordValue(hKey, name, v)) return false;
    out = (v != 0);
    return true;
}

Config LoadFromRegistry()
{
    Config cfg;   // значения по умолчанию

    HKEY hKey = nullptr;
    LSTATUS st = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kConfigKey, 0,
                                 KEY_READ | KEY_WOW64_64KEY, &hKey);
    if (st != ERROR_SUCCESS) {
        ECP_LOG_ERR(EVT_ERR_CONFIG,
            Logger::Fmt(L"Не удалось открыть HKLM\\%s: %s", kConfigKey,
                        Logger::Win32ToString(static_cast<DWORD>(st)).c_str()));
        return cfg;
    }

    ReadStringValue(hKey, L"ServerHost",              cfg.ServerHost);
    ReadStringValue(hKey, L"WsPath",                  cfg.WsPath);
    ReadStringValue(hKey, L"FallbackVerifyPath",      cfg.EnrollFallbackPath);
    ReadStringValue(hKey, L"ClientCertSubjectHint",   cfg.ClientCertSubjectHint);
    ReadStringValue(hKey, L"ClientCertThumbprint",    cfg.ClientCertThumbprint);

    DWORD dw = 0;
    if (ReadDwordValue(hKey, L"ServerPort", dw) && dw > 0 && dw < 65536)
        cfg.ServerPort = static_cast<INTERNET_PORT>(dw);
    ReadDwordValue(hKey, L"ConnectTimeoutMs",    cfg.ConnectTimeoutMs);
    ReadDwordValue(hKey, L"ReceiveTimeoutMs",    cfg.ReceiveTimeoutMs);
    ReadDwordValue(hKey, L"ReconnectBackoffMs",  cfg.ReconnectBackoffMs);
    ReadDwordValue(hKey, L"ReconnectBackoffMax", cfg.ReconnectBackoffMax);
    ReadDwordValue(hKey, L"QrTtlSeconds",         cfg.QrTtlSeconds);
    ReadDwordValue(hKey, L"RegenCooldownSeconds", cfg.RegenCooldownSeconds);
    ReadDwordValue(hKey, L"SignatureWaitSeconds", cfg.SignatureWaitSeconds);
    ReadDwordValue(hKey, L"IdleResetSeconds",     cfg.IdleResetSeconds);
    ReadDwordValue(hKey, L"GracePeriodSeconds",   cfg.GracePeriodSeconds);
    ReadDwordValue(hKey, L"QrBitmapPixels",       cfg.QrBitmapPixels);

    ReadBoolValue(hKey, L"EnableFallbackTile",     cfg.EnableFallbackTile);
    ReadBoolValue(hKey, L"Enabled",                cfg.Enabled);
    ReadBoolValue(hKey, L"EnforceGracePolicy",     cfg.EnforceGracePolicy);
    ReadBoolValue(hKey, L"BypassLocalAccounts",    cfg.BypassLocalAccounts);
    ReadBoolValue(hKey, L"AllowSelfSignedServer",  cfg.AllowSelfSignedServer);

    ::RegCloseKey(hKey);

    // Санитизация: защита от некорректной конфигурации.
    if (cfg.QrTtlSeconds < 10 || cfg.QrTtlSeconds > 600)             cfg.QrTtlSeconds = 60;
    if (cfg.RegenCooldownSeconds > 300)                              cfg.RegenCooldownSeconds = 30;
    if (cfg.SignatureWaitSeconds < 5 || cfg.SignatureWaitSeconds > 300) cfg.SignatureWaitSeconds = 30;
    if (cfg.IdleResetSeconds < 60 || cfg.IdleResetSeconds > 3600)    cfg.IdleResetSeconds = 300;
    if (cfg.QrBitmapPixels < 100 || cfg.QrBitmapPixels > 600)        cfg.QrBitmapPixels = 200;
    if (cfg.WsPath.empty() || cfg.WsPath[0] != L'/')                 cfg.WsPath = L"/ws/pc";

    if (cfg.AllowSelfSignedServer) {
        ECP_LOG_WARN(EVT_ERR_CONFIG,
            L"AllowSelfSignedServer=1 — проверка серверного сертификата ослаблена. "
            L"Недопустимо в продуктивной среде.");
    }
    return cfg;
}

std::mutex           g_cfgMutex;
std::unique_ptr<Config> g_cfg;

} // anonymous namespace

const Config& Config::Get()
{
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    if (!g_cfg) g_cfg = std::make_unique<Config>(LoadFromRegistry());
    return *g_cfg;
}

void Config::Reload()
{
    std::lock_guard<std::mutex> lock(g_cfgMutex);
    g_cfg = std::make_unique<Config>(LoadFromRegistry());
}

} // namespace ecp
