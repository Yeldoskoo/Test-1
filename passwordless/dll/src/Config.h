// Config.h — конфигурация из HKLM\SOFTWARE\EurasianBank\EnterpriseCredentialProvider
#pragma once
#include "Common.h"

namespace ecp {

struct Config {
    // --- Сеть ---
    std::wstring ServerHost          = L"auth.corp.local";
    INTERNET_PORT ServerPort         = 8443;
    std::wstring WsPath              = L"/ws/pc";
    std::wstring EnrollFallbackPath  = L"/api/v1/fallback/verify";
    DWORD        ConnectTimeoutMs    = 10000;
    DWORD        ReceiveTimeoutMs    = 30000;
    DWORD        ReconnectBackoffMs  = 3000;
    DWORD        ReconnectBackoffMax = 30000;

    // --- mTLS ---
    // Подстрока Subject/CN сертификата компьютера в LocalMachine\My.
    // Пусто -> берётся первый сертификат с Client Authentication EKU и приватным ключом.
    std::wstring ClientCertSubjectHint;
    std::wstring ClientCertThumbprint;   // приоритетнее hint, hex без пробелов
    bool         AllowSelfSignedServer   = false;  // ТОЛЬКО для лаборатории

    // --- Тайминги UI (сек) ---
    DWORD QrTtlSeconds          = 60;
    DWORD RegenCooldownSeconds  = 30;
    DWORD SignatureWaitSeconds  = 30;
    DWORD IdleResetSeconds      = 300;   // 5 минут
    DWORD GracePeriodSeconds    = 600;   // 10 минут

    // --- Поведение ---
    // Аварийный выключатель. Enabled=0 -> провайдер и фильтр немедленно
    // самоустраняются, вход идёт штатными средствами Windows.
    bool  Enabled               = true;
    bool  EnableFallbackTile    = true;
    bool  EnforceGracePolicy    = true;
    bool  BypassLocalAccounts   = true;
    DWORD QrBitmapPixels        = 200;

    static const Config& Get();     // читает реестр один раз (thread-safe)
    static void          Reload();  // принудительное перечитывание
};

} // namespace ecp
