// CngManager.h — RSA-2048 сессионная пара в RAM (CNG), RSA-OAEP(SHA-256)
// расшифрование, импорт короткоживущего PFX и последующая зачистка.
#pragma once
#include "Common.h"

namespace ecp {

// ---------------------------------------------------------------------------
// Сессионная эфемерная пара ключей ПК.
// Приватный ключ существует только в памяти процесса winlogon и уничтожается
// в деструкторе / в Destroy() c явным SecureZeroMemory для всех буферов.
// ---------------------------------------------------------------------------
class SessionKeyPair {
public:
    SessionKeyPair() = default;
    ~SessionKeyPair();
    SessionKeyPair(const SessionKeyPair&) = delete;
    SessionKeyPair& operator=(const SessionKeyPair&) = delete;

    // Генерирует RSA-2048. Идемпотентно: повторный вызов пересоздаёт ключ.
    HRESULT Generate();

    // Уничтожает ключ и все буферы.
    void Destroy() noexcept;

    bool IsValid() const noexcept;

    // Публичный ключ в формате X.509 SubjectPublicKeyInfo (DER).
    // Именно его ожидает Go-сервер (crypto/x509.ParsePKIXPublicKey).
    HRESULT ExportPublicKeySpki(std::vector<BYTE>& der) const;

    // RSA-OAEP(SHA-256) расшифрование. Входной буфер — 256 байт для RSA-2048.
    HRESULT DecryptOaep(const std::vector<BYTE>& cipher, std::vector<BYTE>& plain) const;

private:
    mutable std::mutex _mtx;
    BCRYPT_ALG_HANDLE  _hAlg = nullptr;
    BCRYPT_KEY_HANDLE  _hKey = nullptr;
};

// ---------------------------------------------------------------------------
// Работа с короткоживущим сертификатом пользователя (PFX от Go-сервера).
// ---------------------------------------------------------------------------
struct EphemeralCertContext {
    std::wstring ContainerName;   // имя ключевого контейнера KSP
    std::wstring ProviderName;    // MS_KEY_STORAGE_PROVIDER
    std::wstring Thumbprint;      // SHA-1 hex, для последующего удаления
    DWORD        KeySpec = AT_KEYEXCHANGE;
    bool         Valid = false;
};

class CertManager {
public:
    // Импортирует PFX в LocalMachine\My с машинным ключевым набором.
    // pfxPassword затирается вызывающей стороной после вызова.
    static HRESULT ImportEphemeralPfx(const std::vector<BYTE>& pfxBlob,
                                      const std::wstring& pfxPassword,
                                      EphemeralCertContext& out);

    // Удаляет сертификат из LocalMachine\My и уничтожает ключевой контейнер.
    static HRESULT DestroyEphemeralCert(const EphemeralCertContext& ctx) noexcept;

    // Находит машинный сертификат для mTLS в LocalMachine\My.
    // Приоритет: thumbprint -> subjectHint -> первый с Client Auth EKU + приватным ключом.
    // Возвращает PCCERT_CONTEXT, который необходимо освободить CertFreeCertificateContext.
    static PCCERT_CONTEXT FindMachineClientCert(const std::wstring& thumbprintHex,
                                                const std::wstring& subjectHint);
};

// Утилита: криптографически стойкие случайные байты.
HRESULT GenerateRandomBytes(std::vector<BYTE>& out, size_t count);

} // namespace ecp
