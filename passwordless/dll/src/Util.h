// Util.h — строки, Base64, минимальный JSON, время.
#pragma once
#include "Common.h"
#include <map>

namespace ecp { namespace util {

// ------------------------- Строки -------------------------
std::wstring Utf8ToWide(const std::string& s);
std::string  WideToUtf8(const std::wstring& s);
std::wstring TrimW(const std::wstring& s);
bool         IEqualsW(const std::wstring& a, const std::wstring& b);
bool         IStartsWithW(const std::wstring& s, const std::wstring& prefix);

// ------------------------- Base64 -------------------------
std::string  Base64Encode(const BYTE* data, size_t len);
bool         Base64Decode(const std::string& b64, std::vector<BYTE>& out);

// ------------------------- UUID ---------------------------
std::wstring NewGuidStringW();          // "550e8400-e29b-41d4-a716-446655440000"

// ------------------------- Хост ---------------------------
std::wstring GetComputerNameW_();

// ------------------------- Время --------------------------
uint64_t     NowMonotonicMs() noexcept;  // GetTickCount64
uint64_t     NowUnixSeconds() noexcept;

// ------------------------- JSON ---------------------------
// Плоский парсер: разбирает корневой объект и отдаёт скалярные значения
// верхнего уровня в виде строк. Вложенные объекты/массивы сохраняются
// как сырой текст (это всё, что требуется протоколу).
class JsonObject {
public:
    static bool Parse(const std::string& utf8, JsonObject& out);

    bool Has(const std::string& key) const;
    std::string GetString(const std::string& key, const std::string& def = "") const;
    long long   GetInt(const std::string& key, long long def = 0) const;
    bool        GetBool(const std::string& key, bool def = false) const;
    void        Clear();

private:
    std::map<std::string, std::string> _values;
};

// Сериализация: экранирует спецсимволы для строкового значения JSON.
std::string JsonEscape(const std::string& raw);

// Сборка плоского объекта {"k":"v",...}
class JsonBuilder {
public:
    JsonBuilder& AddString(const std::string& key, const std::string& value);
    JsonBuilder& AddRaw(const std::string& key, const std::string& rawJson);
    JsonBuilder& AddInt(const std::string& key, long long value);
    std::string  Build() const;
private:
    std::vector<std::pair<std::string, std::string>> _parts; // key -> raw json value
};

}} // namespace ecp::util
