#include "Util.h"
#include <cwctype>
#include <cstdlib>

#pragma comment(lib, "Rpcrt4.lib")
#pragma comment(lib, "Crypt32.lib")

namespace ecp {

HRESULT CoTaskStringCopy(PCWSTR src, PWSTR* dst) noexcept
{
    if (!dst) return E_POINTER;
    *dst = nullptr;
    if (!src) src = L"";

    size_t cch = 0;
    if (FAILED(::StringCchLengthW(src, STRSAFE_MAX_CCH, &cch))) return E_INVALIDARG;

    const size_t bytes = (cch + 1) * sizeof(WCHAR);
    PWSTR p = static_cast<PWSTR>(::CoTaskMemAlloc(bytes));
    if (!p) return E_OUTOFMEMORY;

    HRESULT hr = ::StringCbCopyW(p, bytes, src);
    if (FAILED(hr)) { ::CoTaskMemFree(p); return hr; }
    *dst = p;
    return S_OK;
}

static LONG g_dllRefs = 0;
void DllAddRef()  noexcept { ::InterlockedIncrement(&g_dllRefs); }
void DllRelease() noexcept { ::InterlockedDecrement(&g_dllRefs); }
LONG DllRefCount() noexcept { return ::InterlockedCompareExchange(&g_dllRefs, 0, 0); }

extern HINSTANCE g_hModule; // определён в Dll.cpp

std::wstring GetModulePathW() noexcept
{
    WCHAR buf[MAX_PATH] = {};
    DWORD n = ::GetModuleFileNameW(g_hModule, buf, ARRAYSIZE(buf));
    if (n == 0 || n >= ARRAYSIZE(buf)) return std::wstring();
    return std::wstring(buf, n);
}

namespace util {

// --------------------------------------------------------------------------
std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return std::wstring();
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

std::string WideToUtf8(const std::wstring& s)
{
    if (s.empty()) return std::string();
    int n = ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out(static_cast<size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring TrimW(const std::wstring& s)
{
    size_t b = 0, e = s.size();
    while (b < e && iswspace(s[b])) ++b;
    while (e > b && iswspace(s[e - 1])) --e;
    return s.substr(b, e - b);
}

bool IEqualsW(const std::wstring& a, const std::wstring& b)
{
    return ::CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()),
                                  b.c_str(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

bool IStartsWithW(const std::wstring& s, const std::wstring& prefix)
{
    if (s.size() < prefix.size()) return false;
    return ::CompareStringOrdinal(s.c_str(), static_cast<int>(prefix.size()),
                                  prefix.c_str(), static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL;
}

// --------------------------------------------------------------------------
std::string Base64Encode(const BYTE* data, size_t len)
{
    if (!data || len == 0) return std::string();
    DWORD cch = 0;
    if (!::CryptBinaryToStringA(data, static_cast<DWORD>(len),
                                CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &cch) || cch == 0)
        return std::string();

    std::string out(cch, '\0');
    if (!::CryptBinaryToStringA(data, static_cast<DWORD>(len),
                                CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &out[0], &cch))
        return std::string();
    out.resize(::strnlen(out.c_str(), out.size()));
    return out;
}

bool Base64Decode(const std::string& b64, std::vector<BYTE>& out)
{
    out.clear();
    if (b64.empty()) return false;
    DWORD cb = 0;
    if (!::CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                CRYPT_STRING_BASE64, nullptr, &cb, nullptr, nullptr) || cb == 0)
        return false;
    out.resize(cb);
    if (!::CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                                CRYPT_STRING_BASE64, out.data(), &cb, nullptr, nullptr)) {
        out.clear();
        return false;
    }
    out.resize(cb);
    return true;
}

// --------------------------------------------------------------------------
std::wstring NewGuidStringW()
{
    UUID uuid = {};
    if (::UuidCreate(&uuid) != RPC_S_OK) {
        if (::UuidCreateSequential(&uuid) != RPC_S_OK) return std::wstring();
    }
    RPC_WSTR str = nullptr;
    if (::UuidToStringW(&uuid, &str) != RPC_S_OK || !str) return std::wstring();
    std::wstring out(reinterpret_cast<PWSTR>(str));
    ::RpcStringFreeW(&str);
    return out;
}

std::wstring GetComputerNameW_()
{
    WCHAR buf[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD cch = ARRAYSIZE(buf);
    if (!::GetComputerNameW(buf, &cch)) return L"UNKNOWN-PC";
    return std::wstring(buf, cch);
}

uint64_t NowMonotonicMs() noexcept { return ::GetTickCount64(); }

uint64_t NowUnixSeconds() noexcept
{
    FILETIME ft = {};
    ::GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u; u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    return (u.QuadPart - 116444736000000000ULL) / 10000000ULL;
}

// --------------------------------------------------------------------------
// JSON
// --------------------------------------------------------------------------
namespace {

void SkipWs(const std::string& s, size_t& i)
{
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

bool ParseJsonString(const std::string& s, size_t& i, std::string& out)
{
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    out.clear();
    while (i < s.size()) {
        char c = s[i];
        if (c == '"') { ++i; return true; }
        if (c == '\\') {
            ++i;
            if (i >= s.size()) return false;
            char e = s[i++];
            switch (e) {
            case '"':  out.push_back('"');  break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u': {
                if (i + 4 > s.size()) return false;
                unsigned code = 0;
                for (int k = 0; k < 4; ++k) {
                    char h = s[i + k];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= static_cast<unsigned>(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned>(h - 'A' + 10);
                    else return false;
                }
                i += 4;
                wchar_t w = static_cast<wchar_t>(code);
                out += WideToUtf8(std::wstring(1, w));
                break;
            }
            default: return false;
            }
        } else {
            out.push_back(c);
            ++i;
        }
    }
    return false;
}

// Считывает произвольное значение и возвращает его сырой текст.
bool ParseJsonValueRaw(const std::string& s, size_t& i, std::string& raw, bool& wasString)
{
    SkipWs(s, i);
    if (i >= s.size()) return false;
    wasString = false;

    if (s[i] == '"') {
        wasString = true;
        return ParseJsonString(s, i, raw);
    }
    if (s[i] == '{' || s[i] == '[') {
        const char open = s[i];
        const char close = (open == '{') ? '}' : ']';
        int depth = 0;
        size_t start = i;
        bool inStr = false;
        while (i < s.size()) {
            char c = s[i];
            if (inStr) {
                if (c == '\\') { i += 2; continue; }
                if (c == '"') inStr = false;
            } else {
                if (c == '"') inStr = true;
                else if (c == open) ++depth;
                else if (c == close) { --depth; if (depth == 0) { ++i; raw = s.substr(start, i - start); return true; } }
            }
            ++i;
        }
        return false;
    }
    // литерал / число
    size_t start = i;
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') ++i;
    if (i == start) return false;
    raw = s.substr(start, i - start);
    return true;
}

} // anonymous namespace

bool JsonObject::Parse(const std::string& utf8, JsonObject& out)
{
    out.Clear();
    size_t i = 0;
    SkipWs(utf8, i);
    if (i >= utf8.size() || utf8[i] != '{') return false;
    ++i;
    SkipWs(utf8, i);
    if (i < utf8.size() && utf8[i] == '}') return true;

    while (i < utf8.size()) {
        SkipWs(utf8, i);
        std::string key;
        if (!ParseJsonString(utf8, i, key)) return false;
        SkipWs(utf8, i);
        if (i >= utf8.size() || utf8[i] != ':') return false;
        ++i;
        std::string raw;
        bool wasString = false;
        if (!ParseJsonValueRaw(utf8, i, raw, wasString)) return false;
        out._values[key] = raw;
        SkipWs(utf8, i);
        if (i >= utf8.size()) return false;
        if (utf8[i] == ',') { ++i; continue; }
        if (utf8[i] == '}') return true;
        return false;
    }
    return false;
}

bool JsonObject::Has(const std::string& key) const { return _values.find(key) != _values.end(); }

std::string JsonObject::GetString(const std::string& key, const std::string& def) const
{
    auto it = _values.find(key);
    return (it == _values.end()) ? def : it->second;
}

long long JsonObject::GetInt(const std::string& key, long long def) const
{
    auto it = _values.find(key);
    if (it == _values.end() || it->second.empty()) return def;
    char* end = nullptr;
    long long v = ::strtoll(it->second.c_str(), &end, 10);
    if (end == it->second.c_str()) return def;
    return v;
}

bool JsonObject::GetBool(const std::string& key, bool def) const
{
    auto it = _values.find(key);
    if (it == _values.end()) return def;
    if (it->second == "true")  return true;
    if (it->second == "false") return false;
    return def;
}

void JsonObject::Clear() { _values.clear(); }

std::string JsonEscape(const std::string& raw)
{
    std::string out;
    out.reserve(raw.size() + 8);
    for (unsigned char c : raw) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b";  break;
        case '\f': out += "\\f";  break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (c < 0x20) {
                char buf[8];
                ::sprintf_s(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    return out;
}

JsonBuilder& JsonBuilder::AddString(const std::string& key, const std::string& value)
{
    _parts.emplace_back(key, "\"" + JsonEscape(value) + "\"");
    return *this;
}

JsonBuilder& JsonBuilder::AddRaw(const std::string& key, const std::string& rawJson)
{
    _parts.emplace_back(key, rawJson);
    return *this;
}

JsonBuilder& JsonBuilder::AddInt(const std::string& key, long long value)
{
    _parts.emplace_back(key, std::to_string(value));
    return *this;
}

std::string JsonBuilder::Build() const
{
    std::string out = "{";
    for (size_t i = 0; i < _parts.size(); ++i) {
        if (i) out += ",";
        out += "\"" + JsonEscape(_parts[i].first) + "\":" + _parts[i].second;
    }
    out += "}";
    return out;
}

}} // namespace ecp::util
