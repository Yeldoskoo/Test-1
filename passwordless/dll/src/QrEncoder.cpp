#include "QrEncoder.h"
#include <array>

#pragma comment(lib, "Gdi32.lib")

namespace ecp { namespace qr {

namespace {

// --------------------------------------------------------------------------
// Таблицы для уровня коррекции M, версии 1..10 (индекс = версия).
// --------------------------------------------------------------------------
constexpr int kMinVersion = 1;
constexpr int kMaxVersion = 10;

// Общее число кодовых слов (данные + ECC) в символе.
constexpr int kTotalCodewords[kMaxVersion + 1] = {
    0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346
};
// Число ECC-слов на один блок (уровень M).
constexpr int kEccPerBlockM[kMaxVersion + 1] = {
    0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26
};
// Число блоков коррекции (уровень M).
constexpr int kNumBlocksM[kMaxVersion + 1] = {
    0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5
};
// Позиции центров выравнивающих шаблонов.
const std::vector<int> kAlignPos[kMaxVersion + 1] = {
    {},                 // 0
    {},                 // 1
    {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34},
    {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50}
};

inline int DataCodewords(int version)
{
    return kTotalCodewords[version] - kEccPerBlockM[version] * kNumBlocksM[version];
}

// --------------------------------------------------------------------------
// GF(256), примитивный полином 0x11D
// --------------------------------------------------------------------------
struct GaloisField {
    uint8_t exp[512];
    uint8_t log[256];
    GaloisField()
    {
        int x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 0x100) x ^= 0x11D;
        }
        for (int i = 255; i < 512; ++i) exp[i] = exp[i - 255];
        log[0] = 0;
    }
    uint8_t Mul(uint8_t a, uint8_t b) const
    {
        if (a == 0 || b == 0) return 0;
        return exp[static_cast<int>(log[a]) + static_cast<int>(log[b])];
    }
};

const GaloisField& GF()
{
    static GaloisField gf;
    return gf;
}

std::vector<uint8_t> RsGeneratorPoly(int degree)
{
    std::vector<uint8_t> g{ 1 };
    for (int i = 0; i < degree; ++i) {
        std::vector<uint8_t> ng(g.size() + 1, 0);
        for (size_t j = 0; j < g.size(); ++j) {
            ng[j]     ^= g[j];                                // * x
            ng[j + 1] ^= GF().Mul(g[j], GF().exp[i]);         // * alpha^i
        }
        g.swap(ng);
    }
    return g; // g[0] == 1, длина degree+1
}

std::vector<uint8_t> RsComputeEcc(const std::vector<uint8_t>& data, int eccLen)
{
    const std::vector<uint8_t> g = RsGeneratorPoly(eccLen);
    std::vector<uint8_t> rem(static_cast<size_t>(eccLen), 0);
    for (uint8_t b : data) {
        const uint8_t factor = static_cast<uint8_t>(b ^ rem[0]);
        rem.erase(rem.begin());
        rem.push_back(0);
        for (int j = 0; j < eccLen; ++j)
            rem[j] ^= GF().Mul(g[static_cast<size_t>(j) + 1], factor);
    }
    return rem;
}

// --------------------------------------------------------------------------
// Битовый буфер
// --------------------------------------------------------------------------
class BitBuffer {
public:
    void Append(uint32_t value, int numBits)
    {
        for (int i = numBits - 1; i >= 0; --i)
            _bits.push_back(static_cast<uint8_t>((value >> i) & 1));
    }
    size_t Size() const { return _bits.size(); }
    uint8_t At(size_t i) const { return _bits[i]; }
    void PadToByte() { while (_bits.size() % 8 != 0) _bits.push_back(0); }

    std::vector<uint8_t> ToBytes() const
    {
        std::vector<uint8_t> out(_bits.size() / 8, 0);
        for (size_t i = 0; i < _bits.size(); ++i)
            if (_bits[i]) out[i >> 3] |= static_cast<uint8_t>(0x80u >> (i & 7));
        return out;
    }
private:
    std::vector<uint8_t> _bits;
};

inline int GetBit(uint32_t x, int i) { return static_cast<int>((x >> i) & 1u); }

} // anonymous namespace

// ==========================================================================
// Построитель матрицы
// ==========================================================================
class QrBuilder {
public:
    explicit QrBuilder(int version)
        : _version(version), _size(version * 4 + 17),
          _modules(static_cast<size_t>(_size) * _size, 0),
          _isFunction(static_cast<size_t>(_size) * _size, 0) {}

    void DrawFunctionPatterns()
    {
        for (int i = 0; i < _size; ++i) {
            SetFunctionModule(6, i, i % 2 == 0);
            SetFunctionModule(i, 6, i % 2 == 0);
        }
        DrawFinder(3, 3);
        DrawFinder(_size - 4, 3);
        DrawFinder(3, _size - 4);

        const std::vector<int>& pos = kAlignPos[_version];
        const size_t n = pos.size();
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = 0; j < n; ++j) {
                if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0))
                    continue;
                DrawAlignment(pos[i], pos[j]);
            }
        }
        DrawFormatBits(0);       // резервируем область формата
        DrawVersionBits();
    }

    void DrawCodewords(const std::vector<uint8_t>& data)
    {
        size_t bitIndex = 0;
        const size_t totalBits = data.size() * 8;

        for (int right = _size - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;                       // столбец тайминга
            for (int vert = 0; vert < _size; ++vert) {
                for (int j = 0; j < 2; ++j) {
                    const int x = right - j;
                    const bool upward = ((right + 1) & 2) == 0;
                    const int y = upward ? (_size - 1 - vert) : vert;
                    if (_isFunction[Idx(x, y)]) continue;
                    if (bitIndex < totalBits) {
                        const uint8_t bit = (data[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
                        _modules[Idx(x, y)] = bit;
                        ++bitIndex;
                    } else {
                        _modules[Idx(x, y)] = 0;             // remainder bits
                    }
                }
            }
        }
    }

    int ChooseMaskAndFinalize()
    {
        int bestMask = 0;
        long bestPenalty = -1;
        for (int mask = 0; mask < 8; ++mask) {
            ApplyMask(mask);
            DrawFormatBits(mask);
            const long p = ComputePenalty();
            if (bestPenalty < 0 || p < bestPenalty) { bestPenalty = p; bestMask = mask; }
            ApplyMask(mask);   // XOR обратим — снимаем маску
        }
        ApplyMask(bestMask);
        DrawFormatBits(bestMask);
        return bestMask;
    }

    void MoveInto(QrCode& out)
    {
        out._size = _size;
        out._modules = _modules;
    }

private:
    size_t Idx(int x, int y) const { return static_cast<size_t>(y) * _size + x; }

    void SetFunctionModule(int x, int y, bool dark)
    {
        if (x < 0 || y < 0 || x >= _size || y >= _size) return;
        _modules[Idx(x, y)] = dark ? 1 : 0;
        _isFunction[Idx(x, y)] = 1;
    }

    void DrawFinder(int cx, int cy)
    {
        for (int dy = -4; dy <= 4; ++dy) {
            for (int dx = -4; dx <= 4; ++dx) {
                const int dist = (std::max)(std::abs(dx), std::abs(dy));
                const int x = cx + dx, y = cy + dy;
                if (x < 0 || y < 0 || x >= _size || y >= _size) continue;
                SetFunctionModule(x, y, dist != 2 && dist != 4);
            }
        }
    }

    void DrawAlignment(int cx, int cy)
    {
        for (int dy = -2; dy <= 2; ++dy)
            for (int dx = -2; dx <= 2; ++dx)
                SetFunctionModule(cx + dx, cy + dy,
                                  (std::max)(std::abs(dx), std::abs(dy)) != 1);
    }

    void DrawFormatBits(int mask)
    {
        // Уровень M -> биты формата 00.
        const uint32_t data = static_cast<uint32_t>((0 << 3) | mask);
        uint32_t rem = data;
        for (int i = 0; i < 10; ++i) rem = (rem << 1) ^ ((rem >> 9) * 0x537u);
        const uint32_t bits = ((data << 10) | (rem & 0x3FFu)) ^ 0x5412u;

        for (int i = 0; i <= 5; ++i) SetFunctionModule(8, i, GetBit(bits, i) != 0);
        SetFunctionModule(8, 7, GetBit(bits, 6) != 0);
        SetFunctionModule(8, 8, GetBit(bits, 7) != 0);
        SetFunctionModule(7, 8, GetBit(bits, 8) != 0);
        for (int i = 9; i < 15; ++i) SetFunctionModule(14 - i, 8, GetBit(bits, i) != 0);

        for (int i = 0; i < 8; ++i)  SetFunctionModule(_size - 1 - i, 8, GetBit(bits, i) != 0);
        for (int i = 8; i < 15; ++i) SetFunctionModule(8, _size - 15 + i, GetBit(bits, i) != 0);
        SetFunctionModule(8, _size - 8, true);   // всегда тёмный модуль
    }

    void DrawVersionBits()
    {
        if (_version < 7) return;
        uint32_t rem = static_cast<uint32_t>(_version);
        for (int i = 0; i < 12; ++i) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25u);
        const uint32_t bits = (static_cast<uint32_t>(_version) << 12) | (rem & 0xFFFu);

        for (int i = 0; i < 18; ++i) {
            const bool bit = GetBit(bits, i) != 0;
            const int a = _size - 11 + i % 3;
            const int b = i / 3;
            SetFunctionModule(a, b, bit);
            SetFunctionModule(b, a, bit);
        }
    }

    void ApplyMask(int mask)
    {
        for (int y = 0; y < _size; ++y) {
            for (int x = 0; x < _size; ++x) {
                if (_isFunction[Idx(x, y)]) continue;
                bool invert = false;
                switch (mask) {
                case 0: invert = ((x + y) % 2 == 0); break;
                case 1: invert = (y % 2 == 0); break;
                case 2: invert = (x % 3 == 0); break;
                case 3: invert = ((x + y) % 3 == 0); break;
                case 4: invert = ((y / 2 + x / 3) % 2 == 0); break;
                case 5: invert = ((x * y) % 2 + (x * y) % 3 == 0); break;
                case 6: invert = (((x * y) % 2 + (x * y) % 3) % 2 == 0); break;
                case 7: invert = (((x + y) % 2 + (x * y) % 3) % 2 == 0); break;
                default: break;
                }
                if (invert) _modules[Idx(x, y)] ^= 1;
            }
        }
    }

    long ComputePenalty() const
    {
        constexpr long N1 = 3, N2 = 3, N3 = 40, N4 = 10;
        long penalty = 0;

        // Правило 1: последовательности одинакового цвета в строках/столбцах.
        for (int y = 0; y < _size; ++y) {
            int runColor = _modules[Idx(0, y)], runLen = 1;
            for (int x = 1; x < _size; ++x) {
                const int c = _modules[Idx(x, y)];
                if (c == runColor) { ++runLen; }
                else { if (runLen >= 5) penalty += N1 + (runLen - 5); runColor = c; runLen = 1; }
            }
            if (runLen >= 5) penalty += N1 + (runLen - 5);
        }
        for (int x = 0; x < _size; ++x) {
            int runColor = _modules[Idx(x, 0)], runLen = 1;
            for (int y = 1; y < _size; ++y) {
                const int c = _modules[Idx(x, y)];
                if (c == runColor) { ++runLen; }
                else { if (runLen >= 5) penalty += N1 + (runLen - 5); runColor = c; runLen = 1; }
            }
            if (runLen >= 5) penalty += N1 + (runLen - 5);
        }

        // Правило 2: блоки 2x2 одного цвета.
        for (int y = 0; y + 1 < _size; ++y)
            for (int x = 0; x + 1 < _size; ++x) {
                const int c = _modules[Idx(x, y)];
                if (c == _modules[Idx(x + 1, y)] &&
                    c == _modules[Idx(x, y + 1)] &&
                    c == _modules[Idx(x + 1, y + 1)])
                    penalty += N2;
            }

        // Правило 3: шаблоны 1:1:3:1:1 с четырьмя светлыми модулями.
        static const int patA[11] = {1,0,1,1,1,0,1,0,0,0,0};
        static const int patB[11] = {0,0,0,0,1,0,1,1,1,0,1};
        for (int y = 0; y < _size; ++y)
            for (int x = 0; x + 11 <= _size; ++x) {
                bool mA = true, mB = true;
                for (int k = 0; k < 11; ++k) {
                    const int c = _modules[Idx(x + k, y)];
                    if (c != patA[k]) mA = false;
                    if (c != patB[k]) mB = false;
                }
                if (mA) penalty += N3;
                if (mB) penalty += N3;
            }
        for (int x = 0; x < _size; ++x)
            for (int y = 0; y + 11 <= _size; ++y) {
                bool mA = true, mB = true;
                for (int k = 0; k < 11; ++k) {
                    const int c = _modules[Idx(x, y + k)];
                    if (c != patA[k]) mA = false;
                    if (c != patB[k]) mB = false;
                }
                if (mA) penalty += N3;
                if (mB) penalty += N3;
            }

        // Правило 4: отклонение доли тёмных модулей от 50%.
        long dark = 0;
        for (uint8_t m : _modules) dark += m;
        const long total = static_cast<long>(_modules.size());
        const long percent = dark * 100 / total;
        const long dev = (std::abs(percent - 50) + 4) / 5;   // округление вверх
        penalty += dev * N4;

        return penalty;
    }

    int _version;
    int _size;
    std::vector<uint8_t> _modules;
    std::vector<uint8_t> _isFunction;
};

// ==========================================================================
bool QrCode::Encode(const std::string& payload, QrCode& out)
{
    if (payload.empty()) return false;

    const size_t len = payload.size();

    // 1. Подбор минимальной версии.
    int version = 0;
    for (int v = kMinVersion; v <= kMaxVersion; ++v) {
        const int cciBits = (v <= 9) ? 8 : 16;
        const size_t needBits = 4 + static_cast<size_t>(cciBits) + len * 8;
        if (needBits <= static_cast<size_t>(DataCodewords(v)) * 8) { version = v; break; }
    }
    if (version == 0) return false;   // не помещается в версию 10-M

    const int cciBits    = (version <= 9) ? 8 : 16;
    const int dataCw     = DataCodewords(version);
    const int numBlocks  = kNumBlocksM[version];
    const int eccPerBlk  = kEccPerBlockM[version];

    // 2. Битовый поток.
    BitBuffer bb;
    bb.Append(0x4, 4);                                        // режим Byte
    bb.Append(static_cast<uint32_t>(len), cciBits);
    for (unsigned char c : payload) bb.Append(c, 8);

    const size_t capacityBits = static_cast<size_t>(dataCw) * 8;
    const size_t terminator = (std::min)(static_cast<size_t>(4), capacityBits - bb.Size());
    bb.Append(0, static_cast<int>(terminator));
    bb.PadToByte();

    std::vector<uint8_t> dataBytes = bb.ToBytes();
    for (uint8_t pad = 0xEC; dataBytes.size() < static_cast<size_t>(dataCw); pad ^= (0xEC ^ 0x11))
        dataBytes.push_back(pad);

    // 3. Разбиение на блоки + Reed-Solomon.
    const int shortBlockLen = dataCw / numBlocks;
    const int numLongBlocks = dataCw % numBlocks;   // блоки с +1 словом данных

    std::vector<std::vector<uint8_t>> dataBlocks;
    std::vector<std::vector<uint8_t>> eccBlocks;
    dataBlocks.reserve(numBlocks);
    eccBlocks.reserve(numBlocks);

    size_t offset = 0;
    for (int i = 0; i < numBlocks; ++i) {
        const int thisLen = shortBlockLen + ((i >= numBlocks - numLongBlocks) ? 1 : 0);
        std::vector<uint8_t> blk(dataBytes.begin() + offset, dataBytes.begin() + offset + thisLen);
        offset += static_cast<size_t>(thisLen);
        eccBlocks.push_back(RsComputeEcc(blk, eccPerBlk));
        dataBlocks.push_back(std::move(blk));
    }

    // 4. Чередование.
    std::vector<uint8_t> finalCw;
    finalCw.reserve(static_cast<size_t>(kTotalCodewords[version]));
    const int maxDataLen = shortBlockLen + (numLongBlocks > 0 ? 1 : 0);
    for (int i = 0; i < maxDataLen; ++i)
        for (int b = 0; b < numBlocks; ++b)
            if (static_cast<size_t>(i) < dataBlocks[b].size())
                finalCw.push_back(dataBlocks[b][i]);
    for (int i = 0; i < eccPerBlk; ++i)
        for (int b = 0; b < numBlocks; ++b)
            finalCw.push_back(eccBlocks[b][i]);

    if (finalCw.size() != static_cast<size_t>(kTotalCodewords[version])) return false;

    // 5. Матрица.
    QrBuilder builder(version);
    builder.DrawFunctionPatterns();
    builder.DrawCodewords(finalCw);
    builder.ChooseMaskAndFinalize();
    builder.MoveInto(out);
    return out._size > 0;
}

// ==========================================================================
// Рендеринг
// ==========================================================================
namespace {

HBITMAP CreateDib32(int w, int h, DWORD** ppPixels)
{
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth       = w;
    bi.bmiHeader.biHeight      = -h;              // top-down
    bi.bmiHeader.biPlanes      = 1;
    bi.bmiHeader.biBitCount    = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP hbm = ::CreateDIBSection(nullptr, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!hbm || !bits) {
        if (hbm) ::DeleteObject(hbm);
        return nullptr;
    }
    *ppPixels = static_cast<DWORD*>(bits);
    return hbm;
}

} // anonymous namespace

HBITMAP RenderToBitmap(const QrCode& code, int targetPixels)
{
    if (code.Size() <= 0 || targetPixels < 32) return nullptr;

    constexpr int kQuietZone = 4;
    const int modules = code.Size() + kQuietZone * 2;
    const int scale = (std::max)(1, targetPixels / modules);
    const int side = modules * scale;

    DWORD* px = nullptr;
    HBITMAP hbm = CreateDib32(side, side, &px);
    if (!hbm) return nullptr;

    constexpr DWORD kWhite = 0x00FFFFFF;
    constexpr DWORD kBlack = 0x00000000;

    for (int y = 0; y < side; ++y) {
        const int my = y / scale - kQuietZone;
        for (int x = 0; x < side; ++x) {
            const int mx = x / scale - kQuietZone;
            const bool dark = code.Module(mx, my);
            px[static_cast<size_t>(y) * side + x] = dark ? kBlack : kWhite;
        }
    }
    return hbm;
}

HBITMAP RenderPlaceholder(int targetPixels, COLORREF background)
{
    const int side = (targetPixels < 32) ? 128 : targetPixels;
    DWORD* px = nullptr;
    HBITMAP hbm = CreateDib32(side, side, &px);
    if (!hbm) return nullptr;

    const DWORD fill = static_cast<DWORD>(
        (GetRValue(background) << 16) | (GetGValue(background) << 8) | GetBValue(background));
    const DWORD border = 0x00808080;

    for (int y = 0; y < side; ++y)
        for (int x = 0; x < side; ++x) {
            const bool isBorder = (x < 2 || y < 2 || x >= side - 2 || y >= side - 2);
            px[static_cast<size_t>(y) * side + x] = isBorder ? border : fill;
        }
    return hbm;
}

}} // namespace ecp::qr
