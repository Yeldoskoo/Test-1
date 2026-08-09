// QrEncoder.h — встроенный генератор QR-кода (ISO/IEC 18004).
// Режим: Byte (8-bit). Уровень коррекции: M. Версии 1..10 (макс. 213 байт полезной нагрузки).
// Зависимостей нет. Рендер в 32-bpp HBITMAP для тайла Credential Provider.
#pragma once
#include "Common.h"

namespace ecp { namespace qr {

class QrCode {
public:
    int  Size() const noexcept { return _size; }
    bool Module(int x, int y) const noexcept {
        if (x < 0 || y < 0 || x >= _size || y >= _size) return false;
        return _modules[static_cast<size_t>(y) * _size + x] != 0;
    }

    // Кодирует UTF-8 полезную нагрузку. Возвращает false, если данные не
    // помещаются в версию 10 уровня M (216 байт) или входные данные пусты.
    static bool Encode(const std::string& utf8Payload, QrCode& out);

private:
    friend class QrBuilder;
    int _size = 0;
    std::vector<uint8_t> _modules;
};

// Отрисовывает QR в 32-bpp DIB заданного размера (пиксели), с белым полем
// (quiet zone 4 модуля). Возвращает HBITMAP; вызывающий обязан DeleteObject.
// Возвращает nullptr при ошибке.
HBITMAP RenderToBitmap(const QrCode& code, int targetPixels);

// Простой плейсхолдер (сплошной фон + рамка) — используется, пока QR не готов.
HBITMAP RenderPlaceholder(int targetPixels, COLORREF background);

}} // namespace ecp::qr
