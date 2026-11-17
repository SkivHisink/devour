#pragma once

#include <QImage>
#include <QString>

#include <optional>

namespace devour::app {

// Offline QR Model 2 image import. A single ordinary, flat QR symbol is required;
// unsupported encodings, ambiguous images, and corrupt payloads fail closed.
// The caller must also bound the compressed image before loading it into QImage.
[[nodiscard]] std::optional<QString> decodeKeyPoolQrImage(const QImage& image);

} // namespace devour::app
