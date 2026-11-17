#include "app/KeyPoolQrDecoder.h"

#include <QByteArray>
#include <QStringDecoder>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <utility>
#include <vector>

namespace devour::app {
namespace {

constexpr int maximumImageSide = 4096;
constexpr qint64 maximumImagePixels = 16 * 1024 * 1024;
constexpr int maximumPayloadBytes = 4096;
constexpr int maximumFinders = 96;

// QR input can contain a complete private WireGuard configuration. Keep each
// plaintext buffer uniquely owned, then erase it on every success/error path.
// Moving a result to its caller leaves the guarded source empty; copying a Qt
// buffer here would make wiping detach it and leave the shared original alive.
template <typename Buffer>
void wipe(Buffer& buffer) noexcept
{
    if (buffer.size() == 0) { return; }
    volatile std::uint8_t* cursor = reinterpret_cast<std::uint8_t*>(buffer.data());
    const auto bytes = static_cast<std::size_t>(buffer.size()) * sizeof(*buffer.data());
    for (std::size_t index = 0; index < bytes; ++index) { cursor[index] = 0; }
}

template <typename Buffer>
struct BufferWiper {
    Buffer& buffer;
    ~BufferWiper() { wipe(buffer); }
};

template <typename Buffer>
struct OptionalBufferWiper {
    std::optional<Buffer>& buffer;
    ~OptionalBufferWiper() { if (buffer) { wipe(*buffer); } }
};

struct BlockWiper {
    std::vector<std::vector<std::uint8_t>>& blocks;
    ~BlockWiper() { for (auto& block : blocks) { wipe(block); } }
};

struct Level {
    int blocks;
    int checkBytes;
};

struct Version {
    int alignmentStart;
    int alignmentStride;
    int codeBytes;
    unsigned pattern;
    std::array<Level, 4> levels; // L, M, Q, H.
};

// QR metadata transcribed from the already vendored rsc.io/qr/coding/qr.go.
// Copyright (c) 2009 The Go Authors. All rights reserved.
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
// * Redistributions of source code must retain the above copyright notice,
//   this list of conditions and the following disclaimer.
// * Redistributions in binary form must reproduce the above copyright notice,
//   this list of conditions and the following disclaimer in the documentation
//   and/or other materials provided with the distribution.
// * Neither the name of Google Inc. nor the names of its contributors may be
//   used to endorse or promote products derived from this software without
//   specific prior written permission.
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.
constexpr std::array<Version, 41> versions{{
    {},
    {100, 100, 26, 0x0, {{{1, 7}, {1, 10}, {1, 13}, {1, 17}}}},
    {16, 100, 44, 0x0, {{{1, 10}, {1, 16}, {1, 22}, {1, 28}}}},
    {20, 100, 70, 0x0, {{{1, 15}, {1, 26}, {2, 18}, {2, 22}}}},
    {24, 100, 100, 0x0, {{{1, 20}, {2, 18}, {2, 26}, {4, 16}}}},
    {28, 100, 134, 0x0, {{{1, 26}, {2, 24}, {4, 18}, {4, 22}}}},
    {32, 100, 172, 0x0, {{{2, 18}, {4, 16}, {4, 24}, {4, 28}}}},
    {20, 16, 196, 0x7c94, {{{2, 20}, {4, 18}, {6, 18}, {5, 26}}}},
    {22, 18, 242, 0x85bc, {{{2, 24}, {4, 22}, {6, 22}, {6, 26}}}},
    {24, 20, 292, 0x9a99, {{{2, 30}, {5, 22}, {8, 20}, {8, 24}}}},
    {26, 22, 346, 0xa4d3, {{{4, 18}, {5, 26}, {8, 24}, {8, 28}}}},
    {28, 24, 404, 0xbbf6, {{{4, 20}, {5, 30}, {8, 28}, {11, 24}}}},
    {30, 26, 466, 0xc762, {{{4, 24}, {8, 22}, {10, 26}, {11, 28}}}},
    {32, 28, 532, 0xd847, {{{4, 26}, {9, 22}, {12, 24}, {16, 22}}}},
    {24, 20, 581, 0xe60d, {{{4, 30}, {9, 24}, {16, 20}, {16, 24}}}},
    {24, 22, 655, 0xf928, {{{6, 22}, {10, 24}, {12, 30}, {18, 24}}}},
    {24, 24, 733, 0x10b78, {{{6, 24}, {10, 28}, {17, 24}, {16, 30}}}},
    {28, 24, 815, 0x1145d, {{{6, 28}, {11, 28}, {16, 28}, {19, 28}}}},
    {28, 26, 901, 0x12a17, {{{6, 30}, {13, 26}, {18, 28}, {21, 28}}}},
    {28, 28, 991, 0x13532, {{{7, 28}, {14, 26}, {21, 26}, {25, 26}}}},
    {32, 28, 1085, 0x149a6, {{{8, 28}, {16, 26}, {20, 30}, {25, 28}}}},
    {26, 22, 1156, 0x15683, {{{8, 28}, {17, 26}, {23, 28}, {25, 30}}}},
    {24, 24, 1258, 0x168c9, {{{9, 28}, {17, 28}, {23, 30}, {34, 24}}}},
    {28, 24, 1364, 0x177ec, {{{9, 30}, {18, 28}, {25, 30}, {30, 30}}}},
    {26, 26, 1474, 0x18ec4, {{{10, 30}, {20, 28}, {27, 30}, {32, 30}}}},
    {30, 26, 1588, 0x191e1, {{{12, 26}, {21, 28}, {29, 30}, {35, 30}}}},
    {28, 28, 1706, 0x1afab, {{{12, 28}, {23, 28}, {34, 28}, {37, 30}}}},
    {32, 28, 1828, 0x1b08e, {{{12, 30}, {25, 28}, {34, 30}, {40, 30}}}},
    {24, 24, 1921, 0x1cc1a, {{{13, 30}, {26, 28}, {35, 30}, {42, 30}}}},
    {28, 24, 2051, 0x1d33f, {{{14, 30}, {28, 28}, {38, 30}, {45, 30}}}},
    {24, 26, 2185, 0x1ed75, {{{15, 30}, {29, 28}, {40, 30}, {48, 30}}}},
    {28, 26, 2323, 0x1f250, {{{16, 30}, {31, 28}, {43, 30}, {51, 30}}}},
    {32, 26, 2465, 0x209d5, {{{17, 30}, {33, 28}, {45, 30}, {54, 30}}}},
    {28, 28, 2611, 0x216f0, {{{18, 30}, {35, 28}, {48, 30}, {57, 30}}}},
    {32, 28, 2761, 0x228ba, {{{19, 30}, {37, 28}, {51, 30}, {60, 30}}}},
    {28, 24, 2876, 0x2379f, {{{19, 30}, {38, 28}, {53, 30}, {63, 30}}}},
    {22, 26, 3034, 0x24b0b, {{{20, 30}, {40, 28}, {56, 30}, {66, 30}}}},
    {26, 26, 3196, 0x2542e, {{{21, 30}, {43, 28}, {59, 30}, {70, 30}}}},
    {30, 26, 3362, 0x26a64, {{{22, 30}, {45, 28}, {62, 30}, {74, 30}}}},
    {24, 28, 3532, 0x27541, {{{24, 30}, {47, 28}, {65, 30}, {77, 30}}}},
    {28, 28, 3706, 0x28c69, {{{25, 30}, {49, 28}, {68, 30}, {81, 30}}}},
}};

struct Point {
    double x{};
    double y{};
};

Point operator+(Point a, Point b) { return {a.x + b.x, a.y + b.y}; }
Point operator-(Point a, Point b) { return {a.x - b.x, a.y - b.y}; }
Point operator*(Point a, double scale) { return {a.x * scale, a.y * scale}; }
double dot(Point a, Point b) { return a.x * b.x + a.y * b.y; }
double length(Point a) { return std::sqrt(dot(a, a)); }

struct Raster {
    int width{};
    int height{};
    std::vector<std::uint8_t> pixels;

    bool black(int x, int y) const
    {
        return x >= 0 && x < width && y >= 0 && y < height
            && pixels[static_cast<std::size_t>(y) * width + x] != 0;
    }
};

std::optional<Raster> binarize(const QImage& source)
{
    if (source.isNull() || source.width() > maximumImageSide
        || source.height() > maximumImageSide
        || static_cast<qint64>(source.width()) * source.height() > maximumImagePixels
        || source.width() < 21 || source.height() < 21) {
        return std::nullopt;
    }
    const auto image = source.convertToFormat(QImage::Format_ARGB32);
    if (image.isNull()) {
        return std::nullopt;
    }
    Raster result{image.width(), image.height(), {}};
    result.pixels.resize(static_cast<std::size_t>(image.width()) * image.height());
    std::array<std::uint64_t, 256> histogram{};
    std::uint64_t sum = 0;
    for (int y = 0; y < image.height(); ++y) {
        const auto* row = reinterpret_cast<const QRgb*>(image.constScanLine(y));
        for (int x = 0; x < image.width(); ++x) {
            // Transparent areas are white, as in a displayed PNG.
            const int value = (qGray(row[x]) * qAlpha(row[x])
                + 255 * (255 - qAlpha(row[x])) + 127) / 255;
            result.pixels[static_cast<std::size_t>(y) * image.width() + x]
                = static_cast<std::uint8_t>(value);
            ++histogram[value];
            sum += value;
        }
    }
    const auto total = static_cast<std::uint64_t>(result.pixels.size());
    std::uint64_t lowCount = 0;
    std::uint64_t lowSum = 0;
    long double bestScore = -1;
    int threshold = -1;
    for (int i = 0; i < 255; ++i) {
        lowCount += histogram[i];
        lowSum += histogram[i] * i;
        if (!lowCount || lowCount == total) {
            continue;
        }
        const long double delta = static_cast<long double>(lowSum) / lowCount
            - static_cast<long double>(sum - lowSum) / (total - lowCount);
        const auto score = delta * delta * lowCount * (total - lowCount);
        if (score > bestScore) {
            bestScore = score;
            threshold = i;
        }
    }
    if (threshold < 0) {
        return std::nullopt;
    }
    for (auto& pixel : result.pixels) {
        pixel = pixel <= threshold ? 1 : 0;
    }
    return result;
}

bool finderRatio(const std::array<int, 5>& runs)
{
    const double unit = (runs[0] + runs[1] + runs[2] + runs[3] + runs[4]) / 7.0;
    if (unit < 0.85) {
        return false;
    }
    for (int i = 0; i < 5; ++i) {
        const double expected = i == 2 ? 3 * unit : unit;
        if (runs[i] == 0 || std::abs(runs[i] - expected) > unit * (i == 2 ? 1.0 : 0.7)) {
            return false;
        }
    }
    return true;
}

struct Cross {
    double center;
    double module;
};

std::optional<Cross> crossCheck(const Raster& raster, int x, int y, bool vertical, double module)
{
    const int coordinate = vertical ? y : x;
    const int limit = vertical ? raster.height : raster.width;
    const auto black = [&](int p) { return vertical ? raster.black(x, p) : raster.black(p, y); };
    if (!black(coordinate)) {
        return std::nullopt;
    }
    std::array<int, 5> runs{};
    const int maximumRun = static_cast<int>(std::ceil(module * 6));
    int low = coordinate;
    while (low >= 0 && black(low) && runs[2] <= maximumRun) { --low; ++runs[2]; }
    const int middleLow = low;
    while (low >= 0 && !black(low) && runs[1] <= maximumRun) { --low; ++runs[1]; }
    while (low >= 0 && black(low) && runs[0] <= maximumRun) { --low; ++runs[0]; }
    int high = coordinate + 1;
    while (high < limit && black(high) && runs[2] <= maximumRun) { ++high; ++runs[2]; }
    const int middleHigh = high;
    while (high < limit && !black(high) && runs[3] <= maximumRun) { ++high; ++runs[3]; }
    while (high < limit && black(high) && runs[4] <= maximumRun) { ++high; ++runs[4]; }
    if (!finderRatio(runs)) {
        return std::nullopt;
    }
    const double measured = (runs[0] + runs[1] + runs[2] + runs[3] + runs[4]) / 7.0;
    if (measured < module * 0.5 || measured > module * 2) {
        return std::nullopt;
    }
    return Cross{(middleLow + 1 + middleHigh) / 2.0, measured};
}

struct Finder {
    Point center;
    double module;
    int hits;
};

std::optional<std::vector<Finder>> findFinders(const Raster& raster)
{
    std::vector<Finder> finders;
    for (int y = 0; y < raster.height; ++y) {
        std::array<int, 5> runs{};
        int runCount = 0;
        bool color = false;
        int start = 0;
        for (int x = 0; x <= raster.width; ++x) {
            const bool next = x < raster.width && raster.black(x, y);
            if (x < raster.width && next == color) {
                continue;
            }
            const int size = x - start;
            start = x;
            if (runCount < 5) {
                runs[runCount++] = size;
            } else {
                std::move(runs.begin() + 1, runs.end(), runs.begin());
                runs[4] = size;
            }
            if (color && runCount == 5 && finderRatio(runs)) {
                const double module = (runs[0] + runs[1] + runs[2] + runs[3] + runs[4]) / 7.0;
                const double centerX = x - runs[4] - runs[3] - runs[2] / 2.0;
                const auto vertical = crossCheck(raster, static_cast<int>(centerX), y, true, module);
                if (vertical) {
                    const auto horizontal = crossCheck(raster, static_cast<int>(centerX),
                        static_cast<int>(vertical->center), false, vertical->module);
                    if (horizontal) {
                        const Point center{horizontal->center, vertical->center};
                        const double measured = (horizontal->module + vertical->module) / 2;
                        auto match = std::find_if(finders.begin(), finders.end(), [&](const Finder& item) {
                            return length(item.center - center) < std::max(item.module, measured) * 1.5
                                && measured < item.module * 2 && measured > item.module * 0.5;
                        });
                        if (match != finders.end()) {
                            match->center = (match->center * match->hits + center) * (1.0 / (match->hits + 1));
                            match->module = (match->module * match->hits + measured) / (match->hits + 1);
                            ++match->hits;
                        } else {
                            if (finders.size() >= maximumFinders) {
                                return std::nullopt;
                            }
                            finders.push_back({center, measured, 1});
                        }
                    }
                }
            }
            color = next;
        }
    }
    std::erase_if(finders, [](const Finder& finder) { return finder.hits < 2; });
    return finders;
}

struct Grid {
    int size;
    std::vector<std::uint8_t> pixels;
    bool black(int x, int y) const { return pixels[static_cast<std::size_t>(y) * size + x] != 0; }
};

std::optional<Grid> sample(const Raster& raster, Point origin, Point across, Point down, int size)
{
    Grid grid{size, std::vector<std::uint8_t>(static_cast<std::size_t>(size) * size)};
    across = across * (1.0 / (size - 7));
    down = down * (1.0 / (size - 7));
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            const Point position = origin + across * (x - 3) + down * (y - 3);
            if (position.x < 0 || position.y < 0 || position.x >= raster.width || position.y >= raster.height) {
                return std::nullopt;
            }
            grid.pixels[static_cast<std::size_t>(y) * size + x]
                = raster.black(static_cast<int>(position.x), static_cast<int>(position.y));
        }
    }
    // Validate all three finders and the independent timing lines before parsing.
    for (const Point corner : {Point{0, 0}, Point{static_cast<double>(size - 7), 0},
             Point{0, static_cast<double>(size - 7)}}) {
        int errors = 0;
        for (int y = 0; y < 7; ++y) {
            for (int x = 0; x < 7; ++x) {
                const bool expected = x == 0 || y == 0 || x == 6 || y == 6
                    || (x >= 2 && x <= 4 && y >= 2 && y <= 4);
                errors += grid.black(static_cast<int>(corner.x) + x, static_cast<int>(corner.y) + y) != expected;
            }
        }
        if (errors > 3) { return std::nullopt; }
    }
    int timingErrors = 0;
    for (int i = 8; i < size - 8; ++i) {
        timingErrors += grid.black(6, i) != (i % 2 == 0);
        timingErrors += grid.black(i, 6) != (i % 2 == 0);
    }
    if (timingErrors > (size - 16) / 4 || !grid.black(8, size - 8)) {
        return std::nullopt;
    }
    return grid;
}

unsigned formatPattern(unsigned data)
{
    unsigned remainder = data << 10;
    for (int i = 14; i >= 10; --i) {
        if ((remainder >> i) & 1U) { remainder ^= 0x537U << (i - 10); }
    }
    return ((data << 10) | remainder) ^ 0x5412U;
}

std::optional<int> closestFormat(unsigned bits)
{
    int result = -1;
    int distance = 4;
    for (unsigned value = 0; value < 32; ++value) {
        const int candidateDistance = std::popcount(bits ^ formatPattern(value));
        if (candidateDistance < distance) {
            distance = candidateDistance;
            result = static_cast<int>(value);
        } else if (candidateDistance == distance) {
            result = -1;
        }
    }
    return result < 0 ? std::nullopt : std::optional<int>(result);
}

std::optional<int> readFormat(const Grid& grid)
{
    unsigned first = 0;
    unsigned second = 0;
    for (int i = 0; i < 15; ++i) {
        const int x = i < 8 ? 8 : (i == 8 ? 7 : 14 - i);
        const int y = i < 6 ? i : (i < 8 ? i + 1 : 8);
        first |= static_cast<unsigned>(grid.black(x, y)) << i;
        second |= static_cast<unsigned>(i < 8 ? grid.black(grid.size - 1 - i, 8)
            : grid.black(8, grid.size - 15 + i)) << i;
    }
    const auto a = closestFormat(first);
    const auto b = closestFormat(second);
    if (!a && !b) { return std::nullopt; }
    if (a && b && a != b) { return std::nullopt; }
    return a ? a : b;
}

bool verifyVersion(const Grid& grid, int version)
{
    if (version < 7) { return true; }
    unsigned a = 0;
    unsigned b = 0;
    for (int x = 0; x < 6; ++x) {
        for (int y = 0; y < 3; ++y) {
            const int bit = 3 * x + y;
            a |= static_cast<unsigned>(grid.black(x, grid.size - 11 + y)) << bit;
            b |= static_cast<unsigned>(grid.black(grid.size - 11 + y, x)) << bit;
        }
    }
    return std::popcount(a ^ versions[version].pattern) <= 3
        || std::popcount(b ^ versions[version].pattern) <= 3;
}

bool maskBit(int mask, int x, int y)
{
    switch (mask) {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (y / 2 + x / 3) % 2 == 0;
    case 5: return x * y % 2 + x * y % 3 == 0;
    case 6: return (x * y % 2 + x * y % 3) % 2 == 0;
    default: return (x * y % 3 + (x + y) % 2) % 2 == 0;
    }
}

std::vector<std::uint8_t> codewords(const Grid& grid, int version, int mask)
{
    const int size = grid.size;
    std::vector<bool> reserved(static_cast<std::size_t>(size) * size);
    const auto reserve = [&](int x, int y, int width, int height) {
        for (int row = y; row < y + height; ++row) {
            for (int column = x; column < x + width; ++column) {
                reserved[static_cast<std::size_t>(row) * size + column] = true;
            }
        }
    };
    reserve(0, 0, 9, 9);
    reserve(size - 8, 0, 8, 9);
    reserve(0, size - 8, 9, 8);
    reserve(6, 0, 1, size);
    reserve(0, 6, size, 1);
    const auto& metadata = versions[version];
    for (int x = 4; x + 5 < size; x = x == 4 ? metadata.alignmentStart : x + metadata.alignmentStride) {
        for (int y = 4; y + 5 < size; y = y == 4 ? metadata.alignmentStart : y + metadata.alignmentStride) {
            if ((x < 7 && y < 7) || (x < 7 && y + 5 >= size - 7)
                || (x + 5 >= size - 7 && y < 7)) { continue; }
            reserve(x, y, 5, 5);
        }
    }
    if (version >= 7) {
        reserve(size - 11, 0, 3, 6);
        reserve(0, size - 11, 6, 3);
    }
    std::vector<std::uint8_t> bytes;
    BufferWiper wipeBytes{bytes};
    bytes.reserve(static_cast<std::size_t>(metadata.codeBytes));
    unsigned current = 0;
    int bits = 0;
    bool upward = true;
    for (int right = size - 1; right > 0; right -= 2) {
        if (right == 6) { --right; }
        for (int row = 0; row < size; ++row) {
            const int y = upward ? size - 1 - row : row;
            for (int dx = 0; dx < 2; ++dx) {
                const int x = right - dx;
                if (reserved[static_cast<std::size_t>(y) * size + x]) { continue; }
                current = (current << 1) | (grid.black(x, y) != maskBit(mask, x, y));
                if (++bits == 8) {
                    bytes.push_back(static_cast<std::uint8_t>(current));
                    current = 0;
                    bits = 0;
                }
            }
        }
        upward = !upward;
    }
    if (bytes.size() != static_cast<std::size_t>(metadata.codeBytes)) { return {}; }
    return std::vector<std::uint8_t>{std::move(bytes)};
}

struct Field {
    std::array<int, 512> exponent{};
    std::array<int, 256> logarithm{};

    Field()
    {
        int value = 1;
        for (int i = 0; i < 255; ++i) {
            exponent[i] = value;
            logarithm[value] = i;
            value <<= 1;
            if (value & 0x100) { value ^= 0x11d; }
        }
        for (int i = 255; i < 512; ++i) { exponent[i] = exponent[i - 255]; }
    }
    int multiply(int a, int b) const { return !a || !b ? 0 : exponent[logarithm[a] + logarithm[b]]; }
    int divide(int a, int b) const { return !a ? 0 : exponent[logarithm[a] + 255 - logarithm[b]]; }
};

bool correctBlock(std::vector<std::uint8_t>& block, int checkBytes)
{
    static const Field field;
    const auto syndromes = [&]() {
        std::vector<int> result(checkBytes);
        for (int i = 0; i < checkBytes; ++i) {
            for (const int value : block) {
                result[i] = field.multiply(result[i], field.exponent[i]) ^ value;
            }
        }
        return result;
    };
    const auto syndrome = syndromes();
    if (std::all_of(syndrome.begin(), syndrome.end(), [](int value) { return value == 0; })) { return true; }
    // Berlekamp-Massey produces the error locator, in ascending coefficient order.
    std::vector<int> locator(checkBytes + 1);
    std::vector<int> previous(checkBytes + 1);
    locator[0] = previous[0] = 1;
    int degree = 0;
    int distance = 1;
    int lastDiscrepancy = 1;
    for (int i = 0; i < checkBytes; ++i) {
        int discrepancy = syndrome[i];
        for (int j = 1; j <= degree; ++j) { discrepancy ^= field.multiply(locator[j], syndrome[i - j]); }
        if (discrepancy == 0) { ++distance; continue; }
        const auto saved = locator;
        const int scale = field.divide(discrepancy, lastDiscrepancy);
        for (int j = 0; j + distance <= checkBytes; ++j) {
            locator[j + distance] ^= field.multiply(scale, previous[j]);
        }
        if (2 * degree <= i) {
            degree = i + 1 - degree;
            previous = saved;
            lastDiscrepancy = discrepancy;
            distance = 1;
        } else { ++distance; }
    }
    if (degree <= 0 || 2 * degree > checkBytes) { return false; }
    std::vector<int> positions;
    for (int position = 0; position < static_cast<int>(block.size()); ++position) {
        const int power = static_cast<int>(block.size()) - 1 - position;
        const int point = field.exponent[(255 - power % 255) % 255];
        int value = 0;
        for (int i = degree; i >= 0; --i) { value = field.multiply(value, point) ^ locator[i]; }
        if (value == 0) { positions.push_back(position); }
    }
    if (static_cast<int>(positions.size()) != degree) { return false; }
    // Solve the syndrome equations for magnitudes. At most 15 unknowns.
    std::vector<std::vector<int>> equations(degree, std::vector<int>(degree + 1));
    for (int row = 0; row < degree; ++row) {
        for (int column = 0; column < degree; ++column) {
            const int power = static_cast<int>(block.size()) - 1 - positions[column];
            equations[row][column] = field.exponent[(row * power) % 255];
        }
        equations[row][degree] = syndrome[row];
    }
    for (int column = 0; column < degree; ++column) {
        int pivot = column;
        while (pivot < degree && equations[pivot][column] == 0) { ++pivot; }
        if (pivot == degree) { return false; }
        std::swap(equations[pivot], equations[column]);
        const int divisor = equations[column][column];
        for (int i = column; i <= degree; ++i) { equations[column][i] = field.divide(equations[column][i], divisor); }
        for (int row = 0; row < degree; ++row) {
            if (row == column) { continue; }
            const int scale = equations[row][column];
            for (int i = column; i <= degree; ++i) { equations[row][i] ^= field.multiply(scale, equations[column][i]); }
        }
    }
    for (int i = 0; i < degree; ++i) { block[positions[i]] ^= static_cast<std::uint8_t>(equations[i][degree]); }
    const auto corrected = syndromes();
    return std::all_of(corrected.begin(), corrected.end(), [](int value) { return value == 0; });
}

std::optional<QByteArray> payloadBytes(const Grid& grid, int version, int format)
{
    const int levelIndex = ((format >> 3) ^ 1);
    const auto& metadata = versions[version];
    const auto level = metadata.levels[levelIndex];
    auto input = codewords(grid, version, format & 7);
    BufferWiper wipeInput{input};
    if (input.empty()) { return std::nullopt; }
    const int totalData = metadata.codeBytes - level.blocks * level.checkBytes;
    const int shortData = totalData / level.blocks;
    const int longBlocks = totalData % level.blocks;
    std::vector<std::vector<std::uint8_t>> blocks(level.blocks);
    BlockWiper wipeBlocks{blocks};
    for (int i = 0; i < level.blocks; ++i) {
        blocks[i].resize(shortData + (i >= level.blocks - longBlocks ? 1 : 0) + level.checkBytes);
    }
    std::size_t offset = 0;
    for (int byte = 0; byte <= shortData; ++byte) {
        for (auto& block : blocks) {
            if (byte < static_cast<int>(block.size()) - level.checkBytes) { block[byte] = input[offset++]; }
        }
    }
    for (int byte = 0; byte < level.checkBytes; ++byte) {
        for (auto& block : blocks) { block[block.size() - level.checkBytes + byte] = input[offset++]; }
    }
    if (offset != input.size()) { return std::nullopt; }
    QByteArray result;
    BufferWiper wipeResult{result};
    result.reserve(totalData);
    for (auto& block : blocks) {
        if (!correctBlock(block, level.checkBytes)) { return std::nullopt; }
        result.append(reinterpret_cast<const char*>(block.data()), static_cast<qsizetype>(block.size() - level.checkBytes));
    }
    return std::optional<QByteArray>{std::move(result)};
}

class BitReader {
public:
    explicit BitReader(const QByteArray& data) : data_(data) {}
    std::optional<unsigned> read(int count)
    {
        if (count < 0 || count > 24 || count > remaining()) { return std::nullopt; }
        unsigned result = 0;
        for (int i = 0; i < count; ++i, ++offset_) {
            result = (result << 1) | ((static_cast<unsigned char>(data_[offset_ / 8]) >> (7 - offset_ % 8)) & 1);
        }
        return result;
    }
    int remaining() const { return static_cast<int>(data_.size()) * 8 - offset_; }
private:
    const QByteArray& data_;
    int offset_{};
};

std::optional<QString> parsePayload(const QByteArray& bytes, int version)
{
    BitReader reader(bytes);
    QByteArray result;
    BufferWiper wipeResult{result};
    result.reserve(maximumPayloadBytes);
    bool latin1 = false;
    while (reader.remaining() >= 4) {
        const auto mode = *reader.read(4);
        if (mode == 0) { break; }
        if (mode == 7) {
            const auto assignment = reader.read(8);
            // UTF-8 and ISO-8859-1 are sufficient for URI/config imports.
            // Other ECI and multi-symbol structured append are intentionally rejected.
            if (!assignment || (*assignment != 3 && *assignment != 26) || !result.isEmpty()) { return std::nullopt; }
            latin1 = *assignment == 3;
            continue;
        }
        const int sizeClass = version <= 9 ? 0 : (version <= 26 ? 1 : 2);
        int countBits = 0;
        if (mode == 1) { countBits = std::array{10, 12, 14}[sizeClass]; }
        else if (mode == 2) { countBits = std::array{9, 11, 13}[sizeClass]; }
        else if (mode == 4) { countBits = sizeClass == 0 ? 8 : 16; }
        else { return std::nullopt; }
        const auto count = reader.read(countBits);
        if (!count || *count > maximumPayloadBytes || result.size() + *count > maximumPayloadBytes) { return std::nullopt; }
        if (mode == 4) {
            for (unsigned i = 0; i < *count; ++i) {
                const auto value = reader.read(8);
                if (!value) { return std::nullopt; }
                result.append(static_cast<char>(*value));
            }
        } else if (mode == 2) {
            constexpr char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
            for (unsigned i = 0; i < *count; i += 2) {
                const bool pair = i + 1 < *count;
                const auto value = reader.read(pair ? 11 : 6);
                if (!value || *value >= (pair ? 45U * 45U : 45U)) { return std::nullopt; }
                if (pair) { result.append(alphabet[*value / 45]); }
                result.append(alphabet[*value % 45]);
            }
        } else {
            for (unsigned i = 0; i < *count; i += 3) {
                const int group = std::min(3U, *count - i);
                const auto value = reader.read(group == 3 ? 10 : (group == 2 ? 7 : 4));
                const unsigned bound = group == 3 ? 1000 : (group == 2 ? 100 : 10);
                if (!value || *value >= bound) { return std::nullopt; }
                // Avoid temporary QByteArrays containing pieces of a secret.
                unsigned divisor = group == 3 ? 100U : (group == 2 ? 10U : 1U);
                for (int digit = 0; digit < group; ++digit, divisor /= 10) {
                    result.append(static_cast<char>('0' + (*value / divisor) % 10));
                }
            }
        }
    }
    if (result.isEmpty()) { return std::nullopt; }
    QString text;
    BufferWiper wipeText{text};
    if (latin1) { text = QString::fromLatin1(result); }
    else {
        QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless);
        text = decoder(result);
        if (decoder.hasError()) { return std::nullopt; }
    }
    for (const auto character : text) {
        if ((character.unicode() < 0x20 && character != QLatin1Char('\n')
                && character != QLatin1Char('\r') && character != QLatin1Char('\t'))
            || character.unicode() == 0x7f) { return std::nullopt; }
    }
    return std::optional<QString>{std::move(text)};
}

} // namespace

std::optional<QString> decodeKeyPoolQrImage(const QImage& image)
{
    const auto raster = binarize(image);
    if (!raster) { return std::nullopt; }
    const auto finders = findFinders(*raster);
    if (!finders || finders->size() < 3) { return std::nullopt; }
    std::optional<QString> decoded;
    OptionalBufferWiper wipeDecoded{decoded};
    std::vector<std::array<int, 3>> recognizedSymbols;
    int attempts = 0;
    for (int a = 0; a < static_cast<int>(finders->size()); ++a) {
        for (int b = a + 1; b < static_cast<int>(finders->size()); ++b) {
            for (int c = b + 1; c < static_cast<int>(finders->size()); ++c) {
                const std::array<int, 3> indices{a, b, c};
                for (int corner = 0; corner < 3; ++corner) {
                    const auto& origin = (*finders)[indices[corner]];
                    const double otherModule = (*finders)[indices[(corner + 1) % 3]].module;
                    const double thirdModule = (*finders)[indices[(corner + 2) % 3]].module;
                    if (otherModule < origin.module * 0.7 || otherModule > origin.module * 1.4
                        || thirdModule < origin.module * 0.7 || thirdModule > origin.module * 1.4) { continue; }
                    Point across = (*finders)[indices[(corner + 1) % 3]].center - origin.center;
                    Point down = (*finders)[indices[(corner + 2) % 3]].center - origin.center;
                    const double acrossLength = length(across);
                    const double downLength = length(down);
                    if (acrossLength < 10 || downLength < 10
                        || std::abs(dot(across, down)) > acrossLength * downLength * 0.12
                        || acrossLength > downLength * 1.2 || downLength > acrossLength * 1.2) { continue; }
                    if (across.x * down.y - across.y * down.x < 0) { std::swap(across, down); }
                    const double projection = std::max(std::abs(across.x), std::abs(across.y)) / length(across);
                    const double module = origin.module * projection;
                    const double estimatedSize = (acrossLength + downLength) / (2 * module) + 7;
                    const int estimate = static_cast<int>(std::round((estimatedSize - 17) / 4));
                    for (int version = std::max(1, estimate - 2); version <= std::min(40, estimate + 2); ++version) {
                        if (++attempts > 1024) { return std::nullopt; }
                        const auto grid = sample(*raster, origin.center, across, down, 17 + version * 4);
                        if (!grid || !verifyVersion(*grid, version)) { continue; }
                        const auto format = readFormat(*grid);
                        if (!format) { continue; }
                        auto bytes = payloadBytes(*grid, version, *format);
                        if (!bytes) { continue; }
                        BufferWiper wipeBytes{*bytes};
                        if (std::find(recognizedSymbols.begin(), recognizedSymbols.end(), indices) == recognizedSymbols.end()) {
                            // A second valid symbol is ambiguous even if its text mode
                            // is unsupported, or both symbols contain identical text.
                            if (!recognizedSymbols.empty()) { return std::nullopt; }
                            recognizedSymbols.push_back(indices);
                        }
                        auto text = parsePayload(*bytes, version);
                        if (!text) { continue; }
                        BufferWiper wipeText{*text};
                        if (decoded && decoded != text) { return std::nullopt; }
                        if (!decoded) { decoded.emplace(std::move(*text)); }
                    }
                }
            }
        }
    }
    return std::optional<QString>{std::move(decoded)};
}

} // namespace devour::app
