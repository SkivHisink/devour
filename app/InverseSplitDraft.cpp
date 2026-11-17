#include "app/InverseSplitDraft.h"

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QMetaType>
#include <QSettings>
#include <QScopeGuard>
#include <QUrl>
#include <QVariant>

#include <algorithm>
#include <memory>
#include <optional>
#include <utility>

namespace devour::app {
namespace {

constexpr auto DraftKey = "splitTunnel/inverseDraftV1";
constexpr qsizetype MaximumStoredBytes = 64 * 1024;

struct Destination {
    QString canonical;
    QHostAddress address;
    int prefix{0}; // Zero denotes a domain, not an IP prefix.
};

std::unique_ptr<QSettings> openSettings(const QString& file)
{
    return file.isEmpty() ? std::make_unique<QSettings>() :
        std::make_unique<QSettings>(file, QSettings::IniFormat);
}

bool asciiDigits(const QString& text)
{
    return !text.isEmpty() && std::all_of(text.cbegin(), text.cend(), [](const QChar character) {
        return character >= QLatin1Char('0') && character <= QLatin1Char('9');
    });
}

bool hexadecimalNumber(const QString& text)
{
    return text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) && text.size() > 2 &&
        std::all_of(text.cbegin() + 2, text.cend(), [](const QChar character) {
            const QChar lower = character.toLower();
            return (lower >= QLatin1Char('0') && lower <= QLatin1Char('9')) ||
                (lower >= QLatin1Char('a') && lower <= QLatin1Char('f'));
        });
}

std::optional<quint32> strictIpv4(const QString& text)
{
    const auto parts = text.split(QLatin1Char('.'));
    if (parts.size() != 4) return std::nullopt;
    quint32 result = 0;
    for (const auto& part : parts) {
        if (!asciiDigits(part) || part.size() > 3 ||
            (part.size() > 1 && part.startsWith(QLatin1Char('0')))) return std::nullopt;
        const auto octet = part.toUInt();
        if (octet > 255U) return std::nullopt;
        result = (result << 8U) | octet;
    }
    return result;
}

QHostAddress maskedAddress(const QHostAddress& address, const int prefix)
{
    if (address.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 mask = prefix == 32 ? 0xffffffffU : (0xffffffffU << (32 - prefix));
        return QHostAddress(address.toIPv4Address() & mask);
    }
    auto bytes = address.toIPv6Address();
    for (int index = 0; index < 16; ++index) {
        const int remaining = prefix - index * 8;
        if (remaining <= 0) bytes[index] = 0;
        else if (remaining < 8) bytes[index] &= static_cast<quint8>(0xffU << (8 - remaining));
    }
    return QHostAddress(bytes);
}

bool overlapsReserved(const QHostAddress& address, const int prefix)
{
    const auto overlaps = [&](const char* text, const int reservedPrefix) {
        const QHostAddress reserved(QString::fromLatin1(text));
        return address.isInSubnet(reserved, reservedPrefix) || reserved.isInSubnet(address, prefix);
    };
    if (address.protocol() == QAbstractSocket::IPv4Protocol) {
        return overlaps("0.0.0.0", 8) || overlaps("127.0.0.0", 8) ||
            overlaps("169.254.0.0", 16) || overlaps("224.0.0.0", 4) || overlaps("240.0.0.0", 4);
    }
    return overlaps("::", 96) || overlaps("::ffff:0:0", 96) ||
        overlaps("fe80::", 10) || overlaps("ff00::", 8);
}

std::optional<QString> urlHost(const QString& text)
{
    const auto delimiter = text.indexOf(QStringLiteral("://"));
    if (delimiter < 0) return std::nullopt;
    const auto scheme = text.left(delimiter).toLower();
    if (scheme != QStringLiteral("http") && scheme != QStringLiteral("https")) return std::nullopt;
    const QUrl url(text, QUrl::StrictMode);
    if (!url.isValid() || url.isRelative() || url.host().isEmpty()) return std::nullopt;

    // Inspect the raw authority before QUrl can normalize legacy numeric hosts.
    const auto authorityStart = delimiter + 3;
    qsizetype authorityEnd = text.size();
    for (const QChar separator : {QLatin1Char('/'), QLatin1Char('?'), QLatin1Char('#')}) {
        const auto position = text.indexOf(separator, authorityStart);
        if (position >= 0) authorityEnd = (std::min)(authorityEnd, position);
    }
    const QString authority = text.mid(authorityStart, authorityEnd - authorityStart);
    if (authority.contains(QLatin1Char('@')) || authority.contains(QLatin1Char('%')) ||
        authority.contains(QLatin1Char('\\'))) return std::nullopt;
    QString host;
    QString port;
    if (authority.startsWith(QLatin1Char('['))) {
        const auto close = authority.indexOf(QLatin1Char(']'));
        if (close < 0) return std::nullopt;
        host = authority.mid(1, close - 1);
        if (!host.contains(QLatin1Char(':'))) return std::nullopt;
        const auto tail = authority.mid(close + 1);
        if (!tail.isEmpty()) {
            if (!tail.startsWith(QLatin1Char(':'))) return std::nullopt;
            port = tail.mid(1);
            if (port.isEmpty()) return std::nullopt;
        }
    } else {
        const auto colon = authority.indexOf(QLatin1Char(':'));
        host = colon < 0 ? authority : authority.left(colon);
        if (colon >= 0) {
            port = authority.mid(colon + 1);
            if (port.isEmpty()) return std::nullopt;
        }
    }
    if (!port.isEmpty()) {
        bool valid = false;
        const auto number = port.toUInt(&valid);
        if (!asciiDigits(port) || !valid || number > 65535U) return std::nullopt;
    }
    return host;
}

QString canonicalDomain(QString host)
{
    // One terminal DNS root dot is harmless; repeated dots remain invalid.
    if (host.endsWith(QLatin1Char('.'))) host.chop(1);
    const auto ace = QString::fromLatin1(QUrl::toAce(host)).toLower();
    if (ace.isEmpty() || ace.size() > InverseSplitDraft::MaximumHostLength) return {};
    const auto labels = ace.split(QLatin1Char('.'));
    for (const auto& label : labels) {
        if (label.isEmpty() || label.size() > 63 || label.startsWith(QLatin1Char('-')) ||
            label.endsWith(QLatin1Char('-'))) return {};
        for (const QChar character : label) {
            if (!(character >= QLatin1Char('a') && character <= QLatin1Char('z')) &&
                !(character >= QLatin1Char('0') && character <= QLatin1Char('9')) &&
                character != QLatin1Char('-')) return {};
        }
    }
    // Numeric terminal labels and legacy hexadecimal IP spellings must not
    // accidentally become DNS names when strict dotted-decimal parsing fails.
    if (asciiDigits(labels.back()) || hexadecimalNumber(labels.back())) return {};
    return ace;
}

std::optional<Destination> parseDestination(const QString& input, const bool allowPrefix)
{
    if (input.isEmpty() || input.size() > InverseSplitDraft::MaximumInputLength) return std::nullopt;
    for (const QChar character : input) {
        const auto category = character.category();
        if (category == QChar::Other_Control || category == QChar::Other_Format ||
            category == QChar::Other_Surrogate || category == QChar::Separator_Line ||
            category == QChar::Separator_Paragraph) return std::nullopt;
    }
    QString text = input.trimmed();
    if (text.isEmpty()) return std::nullopt;
    const bool isUrl = text.contains(QStringLiteral("://"));
    if (isUrl) {
        const auto host = urlHost(text);
        if (!host) return std::nullopt;
        text = *host;
    }
    for (const QChar character : text)
        if (character.isSpace() || QStringLiteral("*?@#%\\[]").contains(character)) return std::nullopt;

    const auto parts = text.split(QLatin1Char('/'));
    if (parts.size() > 2 || (parts.size() == 2 && (!allowPrefix || isUrl))) return std::nullopt;
    const QString host = parts.front();
    const bool hasPrefix = parts.size() == 2;
    QHostAddress address;
    int maximumPrefix = 0;
    if (host.contains(QLatin1Char(':'))) {
        // Embedded dotted forms are unnecessary aliases even outside mapped
        // ranges. Scope IDs cannot describe a portable destination draft.
        if (host.contains(QLatin1Char('.')) || !address.setAddress(host) ||
            address.protocol() != QAbstractSocket::IPv6Protocol) return std::nullopt;
        maximumPrefix = 128;
    } else if (const auto ipv4 = strictIpv4(host)) {
        address = QHostAddress(*ipv4);
        maximumPrefix = 32;
    } else {
        if (hasPrefix) return std::nullopt;
        const auto domain = canonicalDomain(host);
        if (domain.isEmpty()) return std::nullopt;
        return Destination{domain, {}, 0};
    }
    int prefix = maximumPrefix;
    if (hasPrefix) {
        const auto& length = parts.back();
        if (!asciiDigits(length) || length.size() > 3 ||
            (length.size() > 1 && length.startsWith(QLatin1Char('0')))) return std::nullopt;
        prefix = length.toInt();
        if (prefix < 1 || prefix > maximumPrefix) return std::nullopt;
    }
    address = maskedAddress(address, prefix);
    if (overlapsReserved(address, prefix)) return std::nullopt;
    QString canonical = address.toString().toLower();
    if (prefix != maximumPrefix) canonical += QLatin1Char('/') + QString::number(prefix);
    return Destination{canonical, address, prefix};
}

} // namespace

InverseSplitDraft::InverseSplitDraft(QString settingsFile, QObject* parent)
    : QObject(parent), settingsFile_(std::move(settingsFile))
{
    load();
}

QString InverseSplitDraft::canonicalEntry(const QString& text)
{
    const auto destination = parseDestination(text, true);
    return destination ? destination->canonical : QString{};
}

bool InverseSplitDraft::editable() const noexcept
{
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}

void InverseSplitDraft::load()
{
    const auto settings = openSettings(settingsFile_);
    const QString key = QString::fromLatin1(DraftKey);
    if (!settings->contains(key)) return;
    invalidStoredDraft_ = true;
    const QVariant stored = settings->value(key);
    if (settings->status() != QSettings::NoError || stored.metaType().id() != QMetaType::QString) return;
    const QString value = stored.toString();
    if (value.size() > MaximumStoredBytes) return;
    for (const QChar character : value)
        if (character.category() == QChar::Other_Surrogate) return;
    const QByteArray bytes = value.toUtf8();
    if (bytes.size() > MaximumStoredBytes) return;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(bytes, &error);
    if (error.error != QJsonParseError::NoError || !document.isArray()) return;
    const auto array = document.array();
    // Arrays have no duplicate object-key ambiguity. Unknown fields or versions
    // preserve the entire blob for a future implementation or explicit clear.
    if (array.size() != 2 || !array[0].isDouble() || array[0].toDouble() != 1.0 ||
        !array[1].isArray() || array[1].toArray().size() > MaximumEntries) return;
    QStringList parsed;
    for (const auto& entry : array[1].toArray()) {
        if (!entry.isString()) return;
        const auto destination = parseDestination(entry.toString(), true);
        if (!destination || destination->canonical != entry.toString() ||
            parsed.contains(destination->canonical)) return;
        parsed.append(destination->canonical);
    }
    entries_ = std::move(parsed);
    invalidStoredDraft_ = false;
}

QString InverseSplitDraft::editError() const
{
    if (mutationPending_) return QStringLiteral("busy");
    if (!editable()) return QStringLiteral("unavailable");
    if (invalidStoredDraft_) return QStringLiteral("corrupt");
    return {};
}

bool InverseSplitDraft::save(const QStringList& entries)
{
    const QJsonArray array{1, QJsonArray::fromStringList(entries)};
    const QByteArray bytes = QJsonDocument(array).toJson(QJsonDocument::Compact);
    if (bytes.size() > MaximumStoredBytes) return false;
    const auto settings = openSettings(settingsFile_);
    const QString key = QString::fromLatin1(DraftKey);
    const bool existed = settings->contains(key);
    const QVariant previous = settings->value(key);
    if (settings->status() != QSettings::NoError) return false;
    settings->setValue(key, QString::fromUtf8(bytes));
    settings->sync();
    if (settings->status() == QSettings::NoError) return true;
    // Restore the previous queued value so a destructor retry cannot publish
    // a failed candidate. Memory changes only after a successful sync.
    if (existed) settings->setValue(key, previous);
    else settings->remove(key);
    settings->sync();
    return false;
}

QString InverseSplitDraft::addEntry(const QString& text)
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    const auto destination = parseDestination(text, true);
    if (!destination) return QStringLiteral("invalid");
    if (entries_.contains(destination->canonical)) return QStringLiteral("duplicate");
    if (entries_.size() >= MaximumEntries) return QStringLiteral("limit");
    QStringList candidate = entries_;
    candidate.append(destination->canonical);
    return storeEntries(candidate);
}

QString InverseSplitDraft::removeEntry(const int index)
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    if (index < 0 || index >= entries_.size()) return QStringLiteral("index");
    QStringList candidate = entries_;
    candidate.removeAt(index);
    return storeEntries(candidate);
}

QString InverseSplitDraft::clear()
{
    if (!editable()) return QStringLiteral("unavailable");
    return storeEntries({});
}

QString InverseSplitDraft::storeEntries(const QStringList& entries)
{
    if (mutationPending_ || (beginChange_ && !beginChange_())) return QStringLiteral("busy");
    if (!beginChange_) { mutationPending_ = true; emit mutationPendingChanged(); }
    const auto finish = qScopeGuard([this] {
        if (finishChange_) finishChange_();
        else { mutationPending_ = false; emit mutationPendingChanged(); }
    });
    if (admitChange_) {
        if (const auto error = admitChange_(entries); !error.isEmpty()) return error;
    }
    if (!save(entries)) {
        if (rollbackChange_) rollbackChange_();
        return QStringLiteral("storage");
    }
    const bool changedDraft = invalidStoredDraft_ || entries_ != entries;
    entries_ = entries;
    invalidStoredDraft_ = false;
    if (changedDraft) emit changed();
    return {};
}

QString InverseSplitDraft::previewDestination(const QString& text) const
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    const auto destination = parseDestination(text, false);
    if (!destination) return QStringLiteral("invalid");
    for (const auto& entry : entries_) {
        const auto rule = parseDestination(entry, true);
        if (!rule) return QStringLiteral("corrupt");
        if (destination->prefix == 0 && rule->prefix == 0) {
            if (destination->canonical == rule->canonical ||
                destination->canonical.endsWith(QLatin1Char('.') + rule->canonical)) return QStringLiteral("vpn");
        } else if (destination->prefix != 0 && rule->prefix != 0 &&
            destination->address.protocol() == rule->address.protocol() &&
            destination->address.isInSubnet(rule->address, rule->prefix)) {
            return QStringLiteral("vpn");
        }
    }
    return QStringLiteral("direct");
}

void InverseSplitDraft::settingsWereReset()
{
    const bool changedDraft = invalidStoredDraft_ || !entries_.isEmpty();
    entries_.clear();
    invalidStoredDraft_ = false;
    if (changedDraft) emit changed();
}

} // namespace devour::app
