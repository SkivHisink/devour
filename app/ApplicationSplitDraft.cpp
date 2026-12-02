#include "app/ApplicationSplitDraft.h"

#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMetaType>
#include <QSet>
#include <QSettings>
#include <QScopeGuard>
#include <QVariant>
#include <QVariantMap>

#include <algorithm>
#include <array>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#include "agent/windows/WindowsSplitApplicationIdentity.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace devour::app {
namespace {

constexpr auto DraftKey = "splitTunnel/applicationDraftV1";
constexpr qsizetype MaximumStoredBytes = 640 * 1024;

std::unique_ptr<QSettings> openSettings(const QString& file)
{
    return file.isEmpty() ? std::make_unique<QSettings>() :
        std::make_unique<QSettings>(file, QSettings::IniFormat);
}

bool validMode(const QString& mode)
{
    return mode == QStringLiteral("exclude") || mode == QStringLiteral("include");
}

bool reservedComponent(const QString& component)
{
    // DOS devices remain reserved with an extension. Windows also treats the
    // superscript 1, 2 and 3 forms as COM/LPT device numbers.
    const QString base = component.section(QLatin1Char('.'), 0, 0).trimmed().toUpper();
    if (base == QStringLiteral("CON") || base == QStringLiteral("PRN") ||
        base == QStringLiteral("AUX") || base == QStringLiteral("NUL") ||
        base == QStringLiteral("CONIN$") || base == QStringLiteral("CONOUT$") ||
        base == QStringLiteral("CLOCK$")) return true;
    if (base.size() != 4 || (!base.startsWith(QStringLiteral("COM")) &&
        !base.startsWith(QStringLiteral("LPT")))) return false;
    const auto digit = base.back().unicode();
    return (digit >= u'1' && digit <= u'9') || digit == 0x00b9U ||
        digit == 0x00b2U || digit == 0x00b3U;
}

QString normalizePath(const QString& text)
{
    if (text.isEmpty() || text.size() > ApplicationSplitDraft::MaximumPathLength)
        return {};
    for (const QChar character : text) {
        const auto category = character.category();
        if (category == QChar::Other_Control || category == QChar::Other_Format ||
            category == QChar::Other_Surrogate || category == QChar::Separator_Line ||
            category == QChar::Separator_Paragraph ||
            QStringLiteral("<>\"|*?%").contains(character)) return {};
    }
    QString path = text;
    path.replace(QLatin1Char('/'), QLatin1Char('\\'));
    if (path.size() < 8 || !((path[0] >= QLatin1Char('A') && path[0] <= QLatin1Char('Z')) ||
        (path[0] >= QLatin1Char('a') && path[0] <= QLatin1Char('z'))) ||
        path[1] != QLatin1Char(':') || path[2] != QLatin1Char('\\') ||
        path.indexOf(QLatin1Char(':'), 2) >= 0) return {};
    const QStringList components = path.mid(3).split(QLatin1Char('\\'));
    for (const QString& component : components) {
        if (component.isEmpty() || component.size() > 255 || component == QStringLiteral(".") ||
            component == QStringLiteral("..") || component.endsWith(QLatin1Char(' ')) ||
            component.endsWith(QLatin1Char('.')) || reservedComponent(component)) return {};
    }
    if (components.back().size() <= 4 ||
        components.back().contains(QStringLiteral(".exe "), Qt::CaseInsensitive) ||
        !components.back().endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) return {};
    path[0] = path[0].toUpper();
    return path;
}

bool containsPath(const QStringList& entries, const QString& path)
{
    return entries.contains(path, Qt::CaseInsensitive);
}

// Bounds the picker list; a desktop session rarely has more distinct programs.
constexpr qsizetype MaximumRunningChoices = 500;

// Expands 8.3 short components of an existing file. A missing file or an
// API failure keeps the text, so the normal path checks still decide.
QString longPathName(const QString& path)
{
#ifdef _WIN32
    const std::wstring wide = path.toStdWString();
    std::array<wchar_t, 2048> buffer{};
    const DWORD length = GetLongPathNameW(wide.c_str(), buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length > 0 && length < buffer.size())
        return QString::fromWCharArray(buffer.data(), static_cast<qsizetype>(length));
#endif
    return path;
}

// QJsonDocument accepts duplicate object members. Detect repeated root keys
// before using its decoded object, including equivalent escaped spellings.
bool uniqueRootKeys(const QByteArray& bytes)
{
    QSet<QString> keys;
    int depth = 0;
    for (qsizetype index = 0; index < bytes.size(); ++index) {
        const char character = bytes[index];
        if (character == '{' || character == '[') {
            ++depth;
        } else if (character == '}' || character == ']') {
            --depth;
        } else if (character == '"') {
            const qsizetype begin = index;
            for (++index; index < bytes.size(); ++index) {
                if (bytes[index] == '\\') ++index;
                else if (bytes[index] == '"') break;
            }
            if (depth != 1) continue;
            qsizetype next = index + 1;
            while (next < bytes.size() && (bytes[next] == ' ' || bytes[next] == '\t' ||
                bytes[next] == '\r' || bytes[next] == '\n')) ++next;
            if (next >= bytes.size() || bytes[next] != ':') continue;
            const auto key = QJsonDocument::fromJson(
                QByteArray("[") + bytes.mid(begin, index - begin + 1) + ']').array().first().toString();
            if (keys.contains(key)) return false;
            keys.insert(key);
        }
    }
    return true;
}

} // namespace

ApplicationSplitDraft::ApplicationSplitDraft(QString settingsFile, QObject* parent)
    : QObject(parent), settingsFile_(std::move(settingsFile))
{
    load();
}

QString ApplicationSplitDraft::canonicalExecutable(const QString& text)
{
    return normalizePath(text);
}

bool ApplicationSplitDraft::editable() const noexcept
{
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}

QStringList ApplicationSplitDraft::unavailableEntries() const
{
    QStringList result;
#ifdef _WIN32
    for (const auto& entry : entries_) {
        if (!agent::windowsSplitApplicationId(entry.toUtf8().toStdString())) result.append(entry);
    }
#endif
    return result;
}

void ApplicationSplitDraft::load()
{
    const auto settings = openSettings(settingsFile_);
    const QString key = QString::fromLatin1(DraftKey);
    if (!settings->contains(key)) return;
    invalidStoredDraft_ = true;
    const QVariant stored = settings->value(key);
    if (settings->status() != QSettings::NoError || stored.metaType().id() != QMetaType::QString)
        return;
    const QString value = stored.toString();
    if (value.size() > MaximumStoredBytes) return;
    for (const QChar character : value)
        if (character.category() == QChar::Other_Surrogate) return;
    const QByteArray bytes = value.toUtf8();
    if (bytes.size() > MaximumStoredBytes) return;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(bytes, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject() || !uniqueRootKeys(bytes)) return;
    const auto object = document.object();
    if (object.size() != 3 || !object.contains(QStringLiteral("version")) ||
        !object.contains(QStringLiteral("mode")) || !object.contains(QStringLiteral("entries"))) return;
    const auto version = object.value(QStringLiteral("version"));
    const auto mode = object.value(QStringLiteral("mode"));
    const auto entries = object.value(QStringLiteral("entries"));
    if (!version.isDouble() || version.toDouble() != 1.0 || !mode.isString() ||
        !validMode(mode.toString()) || !entries.isArray() ||
        entries.toArray().size() > MaximumEntries) return;
    QStringList parsed;
    for (const auto& entry : entries.toArray()) {
        if (!entry.isString()) return;
        const QString path = normalizePath(entry.toString());
        if (path.isEmpty() || path != entry.toString() || containsPath(parsed, path)) return;
        parsed.append(path);
    }
    mode_ = mode.toString();
    entries_ = std::move(parsed);
    invalidStoredDraft_ = false;
}

QString ApplicationSplitDraft::editError() const
{
    if (mutationPending_) return QStringLiteral("busy");
    if (!editable()) return QStringLiteral("unavailable");
    if (invalidStoredDraft_) return QStringLiteral("corrupt");
    return {};
}

bool ApplicationSplitDraft::save(const QString& mode, const QStringList& entries)
{
    const QJsonObject object{{QStringLiteral("version"), 1}, {QStringLiteral("mode"), mode},
        {QStringLiteral("entries"), QJsonArray::fromStringList(entries)}};
    const QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
    if (bytes.size() > MaximumStoredBytes) return false;
    const auto settings = openSettings(settingsFile_);
    const QString key = QString::fromLatin1(DraftKey);
    const bool existed = settings->contains(key);
    const QVariant previous = settings->value(key);
    if (settings->status() != QSettings::NoError) return false;
    settings->setValue(key, QString::fromUtf8(bytes));
    settings->sync();
    if (settings->status() == QSettings::NoError) return true;
    // Do not leave a failed candidate queued for QSettings' destructor retry.
    // The caller retains its old in-memory state unless sync reports success.
    if (existed) settings->setValue(key, previous);
    else settings->remove(key);
    settings->sync();
    return false;
}

QString ApplicationSplitDraft::setMode(const QString& mode)
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    if (!validMode(mode)) return QStringLiteral("mode");
    if (mode_ == mode) return {};
    return store(mode, entries_);
}

QString ApplicationSplitDraft::addExecutable(const QString& text)
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    const QString path = normalizePath(text);
    if (path.isEmpty()) return QStringLiteral("invalid");
    if (containsPath(entries_, path)) return QStringLiteral("duplicate");
    if (entries_.size() >= MaximumEntries) return QStringLiteral("limit");
    QStringList candidate = entries_;
    candidate.append(path);
    return store(mode_, candidate);
}

QString ApplicationSplitDraft::addExecutableFile(const QUrl& file)
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    if (!file.isValid() || !file.isLocalFile()) return QStringLiteral("invalid");
    // QUrl considers UNC file URLs local. Check the drive-letter syntax
    // before path expansion can ask Windows to resolve a remote share.
    const QString path = normalizePath(file.toLocalFile());
    if (path.isEmpty()) return QStringLiteral("invalid");
    return addExecutable(longPathName(path));
}

QVariantList ApplicationSplitDraft::runningApplicationChoices(
    const QStringList& paths, const QString& windowsDirectory)
{
    QString windowsPrefix = windowsDirectory;
    windowsPrefix.replace(QLatin1Char('/'), QLatin1Char('\\'));
    if (!windowsPrefix.isEmpty() && !windowsPrefix.endsWith(QLatin1Char('\\')))
        windowsPrefix.append(QLatin1Char('\\'));
    struct Choice { QString name; QString path; };
    std::vector<Choice> choices;
    QSet<QString> seen;
    for (const QString& candidate : paths) {
        const QString path = normalizePath(candidate);
        if (path.isEmpty()) continue;
        // Windows components and packaged Store apps are not routable choices.
        if (!windowsPrefix.isEmpty() && path.startsWith(windowsPrefix, Qt::CaseInsensitive)) continue;
        if (path.contains(QStringLiteral("\\WindowsApps\\"), Qt::CaseInsensitive)) continue;
        const QString key = path.toCaseFolded();
        if (seen.contains(key)) continue;
        seen.insert(key);
        choices.push_back({path.section(QLatin1Char('\\'), -1), path});
        if (static_cast<qsizetype>(choices.size()) >= MaximumRunningChoices) break;
    }
    std::sort(choices.begin(), choices.end(), [](const Choice& left, const Choice& right) {
        const int byName = QString::compare(left.name, right.name, Qt::CaseInsensitive);
        return byName != 0 ? byName < 0 : QString::compare(left.path, right.path, Qt::CaseInsensitive) < 0;
    });
    QVariantList result;
    result.reserve(static_cast<qsizetype>(choices.size()));
    for (const auto& choice : choices)
        result.append(QVariantMap{{QStringLiteral("name"), choice.name}, {QStringLiteral("path"), choice.path}});
    return result;
}

QVariantList ApplicationSplitDraft::runningApplications() const
{
#ifdef _WIN32
    if (!editable()) return {};
    const DWORD self = GetCurrentProcessId();
    DWORD session = 0;
    if (!ProcessIdToSessionId(self, &session)) return {};
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return {};
    const auto closeSnapshot = qScopeGuard([snapshot] { CloseHandle(snapshot); });
    QStringList paths;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        DWORD processSession = 0;
        if (entry.th32ProcessID == 0 || entry.th32ProcessID == self ||
            !ProcessIdToSessionId(entry.th32ProcessID, &processSession) || processSession != session) continue;
        const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
        if (process == nullptr) continue;
        std::array<wchar_t, MaximumPathLength + 2> buffer{};
        DWORD length = static_cast<DWORD>(buffer.size());
        const BOOL named = QueryFullProcessImageNameW(process, 0, buffer.data(), &length);
        CloseHandle(process);
        if (named && length > 0 && length < buffer.size())
            paths.append(longPathName(QString::fromWCharArray(buffer.data(), static_cast<qsizetype>(length))));
    }
    std::array<wchar_t, MAX_PATH + 1> windows{};
    const UINT windowsLength = GetWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size()));
    const QString windowsDirectory = windowsLength > 0 && windowsLength < windows.size()
        ? QString::fromWCharArray(windows.data(), static_cast<qsizetype>(windowsLength)) : QString();
    // Without the system folder the filter would offer Windows components.
    if (windowsDirectory.isEmpty()) return {};
    return runningApplicationChoices(paths, windowsDirectory);
#else
    return {};
#endif
}

QString ApplicationSplitDraft::removeEntry(const int index)
{
    if (const auto error = editError(); !error.isEmpty()) return error;
    if (index < 0 || index >= entries_.size()) return QStringLiteral("index");
    QStringList candidate = entries_;
    candidate.removeAt(index);
    return store(mode_, candidate);
}

QString ApplicationSplitDraft::clear()
{
    if (!editable()) return QStringLiteral("unavailable");
    // Clearing an active Include list retains its direction and protection.
    const QString mode = active_ && active_() ? mode_ : QStringLiteral("exclude");
    return store(mode, {});
}

QString ApplicationSplitDraft::store(const QString& mode, const QStringList& entries)
{
    if (mutationPending_ || (beginChange_ && !beginChange_())) return QStringLiteral("busy");
    if (!beginChange_) { mutationPending_ = true; emit mutationPendingChanged(); }
    const auto finish = qScopeGuard([this] {
        if (finishChange_) finishChange_();
        else { mutationPending_ = false; emit mutationPendingChanged(); }
    });
    if (admitChange_) {
        if (const auto error = admitChange_(mode, entries); !error.isEmpty()) return error;
    }
    if (!save(mode, entries)) {
        if (rollbackChange_) rollbackChange_();
        return QStringLiteral("storage");
    }
    const bool changedDraft = invalidStoredDraft_ || mode_ != mode || entries_ != entries;
    mode_ = mode;
    entries_ = entries;
    invalidStoredDraft_ = false;
    if (changedDraft) emit changed();
    return {};
}

void ApplicationSplitDraft::settingsWereReset()
{
    const bool changedDraft = invalidStoredDraft_ || mode_ != QStringLiteral("exclude") || !entries_.isEmpty();
    mode_ = QStringLiteral("exclude");
    entries_.clear();
    invalidStoredDraft_ = false;
    if (changedDraft) emit changed();
}

} // namespace devour::app
