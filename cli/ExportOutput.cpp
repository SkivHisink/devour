#include "cli/ExportOutput.h"
#include "control/ControlProtocol.h"
#include "client/DiagnosticsContract.h"
#include "diagnostics/DiagnosticLog.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QStringList>
#include <algorithm>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace devour::cli {
namespace {
constexpr qsizetype MaximumExportBytes = 256 * 1024;
bool decimal(const QJsonValue& value)
{
    if (!value.isString()) return false;
    const auto text = value.toString();
    bool ok{}; const auto number = text.toULongLong(&ok);
    return ok && QString::number(number) == text;
}
QString publicName(std::string_view name)
{ return QString::fromLatin1(name.data(), static_cast<qsizetype>(name.size())); }
bool exposedField(diagnostics::Field field)
{
    switch (field) {
    case diagnostics::Field::ListenerLocalAddress0: case diagnostics::Field::ListenerLocalAddress1:
    case diagnostics::Field::ListenerLocalPort: case diagnostics::Field::ListenerProcessId:
    case diagnostics::Field::ListenerHeldProcessId: case diagnostics::Field::ListenerHeldProcessIdAfter:
    case diagnostics::Field::InterfaceLuid: case diagnostics::Field::OwnedInterfaceLuid:
    case diagnostics::Field::InterfaceIndex: return false;
    default: return true;
    }
}
bool safeLog(const QByteArray& text)
{
    if (text.isEmpty()) return true;
    if (!text.endsWith('\n')) return false;
    const auto lines = text.split('\n');
    if (lines.size() > 129) return false;
    for (qsizetype index = 0; index + 1 < lines.size(); ++index) {
        QJsonParseError error;
        const auto parsed = QJsonDocument::fromJson(lines[index], &error);
        if (error.error != QJsonParseError::NoError || !parsed.isObject() ||
            parsed.toJson(QJsonDocument::Compact) != lines[index]) return false;
        const auto event = parsed.object();
        if (event.size() != 5 || !event.value("event").isString() || !decimal(event.value("sequence")) ||
            !decimal(event.value("utc_ms")) || !decimal(event.value("monotonic_ms")) || !event.value("fields").isObject()) return false;
        bool known{};
        for (unsigned value = 0; value <= static_cast<unsigned>(diagnostics::Event::ForeignRouteAssessment); ++value)
            if (event.value("event").toString() == publicName(diagnostics::eventName(static_cast<diagnostics::Event>(value)))) known = true;
        if (!known) return false;
        const auto fields = event.value("fields").toObject();
        if (fields.size() > 16) return false;
        for (auto it = fields.begin(); it != fields.end(); ++it) {
            known = false;
            for (unsigned value = 0; value <= static_cast<unsigned>(diagnostics::Field::ListenerIpv6PidRows); ++value) {
                const auto field = static_cast<diagnostics::Field>(value);
                if (exposedField(field) && it.key() == publicName(diagnostics::fieldName(field))) known = true;
            }
            if (!known || !decimal(it.value())) return false;
        }
    }
    return true;
}
bool safeArtifact(const QString& command, const QString& text, QByteArray& bytes)
{
    bytes = text.toUtf8();
    if (bytes.size() > MaximumExportBytes || QString::fromUtf8(bytes) != text) return false;
    for (const auto character : text) {
        const auto code = character.unicode();
        if ((code < 0x20 && code != '\n' && code != '\r' && code != '\t') || (code >= 0x7f && code <= 0x9f)) return false;
    }
    if (command == "logs.export") return safeLog(bytes);
    const auto parsed = client::parseDiagnosticsPackage(std::string_view(bytes.constData(), static_cast<std::size_t>(bytes.size())));
    if (!parsed.accepted()) return false;
    const auto canonical = client::serializeDiagnosticsPackage(*parsed.package);
    return canonical.accepted() && std::string_view(bytes.constData(), static_cast<std::size_t>(bytes.size())) == *canonical.canonicalBody;
}
QJsonObject result(const QJsonObject& envelope, const QString& status, const char* reason, QJsonObject payload = {})
{
    auto changed = envelope;
    auto workflow = changed.value("workflow").toObject();
    workflow.insert("status", status); workflow.insert("reason", QString::fromLatin1(reason));
    workflow.insert("source", "cli/ExportOutput.cpp::materializeSanitizedExport");
    workflow.insert("payload", std::move(payload)); changed.insert("workflow", workflow);
    return control::workflowResponseFromJson(changed) ? changed : control::errorEnvelope("cli-export", control::ControlError::InvalidEnvelope);
}
bool safePath(const QString& supplied, QString& normalized)
{
    if (supplied.isEmpty() || supplied.size() > 32760 || QString::fromUtf8(supplied.toUtf8()) != supplied) return false;
    for (const auto character : supplied) if (character.unicode() < 0x20 || character.unicode() == 0x7f) return false;
    auto path = QDir::fromNativeSeparators(supplied);
#ifdef _WIN32
    if (path.size() < 4 || !path[0].isLetter() || path[1] != ':' || path[2] != '/' ||
        path[0].toUpper() == QLatin1Char('W') || path.indexOf(':', 2) >= 0) return false;
    const auto parts = path.mid(3).split('/');
    for (const auto& part : parts) {
        if (part.isEmpty() || part == "." || part == ".." || part.endsWith('.') || part.endsWith(' ')) return false;
        for (const auto character : part) if (QStringLiteral("<>|\"*?:").contains(character)) return false;
        const auto stem = part.section('.', 0, 0).toUpper();
        if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
            (stem.size() == 4 && (stem.startsWith("COM") || stem.startsWith("LPT")) && stem[3] >= '1' && stem[3] <= '9')) return false;
    }
    normalized = QDir::toNativeSeparators(path);
    if (GetDriveTypeW(reinterpret_cast<LPCWSTR>(normalized.left(3).utf16())) != DRIVE_FIXED) return false;
#else
    if (!path.startsWith('/') || path.startsWith("//")) return false;
    for (const auto& part : path.mid(1).split('/')) if (part.isEmpty() || part == "." || part == "..") return false;
    normalized = path;
#endif
    return true;
}
enum class WriteResult { Complete, Refused, Unknown };
#ifdef _WIN32
class Handle {
public:
    explicit Handle(HANDLE handle = INVALID_HANDLE_VALUE) : handle_(handle) {}
    ~Handle() { if (valid()) CloseHandle(handle_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}
    bool valid() const { return handle_ && handle_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return handle_; }
private: HANDLE handle_;
};
struct LocalDeleter { void operator()(void* value) const { if (value) LocalFree(value); } };
bool safeHandle(HANDLE handle, bool directory)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &info) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory && (directory || info.nNumberOfLinks == 1);
}
QString finalName(HANDLE handle)
{
    std::vector<wchar_t> buffer(32768);
    const auto count = GetFinalPathNameByHandleW(handle, buffer.data(), static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    return count && count < buffer.size() ? QString::fromWCharArray(buffer.data(), static_cast<qsizetype>(count)) : QString{};
}
WriteResult writeNew(const QString& path, const QByteArray& bytes)
{
    std::vector<Handle> directories;
    const auto hold = [&](const QString& directory) {
        Handle handle(CreateFileW(reinterpret_cast<LPCWSTR>(directory.utf16()), FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!handle.valid() || !safeHandle(handle.get(), true)) return false;
        directories.push_back(std::move(handle)); return true;
    };
    if (!hold(path.left(3))) return WriteResult::Refused;
    for (qsizetype separator = path.indexOf('\\', 3); separator >= 0; separator = path.indexOf('\\', separator + 1))
        if (!hold(path.left(separator))) return WriteResult::Refused;
    HANDLE rawToken{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) return WriteResult::Refused;
    const Handle token(rawToken);
    DWORD size{}; GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    if (!size || size > 65536) return WriteResult::Refused;
    std::vector<unsigned char> tokenData(size);
    if (!GetTokenInformation(token.get(), TokenUser, tokenData.data(), size, &size)) return WriteResult::Refused;
    LPWSTR rawSid{};
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(tokenData.data())->User.Sid, &rawSid)) return WriteResult::Refused;
    const std::unique_ptr<void, LocalDeleter> sid(rawSid);
    const auto sidText = QString::fromWCharArray(rawSid);
    const auto sddl = QStringLiteral("O:") + sidText + QStringLiteral("D:P(A;;FA;;;") + sidText + ')';
    PSECURITY_DESCRIPTOR rawSecurity{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(reinterpret_cast<LPCWSTR>(sddl.utf16()), SDDL_REVISION_1,
        &rawSecurity, nullptr)) return WriteResult::Refused;
    const std::unique_ptr<void, LocalDeleter> security(rawSecurity);
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), rawSecurity, FALSE};
    const Handle file(CreateFileW(reinterpret_cast<LPCWSTR>(path.utf16()), GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES | DELETE,
        0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr));
    if (!file.valid()) return WriteResult::Refused;
    const auto cleanup = [&] { FILE_DISPOSITION_INFO disposition{TRUE}; (void)SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition)); };
    if (!safeHandle(file.get(), false) || finalName(file.get()).compare(QStringLiteral("\\\\?\\") + path, Qt::CaseInsensitive) != 0 ||
        std::any_of(directories.begin(), directories.end(), [](const auto& directory) { return !safeHandle(directory.get(), true); })) {
        cleanup(); return WriteResult::Refused;
    }
    DWORD written{};
    LARGE_INTEGER actual{};
    if (!WriteFile(file.get(), bytes.constData(), static_cast<DWORD>(bytes.size()), &written, nullptr) ||
        written != static_cast<DWORD>(bytes.size()) || !FlushFileBuffers(file.get()) ||
        !GetFileSizeEx(file.get(), &actual) || actual.QuadPart != bytes.size() || !safeHandle(file.get(), false)) {
        cleanup(); return WriteResult::Unknown;
    }
    return WriteResult::Complete;
}
#else
class Fd {
public:
    explicit Fd(int value = -1) : value_(value) {}
    ~Fd() { if (value_ >= 0) close(value_); }
    int get() const { return value_; }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
private: int value_;
};
WriteResult writeNew(const QString& path, const QByteArray& bytes)
{
    std::vector<Fd> directories;
    directories.emplace_back(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directories.back().get() < 0) return WriteResult::Refused;
    const auto parts = path.mid(1).split('/');
    for (qsizetype index = 0; index + 1 < parts.size(); ++index) {
        const auto name = QFile::encodeName(parts[index]);
        const int next = openat(directories.back().get(), name.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) return WriteResult::Refused;
        directories.emplace_back(next);
    }
    const auto leaf = QFile::encodeName(parts.back());
    const int parent = directories.back().get();
    const Fd file(openat(parent, leaf.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR));
    if (file.get() < 0) return WriteResult::Refused;
    struct stat info{};
    if (fstat(file.get(), &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1 || info.st_uid != geteuid() ||
        (info.st_mode & (S_IRWXG | S_IRWXO))) return WriteResult::Refused;
    const auto written = write(file.get(), bytes.constData(), static_cast<std::size_t>(bytes.size()));
    if (written != bytes.size() || fsync(file.get()) || fstat(file.get(), &info) || info.st_size != bytes.size()) {
        // Keep this newly created partial file on failure. Path-based cleanup
        // could race a same-user leaf replacement; it grants no deletion scope.
        return WriteResult::Unknown;
    }
    return WriteResult::Complete;
}
#endif
}
QJsonObject materializeSanitizedExport(const QString& command, const QJsonObject& parameters, const QJsonObject& envelope)
{
    if (command != "logs.export" && command != "diagnostics.export") return envelope;
    QJsonObject workflow;
    if (!control::workflowResponseFromJson(envelope, &workflow) || envelope.value("command") != QJsonValue(command))
        return control::errorEnvelope("cli-export", control::ControlError::InvalidEnvelope);
    const auto status = workflow.value("status").toString();
    if (status != "completed" && status != "pending") return envelope;
    const auto payload = workflow.value("payload").toObject();
    if (!payload.value("text").isString()) {
        return status == "pending" ? envelope : result(envelope, "unavailable", "sanitized_export_artifact_absent");
    }
    QByteArray bytes;
    if (!safeArtifact(command, payload.value("text").toString(), bytes)) return result(envelope, "invalid_request", "sanitized_export_artifact_invalid");
    QString path;
    if (!parameters.value("output").isString() || !safePath(parameters.value("output").toString(), path))
        return result(envelope, "rejected", "export_destination_not_local_new_file");
    const auto written = writeNew(path, bytes);
    if (written != WriteResult::Complete) return result(envelope, written == WriteResult::Unknown ? "outcome_unknown" : "rejected",
        written == WriteResult::Unknown ? "export_write_unconfirmed" : "export_destination_refused");
    QJsonObject receipt{{"exported", true}, {"flushed", true}, {"bytes", QString::number(bytes.size())},
        {"sha256", QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex())}};
    for (const auto* key : {"job_id", "preview_revision"}) if (payload.contains(key)) receipt.insert(key, payload.value(key));
    return result(envelope, "completed", "sanitized_export_written", receipt);
}
}
