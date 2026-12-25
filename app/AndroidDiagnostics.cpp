#include "app/AndroidDiagnostics.h"

#include "app/ApplicationVersion.h"
#include "diagnostics/DiagnosticLog.h"
#include "profile/StorageSupport.h"

#include <QCoreApplication>
#include <QDir>
#include <QJniEnvironment>
#include <QJniObject>
#include <android/log.h>

#include <algorithm>
#include <filesystem>

namespace devour::app {
namespace {
constexpr auto JavaClass = "app/devour/client/DevourVpnDiagnostics";
constexpr std::size_t MaximumNativeSnapshot = 192U * 1024U;

QJniObject applicationContext()
{
    return QNativeInterface::QAndroidApplication::context();
}

diagnostics::Options logOptions(const QString& directory)
{
    return {.directory = std::filesystem::path(directory.toStdString()), .role = diagnostics::Role::Client,
        .maximumFileBytes = 512U * 1024U};
}
} // namespace

AndroidDiagnostics::AndroidDiagnostics(QObject* parent) : QObject(parent)
{
    QJniEnvironment environment;
    const auto context = applicationContext();
    const auto files = context.isValid()
        ? context.callObjectMethod("getFilesDir", "()Ljava/io/File;") : QJniObject{};
    const auto canonical = files.isValid()
        ? files.callObjectMethod("getCanonicalPath", "()Ljava/lang/String;") : QJniObject{};
    bool started = false;
    if (!environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) && canonical.isValid()) {
        const std::filesystem::path root(canonical.toString().toStdString());
        if (profile::storage::configureAndroidPrivateStorageRoot(root) ==
                profile::storage::PrivateDirectoryError::None) {
            directory_ = QDir(canonical.toString()).filePath(QStringLiteral("diagnostics"));
            started = diagnostics::status().active || startNative();
        }
    }
    const bool javaStarted = context.isValid() && QJniObject::callStaticMethod<jboolean>(
        JavaClass, "initialize", "(Landroid/content/Context;)Z", context.object<jobject>());
    environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    __android_log_print(ANDROID_LOG_INFO, "DevourClient",
        "code=572 event=diagnostics_started native=%u service=%u", started ? 1U : 0U, javaStarted ? 1U : 0U);
    if (started) diagnostics::record(diagnostics::Event::ProcessStarted, {
        {diagnostics::Field::VersionMajor, version::Major},
        {diagnostics::Field::VersionMinor, version::Minor},
        {diagnostics::Field::VersionPatch, version::Patch},
    });
}

bool AndroidDiagnostics::startNative() const
{
    return diagnostics::start(logOptions(directory_));
}

QString AndroidDiagnostics::state() const
{
    QJniEnvironment environment;
    const auto service = QJniObject::callStaticMethod<jint>(JavaClass, "logStatus", "()I");
    const bool exception = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    const auto native = diagnostics::status();
    if (exception || service == 2 || native.writeFailed) return QStringLiteral("write_failed");
    if (!native.active || service == 0) return QStringLiteral("unavailable");
    if (native.dropped > 0 || service == 3) return QStringLiteral("incomplete");
    return QStringLiteral("active");
}

QString AndroidDiagnostics::nativeSnapshot() const
{
    if (directory_.isEmpty()) return {};
    QString result;
    std::size_t remaining = MaximumNativeSnapshot;
    // Read only fixed files through the same anchor-safe bounded reader.
    // Most recent files have priority, and are displayed in creation order.
    QStringList tails;
    for (int index = 0; index < 4 && remaining > 0; ++index) {
        const auto name = index == 0 ? QStringLiteral("diagnostic-current.jsonl")
            : QStringLiteral("diagnostic-%1.jsonl").arg(index);
        const auto data = profile::storage::readFileBounded(
            std::filesystem::path(QDir(directory_).filePath(name).toStdString()), 512U * 1024U);
        if (!data.loaded()) continue;
        auto tail = QByteArray(reinterpret_cast<const char*>(data.bytes.data()),
            static_cast<qsizetype>(data.bytes.size()));
        if (static_cast<std::size_t>(tail.size()) > remaining) {
            tail = tail.right(static_cast<qsizetype>(remaining));
            const auto newline = tail.indexOf('\n');
            tail = newline >= 0 ? tail.mid(newline + 1) : QByteArray{};
        }
        remaining -= static_cast<std::size_t>(tail.size());
        tails.prepend(QString::fromUtf8(tail));
    }
    for (const auto& tail : tails) result += tail;
    return result;
}

void AndroidDiagnostics::refresh()
{
    QJniEnvironment environment;
    snapshot_ = nativeSnapshot();
    const auto service = QJniObject::callStaticObjectMethod(JavaClass,
        "readSnapshot", "()Ljava/lang/String;");
    if (!environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) && service.isValid()) {
        snapshot_ += service.toString();
    }
    emit changed();
}

bool AndroidDiagnostics::share()
{
    QJniEnvironment environment;
    const auto context = applicationContext();
    if (!context.isValid()) return false;
    const auto native = QJniObject::fromString(nativeSnapshot());
    const bool accepted = QJniObject::callStaticMethod<jboolean>(JavaClass, "share",
        "(Landroid/content/Context;Ljava/lang/String;)Z", context.object<jobject>(), native.object<jstring>());
    const bool exception = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    return accepted && !exception;
}

bool AndroidDiagnostics::erase()
{
    bool erased = true;
    if (!directory_.isEmpty()) {
        diagnostics::stop();
        erased = diagnostics::erase(logOptions(directory_));
        (void)startNative();
    }
    QJniEnvironment environment;
    const auto context = applicationContext();
    const bool service = context.isValid() && QJniObject::callStaticMethod<jboolean>(
        JavaClass, "erase", "(Landroid/content/Context;)Z", context.object<jobject>());
    const bool exception = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    snapshot_.clear();
    emit changed();
    return erased && service && !exception;
}
} // namespace devour::app
