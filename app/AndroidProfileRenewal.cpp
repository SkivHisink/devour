#include "app/AndroidProfileRenewal.h"

#if defined(__ANDROID__)

#include "app/ApplicationVersion.h"
#include "profile/ClientStoragePaths.h"

#include <QJniEnvironment>
#include <QJniObject>
#include <QScopeGuard>
#include <QTimer>
#include <QtCore/private/qandroidextras_p.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <string_view>
#include <vector>

namespace devour::app {
namespace {

constexpr auto JavaClass = "app/devour/client/DevourProfileRenewalService";
constexpr std::size_t RequestBytes = 128U;

void wipeJavaArray(QJniEnvironment& environment, jbyteArray array)
{
    if (!array) return;
    const auto size = environment->GetArrayLength(array);
    if (!environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) && size > 0) {
        const std::array<jbyte, 4096> zeros{};
        for (jsize offset = 0; offset < size;) {
            const auto count = std::min(size - offset, static_cast<jsize>(zeros.size()));
            environment->SetByteArrayRegion(array, offset, count, zeros.data());
            if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)) break;
            offset += count;
        }
    }
    environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
}

void renewOnce()
{
    QJniEnvironment environment;
    const auto requestArray = QJniObject::callStaticObjectMethod(
        JavaClass, "request", "()[B");
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || !requestArray.isValid())
        return;
    const auto request = requestArray.object<jbyteArray>();
    const auto size = environment->GetArrayLength(request);
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) ||
        static_cast<std::size_t>(size) != RequestBytes) {
        wipeJavaArray(environment, request);
        return;
    }
    jbyteArray result = nullptr;
    const auto wipeArrays = qScopeGuard([&environment, request, &result] {
        wipeJavaArray(environment, result);
        wipeJavaArray(environment, request);
        if (result) environment->DeleteLocalRef(result);
    });
    // Keep both representations bounded and mutable. Neither a handoff nor a
    // credential is converted to a Java String or passed through an Intent.
    std::vector<std::uint8_t> copied(static_cast<std::size_t>(size));
    environment->GetByteArrayRegion(request, 0, size, reinterpret_cast<jbyte*>(copied.data()));
    const bool copyFailed = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    profile::SecretBytes bytes(std::move(copied));
    if (copyFailed) {
        wipeJavaArray(environment, request);
        return;
    }
    std::optional<AndroidProfileRenewalPlan> renewed;
    try {
        renewed = prepareAndroidProfileRenewal(bytes.bytes(), {
            .deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30),
        });
    } catch (...) {
        // The service keeps its old signed lease and consumes the failed
        // attempt. Its next finite schedule point remains authoritative.
    }
    if (renewed) {
        const auto resultSize = static_cast<jsize>(renewed->bytes.size());
        result = environment->NewByteArray(resultSize);
        if (result) environment->SetByteArrayRegion(result, 0, resultSize,
            reinterpret_cast<const jbyte*>(renewed->bytes.bytes().data()));
        if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)) {
            wipeJavaArray(environment, result);
            if (result) environment->DeleteLocalRef(result);
            result = nullptr;
        }
    }
    QJniObject::callStaticMethod<jboolean>(JavaClass, "complete", "([B[B)Z", request, result);
    environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
}

} // namespace

bool isAndroidProfileRenewalInvocation(const int argc, char* argv[]) noexcept
{
    for (int index = 1; index < argc; ++index) {
        if (argv[index] && std::string_view(argv[index]) == "--profile-renewal") return true;
    }
    return false;
}

int runAndroidProfileRenewal(int argc, char* argv[])
{
    QAndroidService application(argc, argv);
    QCoreApplication::setOrganizationName(QString::fromLatin1(profile::storage::ClientOrganization.data()));
    QCoreApplication::setApplicationName(QString::fromLatin1(profile::storage::ClientApplication.data()));
    QCoreApplication::setApplicationVersion(QString::fromLatin1(version::Display.data(),
        static_cast<qsizetype>(version::Display.size())));
    QTimer::singleShot(0, &application, [&application] {
        renewOnce();
        QJniEnvironment environment;
        QJniObject::callStaticMethod<void>(JavaClass, "finished", "()V");
        environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
        application.quit();
    });
    return application.exec();
}

} // namespace devour::app

#endif
