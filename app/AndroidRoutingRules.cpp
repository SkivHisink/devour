#include "app/AndroidRoutingRules.h"

#if defined(__ANDROID__)

#include "agent/RoutingRulesCodec.h"
#include "agent/TrafficJournal.h"

#include <QJniEnvironment>
#include <QJniObject>
#include <QCoreApplication>

#include <string>
#include <vector>

namespace devour::app {
namespace {

constexpr auto JavaClass = "app/devour/client/DevourRoutingRules";

QJniObject applicationContext()
{
    return QNativeInterface::QAndroidApplication::context();
}

class AndroidTrafficJournalClient final : public agent::ILocalAgentClient {
public:
    agent::LocalAgentCapabilities capabilities() override { return {}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    {
        return {.error = agent::LocalAgentError::CapabilityUnavailable};
    }

    std::optional<agent::TrafficJournalSnapshot> trafficJournal(const agent::TrafficJournalQuery& query) override
    {
        QJniEnvironment environment;
        const auto context = applicationContext();
        if (!context.isValid()) return std::nullopt;
        const jint setEnabled = query.setEnabled ? (*query.setEnabled ? 1 : 0) : -1;
        const auto array = QJniObject::callStaticObjectMethod(JavaClass, "trafficJournal",
            "(Landroid/content/Context;JI)[B", context.object<jobject>(),
            static_cast<jlong>(query.since), setEnabled);
        if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || !array.isValid())
            return std::nullopt;
        const auto bytes = array.object<jbyteArray>();
        const auto size = environment->GetArrayLength(bytes);
        if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || size <= 0 ||
            size > 1024 * 1024) return std::nullopt;
        std::vector<std::uint8_t> copied(static_cast<std::size_t>(size));
        environment->GetByteArrayRegion(bytes, 0, size, reinterpret_cast<jbyte*>(copied.data()));
        if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)) return std::nullopt;
        try {
            return agent::decodeTrafficJournalCbor(copied);
        } catch (...) {
            return std::nullopt;
        }
    }
};

} // namespace

bool publishAndroidRoutingRules(const std::optional<agent::SplitTunnelPolicy>& policy)
{
    QJniEnvironment environment;
    const auto context = applicationContext();
    if (!context.isValid()) return false;
    jbyteArray array = nullptr;
    if (policy && policy->routingRulesEnabled) {
        const agent::RoutingRulesDocument document{.final = policy->routingFinal, .rules = policy->routingRules};
        const auto json = agent::exportRoutingRulesJson(document);
        array = environment->NewByteArray(static_cast<jsize>(json.size()));
        if (!array || environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)) return false;
        environment->SetByteArrayRegion(array, 0, static_cast<jsize>(json.size()),
            reinterpret_cast<const jbyte*>(json.data()));
        if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)) {
            environment->DeleteLocalRef(array);
            return false;
        }
    }
    const bool published = QJniObject::callStaticMethod<jboolean>(JavaClass, "publish",
        "(Landroid/content/Context;[B)Z", context.object<jobject>(), array);
    const bool failed = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    if (array) environment->DeleteLocalRef(array);
    return published && !failed;
}

bool androidRoutingRulesActive()
{
    QJniEnvironment environment;
    const auto context = applicationContext();
    if (!context.isValid()) return false;
    const bool active = QJniObject::callStaticMethod<jboolean>(JavaClass, "active",
        "(Landroid/content/Context;)Z", context.object<jobject>());
    // An unreadable state is treated as rules on: the caller then refuses a
    // non-Xray engine rather than risking a silent full tunnel.
    return environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || active;
}

std::function<std::unique_ptr<agent::ILocalAgentClient>()> makeAndroidTrafficJournalClientFactory()
{
    return [] { return std::make_unique<AndroidTrafficJournalClient>(); };
}

} // namespace devour::app

#endif
