#include "control/RuntimePresentationSnapshot.h"
#include "control/RuntimePresentationTranslations.h"
#include "client_runtime/RuntimePresentationView.h"
#include "client_runtime/ClientKeyPool.h"
#include "profile/ServerDescriptionJson.h"
#include "profile/ServerDirectoryMetadata.h"
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMetaProperty>
#include <QLocale>
#include <QSet>
#include <cmath>
#include <limits>
namespace devour::control {
namespace {
struct Field { const char* scope; const char* name; const char* type; };
constexpr Field Fields[]{
    {"","poolSourceActive","bool"},
    {"","poolConnectionPending","bool"},
    {"","selectedPoolKeyId","QString"},
    {"","selectedPoolProtocol","QString"},
    {"","selectedPoolServerLabel","QString"},
    {"","applicationResetBusy","bool"},
    {"","applicationResetError","QString"},
    {"","windowVisible","bool"},
    {"","unavailableProtocolMessages","QStringList"},
    {"","translationRevision","quint32"},
    {"","connectionState","QString"},
    {"","activeCandidateId","QString"},
    {"","activeEntryCode","QString"},
    {"","activeProtocol","QString"},
    {"","activePublicProtocol","QString"},
    {"","activeRouteSummary","QString"},
    {"","activeProtocolName","QString"},
    {"","standbyState","QString"},
    {"","nameRulesDnsState","nameRulesDnsState"},
    {"","standbyProofAgeMilliseconds","double"},
    {"","standbyProofState","QString"},
    {"","standbyProofKind","standbyProofKind"},
    {"","standbyLastProofError","quint32"},
    {"","standbyUnavailableReason","QString"},
    {"","standbyErrorCode","QString"},
    {"","standbyRouteSummary","QString"},
    {"","standbyEligibleCandidateCount","int"},
    {"","connectionProgress","QString"},
    {"","online","bool"},
    {"","sessionReceivedBytes","double"},
    {"","sessionSentBytes","double"},
    {"","trafficCountersAvailable","bool"},
    {"","automaticBackupAvailable","bool"},
    {"","egressCheckFailing","bool"},
    {"","busy","bool"},
    {"","stopping","bool"},
    {"","stopRetryAvailable","bool"},
    {"","automaticReconnectSeconds","int"},
    {"","offlineProtected","bool"},
    {"","prototypeProtectionEnabled","bool"},
    {"","protectionState","QString"},
    {"","trafficProtected","bool"},
    {"","tunnelPaths","QVariantList"},
    {"","canStart","bool"},
    {"","startUnavailableReason","QString"},
    {"","canDisconnect","bool"},
    {"","desktopRestorePending","bool"},
    {"","startupConnectBlocked","bool"},
    {"","canRetry","bool"},
    {"","demoMode","bool"},
    {"","clientPolicyAvailable","bool"},
    {"","clientPolicyBusy","bool"},
    {"","clientPolicyFresh","bool"},
    {"","clientPolicyRestricted","bool"},
    {"","clientPolicyUpdateRecommended","bool"},
    {"","clientPolicyMinimumVersion","QString"},
    {"","clientPolicyRecommendedVersion","QString"},
    {"","clientPolicyError","QString"},
    {"","devicePairing","QVariantMap"},
    {"","protectionRecoveryMessage","QString"},
    {"","protectionRecoveryBusy","bool"},
    {"","diagnosticsState","QString"},
    {"","openVpnLanAvailable","bool"},
    {"","openVpnLanParentReady","bool"},
    {"","openVpnLanBusy","bool"},
    {"","openVpnLanConnected","bool"},
    {"","openVpnLanCleanupRequired","bool"},
    {"","openVpnLanProtectionRetained","bool"},
    {"","openVpnLanState","QString"},
    {"","openVpnLanError","QString"},
    {"","openVpnLanRoutes","QStringList"},
    {"","openVpnComponentState","QString"},
    {"","openVpnLegacyVersion","QString"},
    {"","openVpnUnavailableReason","QString"},
    {"","clientLifecycleConfigured","bool"},
    {"","clientLifecycleBusy","bool"},
    {"","clientServiceStarting","bool"},
    {"","clientLifecycleState","QString"},
    {"","clientLifecycleError","QString"},
    {"","homeActionError","QString"},
    {"","clientProfileReady","bool"},
    {"","clientCanImportProfile","bool"},
    {"","clientProfileImportState","QString"},
    {"","clientProfileImportError","QString"},
    {"","clientProfileImportRequest","QString"},
    {"","clientNeedsAccessKey","bool"},
    {"","clientRecoverable","bool"},
    {"","clientAccounts","QVariantList"},
    {"","friendInviteTrialStatusSupported","bool"},
    {"","applicationInviteRedemptionSupported","bool"},
    {"","clientCanSwitchAccount","bool"},
    {"","clientAccountError","QString"},
    {"","canResetLocalKeys","bool"},
    {"","clientCanDeactivate","bool"},
    {"","clientPendingDeactivation","bool"},
    {"","clientCatalogBusy","bool"},
    {"","clientCatalogReady","bool"},
    {"","clientCatalogError","QString"},
    {"","clientCatalogSource","QString"},
    {"","clientCatalogScheduleError","QString"},
    {"","clientCatalogProtocols","QStringList"},
    {"","managedProtocolPin","QString"},
    {"","routePreferenceError","QString"},
    {"","routeValidationContext","QString"},
    {"","otherVpnName","QString"},
    {"","connectionFailure","QString"},
    {"","eligibleCandidateCount","int"},
    {"","entryServers","QVariantList"},
    {"","exitRegion","QString"},
    {"","temporaryExitRegion","QString"},
    {"","subscription","QVariantMap"},
    {"","exits","QVariantMap"},
    {"","exitSwitchElapsedSeconds","int"},
    {"keyPool","keys","QVariantList"},
    {"keyPool","busy","bool"},
    {"keyPool","available","bool"},
    {"keyPool","error","QString"},
    {"keyPool.installer","busy","bool"},
    {"keyPool.installer","awaitingHostKey","bool"},
    {"keyPool.installer","fingerprint","QString"},
    {"keyPool.installer","target","QString"},
    {"keyPool.installer","stage","QString"},
    {"keyPool.installer","error","QString"},
    {"keyPool.installer","remoteMayHaveChanged","bool"},
    {"keyPool.installer","succeeded","bool"},
    {"keyPool.installer","importedKeys","int"},
    {"metadataController","notices","QVariantList"},
    {"metadataController","services","QVariantList"},
    {"metadataController","enabled","bool"},
    {"metadataController","busy","bool"},
    {"metadataController","locale","QString"},
    {"metadataController","noticesError","QString"},
    {"metadataController","statusError","QString"},
    {"metadataController","dismissalError","QString"},
    {"devicesController","devices","QVariantList"},
    {"devicesController","busy","bool"},
    {"devicesController","fresh","bool"},
    {"devicesController","pending","bool"},
    {"devicesController","message","QString"},
    {"devicesController","deviceLimit","int"},
    {"devicesController","confirmationToken","QString"},
    {"devicesController","pendingDiscardToken","QString"},
    {"devicesController","offered","bool"},
    {"localNetworkController","networks","QVariantList"},
    {"localNetworkController","busy","bool"},
    {"localNetworkController","enabled","bool"},
    {"localNetworkController","available","bool"},
    {"localNetworkController","offered","bool"},
    {"localNetworkController","message","QString"},
    {"localNetworkController","invite","QString"},
    {"localNetworkController","ownSource","bool"},
    {"localNetworkController","sourceLabel","QString"},
    {"localNetworkController","sourceBinding","QString"},
    {"localNetworkController","ownEntryCode","QString"},
    {"localNetworkController","routeUpdatePending","bool"},
    {"localNetworkController","routesExpired","bool"},
    {"localNetworkController","ownedRoomLimit","int"},
    {"localNetworkController","savedMembershipLimit","int"},
    {"localNetworkController","ownedRooms","int"},
    {"localNetworkController","savedMemberships","int"},
    {"localNetworkController","tariffExempt","bool"},
    {"localNetworkController","limitsKnown","bool"},
    {"localNetworkController","refreshRequired","bool"},
    {"localNetworkController","activationSupported","bool"},
    {"localNetworkController","renameSupported","bool"},
    {"subscriptionController","subscription","QVariantMap"},
    {"subscriptionController","enabled","bool"},
    {"subscriptionController","busy","bool"},
    {"subscriptionController","locale","QString"},
    {"subscriptionController","renewAvailable","bool"},
    {"subscriptionController","error","QString"},
    {"subscriptionController","notificationError","QString"},
    {"subscriptionController","reminder","QVariantMap"},
    {"diagnosticsController","state","QString"},
    {"diagnosticsController","busy","bool"},
    {"diagnosticsController","checking","bool"},
    {"diagnosticsController","sending","bool"},
    {"diagnosticsController","stages","QVariantList"},
    {"diagnosticsController","runningStage","QString"},
    {"diagnosticsController","preview","QString"},
    {"diagnosticsController","previewRevision","QString"},
    {"diagnosticsController","previewAvailable","bool"},
    {"diagnosticsController","consent","bool"},
    {"diagnosticsController","includeCounters","bool"},
    {"diagnosticsController","canCheck","bool"},
    {"diagnosticsController","canPreparePreview","bool"},
    {"diagnosticsController","canSend","bool"},
    {"diagnosticsController","canRetry","bool"},
    {"diagnosticsController","canCancel","bool"},
    {"diagnosticsController","canDiscardPending","bool"},
    {"diagnosticsController","pending","bool"},
    {"diagnosticsController","ticket","QString"},
    {"diagnosticsController","retentionUntil","QVariant"},
    {"diagnosticsController","receiptHistorical","bool"},
    {"diagnosticsController","canCopyTicket","bool"},
    {"diagnosticsController","error","QString"},
    {"protectionController","available","bool"},
    {"protectionController","busy","bool"},
    {"protectionController","refreshing","bool"},
    {"protectionController","mode","QString"},
    {"protectionController","phase","QString"},
    {"protectionController","protectedObserved","bool"},
    {"protectionController","remainingPauseSeconds","int"},
    {"protectionController","pauseAllowed","bool"},
    {"protectionController","modeChangeAllowed","bool"},
    {"protectionController","disableBlockingAllowed","bool"},
    {"protectionController","strictModeAllowed","bool"},
    {"protectionController","resumeAllowed","bool"},
    {"protectionController","releaseAllowed","bool"},
    {"protectionController","reattachAllowed","bool"},
    {"protectionController","safeMode","bool"},
    {"protectionController","recoveryRequired","bool"},
    {"protectionController","lanRestoreRequired","bool"},
    {"protectionController","profileExpired","bool"},
    {"protectionController","errorMessage","QString"},
    {"protectionController","generationValue","QVariant"},
    {"protectionController","consentRevision","QString"},
    {"updateController","phase","QString"},
    {"updateController","version","QString"},
    {"updateController","notes","QString"},
    {"updateController","errorMessage","QString"},
    {"updateController","consentToken","QString"},
    {"updateController","signatureExplanation","QString"},
    {"updateController","busy","bool"},
    {"updateController","downloadAllowed","bool"},
    {"updateController","installAllowed","bool"},
    {"updateController","retryAllowed","bool"},
    {"updateController","productionInstallSupported","bool"},
    {"updateController","progress","double"},
    {"updateDiscoveryController","available","bool"},
    {"updateDiscoveryController","version","QString"},
    {"updateDiscoveryController","busy","bool"},
    {"updateDiscoveryController","errorCode","QString"},
    {"windowsUsersController","users","QVariantList"},
    {"windowsUsersController","administrator","bool"},
    {"windowsUsersController","capabilityAvailable","bool"},
    {"windowsUsersController","busy","bool"},
    {"windowsUsersController","pendingConfirmation","bool"},
    {"windowsUsersController","pendingSid","QString"},
    {"windowsUsersController","pendingDisplayName","QString"},
    {"windowsUsersController","pendingAllow","bool"},
    {"windowsUsersController","message","QString"},
    {"windowsUsersController","confirmationToken","QString"},
};
constexpr Field Nested[]{
    {"tunnelPaths","candidateId","QString"},
    {"tunnelPaths","label","QString"},
    {"tunnelPaths","state","QString"},
    {"entryServers","code","QString"},
    {"entryServers","displayName","QString"},
    {"entryServers","city","QString"},
    {"entryServers","countryCode","serverCountryCode"},
    {"entryServers","pingHost","serverPingHost"},
    {"entryServers","description","QString"},
    {"entryServers","descriptionTranslations","serverDescription"},
    {"entryServers","protocols","QStringList"},
    {"clientAccounts","id","QString"},
    {"clientAccounts","title","QString"},
    {"clientAccounts","region","QString"},
    {"clientAccounts","ordinal","int"},
    {"clientAccounts","enrolled","bool"},
    {"clientAccounts","active","bool"},
    {"clientAccounts","expiresAt","date"},
    {"devicePairing","busy","bool"},
    {"devicePairing","available","bool"},
    {"devicePairing","state","QString"},
    {"devicePairing","fingerprint","QString"},
    {"devicePairing","expiresAt","QString"},
    {"devicePairing","error","QString"},
    {"exits","available","bool"},
    {"exits","source","QString"},
    {"exits","refreshing","bool"},
    {"exits","busy","bool"},
    {"exits","pendingCode","QString"},
    {"exits","chooseEntry","bool"},
    {"exits","chooseExit","bool"},
    {"exits","error","QString"},
    {"exits","mode","QString"},
    {"exits","chosenCode","QString"},
    {"exits","blocked","QString"},
    {"exits","current","QString"},
    {"exits","planEntryCount","int"},
    {"exits","options","QVariantList"},
    {"exits.options","code","QString"},
    {"exits.options","region","QString"},
    {"exits.options","entryPings","QVariantList"},
    {"exits.options.entryPings","entry","QString"},
    {"exits.options.entryPings","rttMs","int"},
    {"exits.options","label","QString"},
    {"exits.options","description","QString"},
    {"exits.options","descriptionTranslations","serverDescription"},
    {"exits.options","entryCount","int"},
    {"exits.options","limited","bool"},
    {"exits.options","locked","bool"},
    {"exits.options","exact","bool"},
    {"exits.options","compatible","bool"},
    {"subscription","available","bool"},
    {"subscription","signed","bool"},
    {"subscription","fresh","bool"},
    {"subscription","busy","bool"},
    {"subscription","renewAvailable","bool"},
    {"subscription","stale","bool"},
    {"subscription","paidExpired","bool"},
    {"subscription","autoRenew","bool"},
    {"subscription","unlimited","bool"},
    {"subscription","overLimit","bool"},
    {"subscription","graceUntil","date"},
    {"subscription","asOf","date"},
    {"subscription","expiresAt","date"},
    {"subscription","metadataExpiresAt","date"},
    {"subscription","deviceLimit","int?"},
    {"subscription","entitlementState","QString"},
    {"subscription","reminderStage","QString"},
    {"subscription","error","QString"},
    {"subscription","notificationError","QString"},
    {"subscription","title","QString"},
    {"subscription","usedBytes","double"},
    {"subscription","deviceUsedBytes","double"},
    {"subscription","limitBytes","double"},
    {"subscription","trafficFraction","double"},
    {"keyPool.keys","serverId","QString"},
    {"keyPool.keys","keyId","QString"},
    {"keyPool.keys","label","QString"},
    {"keyPool.keys","serverLabel","QString"},
    {"keyPool.keys","protocol","QString"},
    {"metadataController.notices","id","QString"},
    {"metadataController.notices","revision","QString"},
    {"metadataController.notices","severity","QString"},
    {"metadataController.notices","text","QString"},
    {"metadataController.notices","actionAvailable","bool"},
    {"metadataController.services","role","QString"},
    {"metadataController.services","protocol","QString"},
    {"metadataController.services","state","QString"},
    {"devicesController.devices","id","QString"},
    {"devicesController.devices","name","QString"},
    {"devicesController.devices","platform","QString"},
    {"devicesController.devices","state","QString"},
    {"devicesController.devices","lastApiSeenAt","QString"},
    {"devicesController.devices","lastConnectedAt","QString"},
    {"devicesController.devices","appVersion","QString"},
    {"devicesController.devices","trafficUsed","QString"},
    {"devicesController.devices","trafficTotal","QString"},
    {"devicesController.devices","thisDevice","bool"},
    {"devicesController.devices","subscriptionObservation","bool"},
    {"devicesController.devices","canRename","bool"},
    {"devicesController.devices","canRevoke","bool"},
    {"devicesController.devices","renameOffered","bool"},
    {"devicesController.devices","revokeOffered","bool"},
    {"localNetworkController.networks","id","QString"},
    {"localNetworkController.networks","name","QString"},
    {"localNetworkController.networks","entryCode","QString"},
    {"localNetworkController.networks","owner","bool"},
    {"localNetworkController.networks","active","bool"},
    {"localNetworkController.networks","onlineStatusKnown","bool"},
    {"localNetworkController.networks","onlineMembers","int"},
    {"localNetworkController.networks","members","QVariantList"},
    {"localNetworkController.networks.members","id","QString"},
    {"localNetworkController.networks.members","name","QString"},
    {"localNetworkController.networks.members","addresses","QStringList"},
    {"localNetworkController.networks.members","active","bool"},
    {"localNetworkController.networks.members","online","bool"},
    {"localNetworkController.networks.members","onlineKnown","bool"},
    {"localNetworkController.networks.members","available","bool"},
    {"localNetworkController.networks.members","thisDevice","bool"},
    {"subscriptionController.reminder","available","bool"},
    {"subscriptionController.reminder","stage","QString"},
    {"diagnosticsController.stages","stage","QString"},
    {"diagnosticsController.stages","result","QString"},
    {"diagnosticsController.stages","reason","QString"},
    {"diagnosticsController.stages","durationMs","int?"},
    {"windowsUsersController.users","sid","QString"},
    {"windowsUsersController.users","displayName","QString"},
    {"windowsUsersController.users","allowed","bool"},
    {"windowsUsersController.users","canAllow","bool"},
    {"windowsUsersController.users","canRemove","bool"},
    {"subscriptionController.subscription","available","bool"},
    {"subscriptionController.subscription","signed","bool"},
    {"subscriptionController.subscription","fresh","bool"},
    {"subscriptionController.subscription","busy","bool"},
    {"subscriptionController.subscription","renewAvailable","bool"},
    {"subscriptionController.subscription","stale","bool"},
    {"subscriptionController.subscription","paidExpired","bool"},
    {"subscriptionController.subscription","autoRenew","bool"},
    {"subscriptionController.subscription","unlimited","bool"},
    {"subscriptionController.subscription","overLimit","bool"},
    {"subscriptionController.subscription","graceUntil","date"},
    {"subscriptionController.subscription","asOf","date"},
    {"subscriptionController.subscription","expiresAt","date"},
    {"subscriptionController.subscription","metadataExpiresAt","date"},
    {"subscriptionController.subscription","deviceLimit","int?"},
    {"subscriptionController.subscription","entitlementState","QString"},
    {"subscriptionController.subscription","reminderStage","QString"},
    {"subscriptionController.subscription","error","QString"},
    {"subscriptionController.subscription","notificationError","QString"},
    {"subscriptionController.subscription","title","QString"},
    {"subscriptionController.subscription","usedBytes","double"},
    {"subscriptionController.subscription","deviceUsedBytes","double"},
    {"subscriptionController.subscription","limitBytes","double"},
    {"subscriptionController.subscription","trafficFraction","double"},
};
QString path(const QString& scope,const QString& name) { return scope.isEmpty()?name:scope+"."+name; }
QString safeText(QString value) {
    const auto lower=value.toCaseFolded();
    for(const auto* marker:{"-----begin","password=","private_key=","privatekey=","token=","wg://","vless://","vmess://","ss://"})
        if(lower.contains(QLatin1String(marker))) return QStringLiteral("[redacted]");
    for(auto& c:value) if((c.unicode()<0x20 && c!=u'\n' && c!=u'\t') || (c.unicode()>=0x7f && c.unicode()<=0x9f)) c=QChar(0xfffd);
    return value;
}
QJsonValue encode(const QVariant& value) {
    if(!value.isValid() || value.isNull()) return QJsonValue(QJsonValue::Null);
    if(value.metaType()==QMetaType::fromType<QDateTime>()) return QJsonObject{{"$date",value.toDateTime().toString(Qt::ISODateWithMs)}};
    if(value.metaType()==QMetaType::fromType<qulonglong>()) return QJsonObject{{"$uint64",QString::number(value.toULongLong())}};
    if(value.metaType()==QMetaType::fromType<QVariantMap>()) {
        QJsonObject out;const auto values=value.toMap();for(auto i=values.begin();i!=values.end();++i)out.insert(i.key(),encode(i.value()));return out;
    }
    if(value.metaType()==QMetaType::fromType<QVariantList>()) {
        QJsonArray out;for(const auto& item:value.toList())out.append(encode(item));return out;
    }
    return QJsonValue::fromVariant(value);
}
bool decimal(const QJsonValue& value) {
    if(!value.isString())return false;bool ok=false;const auto text=value.toString();const auto number=text.toULongLong(&ok);
    return ok && QString::number(number)==text;
}
bool projectValue(const QJsonValue&,const QString&,const QString&,QJsonValue*);
bool projectMap(const QJsonObject& input,const QString& scope,bool nested,QJsonObject* out) {
    const auto project=[&](const auto& fields) {
        for(const auto& field:fields) {
            if(scope!=QLatin1String(field.scope) || !input.contains(QLatin1String(field.name)))continue;
            if((scope=="localNetworkController" && QLatin1String(field.name)=="invite") ||
                (scope.isEmpty() && QLatin1String(field.name)=="clientProfileImportRequest"))continue;
            QJsonValue value;if(!projectValue(input.value(QLatin1String(field.name)),QLatin1String(field.type),path(scope,QLatin1String(field.name)),&value))return false;
            out->insert(QLatin1String(field.name),value);
        }return true;
    };
    return nested?project(Nested):project(Fields);
}
bool projectValue(const QJsonValue& input,const QString& type,const QString& scope,QJsonValue* out) {
    if(type=="bool") { if(!input.isBool())return false;*out=input;return true; }
    if (type == "serverDescription") {
        const auto translations = input.toObject();
        if (translations.isEmpty() || translations.size() > 8) return false;
        const auto bytes = QJsonDocument(QJsonObject{{"description", translations}}).toJson(QJsonDocument::Compact);
        if (bytes.size() > 4096) return false;
        const auto parsed = nlohmann::json::parse(bytes.constBegin(), bytes.constEnd(), nullptr, false);
        profile::ServerDescription description;
        if (parsed.is_discarded() || !profile::readServerDescription(parsed, description)) return false;
        QJsonObject safe;
        for (auto it = translations.begin(); it != translations.end(); ++it) {
            safe.insert(it.key(), safeText(it.value().toString()));
        }
        *out = safe;
        return true;
    }
    if (type == "nameRulesDnsState") {
        constexpr auto maximum = static_cast<int>(agent::LocalAgentNameRulesDnsState::ProtectedDnsUnavailable);
        const auto state = input.toInt(-1);
        if (state < 0 || state > maximum) return false;
        *out = state;
        return true;
    }
    if (type == "standbyProofKind") {
        const auto kind = input.toString();
        if (kind != "none" && kind != "https" && kind != "bound_udp_dns") return false;
        *out = input;
        return true;
    }
    if (type == "serverCountryCode" || type == "serverPingHost") {
        if (!input.isString() || input.toString().size() > 253) return false;
        const auto text = input.toString().toStdString();
        const bool valid = type == "serverCountryCode" ? profile::isServerCountryCode(text)
            : profile::isServerPingHost(text);
        if (!valid) return false;
        *out = input;
        return true;
    }
    if(type=="QString") {
        const auto maximum=scope=="diagnosticsController.preview"?32768:4096;
        if(!input.isString() || input.toString().size()>maximum)return false;*out=safeText(input.toString());return true;
    }
    if(type=="double" || type=="int" || type=="quint32" || type=="int?") {
        if(type=="int?" && input.isNull()){*out=input;return true;}
        if(!input.isDouble() || !std::isfinite(input.toDouble()))return false;
        const auto value=input.toDouble();
        if(type!="double" && (std::floor(value)!=value || value<(type=="quint32"?0.0:double(std::numeric_limits<int>::min())) ||
            value>(type=="quint32"?double(std::numeric_limits<quint32>::max()):double(std::numeric_limits<int>::max()))))return false;
        *out=input;return true;
    }
    if(type=="date" || type=="QVariant") {
        if(input.isNull()){*out=input;return true;}
        if(!input.isObject())return false;const auto object=input.toObject();
        if(type=="QVariant" && object.size()==1 && decimal(object.value("$uint64"))){*out=object;return true;}
        if(object.size()!=1 || !object.value("$date").isString() || object.value("$date").toString().size()>64 ||
            !QDateTime::fromString(object.value("$date").toString(),Qt::ISODateWithMs).isValid())return false;
        *out=object;return true;
    }
    if(type=="QStringList" || type=="QVariantList") {
        if(!input.isArray() || input.toArray().size()>512)return false;QJsonArray array;
        for(const auto& item:input.toArray()) {
            QJsonValue projected;
            if(type=="QStringList") {if(!projectValue(item,"QString",scope,&projected))return false;}
            else {if(!item.isObject())return false;QJsonObject object;if(!projectMap(item.toObject(),scope,true,&object))return false;projected=object;}
            array.append(projected);
        }*out=array;return true;
    }
    if(type=="QVariantMap") {
        if(!input.isObject())return false;QJsonObject object;if(!projectMap(input.toObject(),scope,true,&object))return false;*out=object;return true;
    }
    return false;
}
QVariant decode(const QJsonValue& value) {
    if(value.isNull())return {};
    if(value.isObject()) {
        const auto object=value.toObject();
        if(object.contains("$date"))return QDateTime::fromString(object.value("$date").toString(),Qt::ISODateWithMs);
        if(object.contains("$uint64"))return QVariant::fromValue<qulonglong>(object.value("$uint64").toString().toULongLong());
        QVariantMap out;for(auto i=object.begin();i!=object.end();++i)out.insert(i.key(),decode(i.value()));return out;
    }
    if(value.isArray()) {QVariantList out;for(const auto& item:value.toArray())out.append(decode(item));return out;}
    return value.toVariant();
}
QVariant decodeKnown(const QJsonValue& input,const QString& type,const QString& scope)
{
    if(type=="QStringList") { QStringList out;for(const auto& value:input.toArray())out.append(value.toString());return out; }
    if(type=="int" || type=="int?")return input.isNull()?QVariant{}:QVariant(input.toInt());
    if(type=="quint32")return input.toVariant().toUInt();
    if(type=="QVariantMap" || type=="QVariantList") {
        const auto map=[&](const QJsonObject& object) {
            QVariantMap out;
            for(const auto& field:Nested)if(scope==QLatin1String(field.scope) && object.contains(QLatin1String(field.name)))
                out.insert(QLatin1String(field.name),decodeKnown(object.value(QLatin1String(field.name)),QLatin1String(field.type),path(scope,QLatin1String(field.name))));
            return out;
        };
        if(type=="QVariantMap")return map(input.toObject());
        QVariantList out;for(const auto& value:input.toArray())out.append(map(value.toObject()));return out;
    }
    return decode(input);
}
QVariantMap values(const QJsonObject& input,const QString& scope) {
    QVariantMap result;
    for(const auto& field:Fields)if(scope==QLatin1String(field.scope) && input.contains(QLatin1String(field.name))) {
        auto value=decodeKnown(input.value(QLatin1String(field.name)),QLatin1String(field.type),path(scope,QLatin1String(field.name)));const auto type=QLatin1String(field.type);
        if(type=="QStringList")value=value.toStringList();
        else if(type=="int")value=value.toInt();else if(type=="quint32")value=value.toUInt();
        result.insert(QLatin1String(field.name),value);
    }return result;
}
}
QJsonObject captureRuntimePresentation(const app::ClientOrchestrator& runtime) {
    app::RuntimePresentationView view(runtime);QJsonObject properties,models;
    properties.insert("poolSourceActive",encode(runtime.poolSourceActive()));
    properties.insert("poolConnectionPending",encode(runtime.poolConnectionPending()));
    properties.insert("selectedPoolKeyId",encode(runtime.selectedPoolKeyId()));
    properties.insert("selectedPoolProtocol",encode(runtime.selectedPoolProtocol()));
    properties.insert("selectedPoolServerLabel",encode(view.selectedPoolServerLabel()));
    properties.insert("applicationResetBusy",encode(runtime.applicationResetBusy()));
    properties.insert("applicationResetError",encode(runtime.applicationResetError()));
    properties.insert("windowVisible",encode(runtime.windowVisible()));
    properties.insert("unavailableProtocolMessages",encode(view.unavailableProtocolMessages()));
    properties.insert("translationRevision",encode(runtime.translationRevision()));
    properties.insert("connectionState",encode(runtime.connectionState()));
    properties.insert("activeCandidateId",encode(runtime.activeCandidateId()));
    properties.insert("activeEntryCode",encode(runtime.activeEntryCode()));
    properties.insert("activeProtocol",encode(runtime.activeProtocol()));
    properties.insert("activePublicProtocol",encode(runtime.activePublicProtocol()));
    properties.insert("activeRouteSummary",encode(view.activeRouteSummary()));
    properties.insert("activeProtocolName",encode(view.activeProtocolName()));
    properties.insert("standbyState",encode(runtime.standbyState()));
    properties.insert("nameRulesDnsState",static_cast<int>(runtime.nameRulesDnsState()));
    properties.insert("standbyProofAgeMilliseconds",encode(runtime.standbyProofAgeMilliseconds()));
    properties.insert("standbyProofState",encode(runtime.standbyProofState()));
    properties.insert("standbyProofKind",encode(runtime.standbyProofKind()));
    properties.insert("standbyLastProofError",encode(runtime.standbyLastProofError()));
    properties.insert("standbyUnavailableReason",encode(runtime.standbyUnavailableReason()));
    properties.insert("standbyErrorCode",encode(runtime.standbyErrorCode()));
    properties.insert("standbyRouteSummary",encode(view.standbyRouteSummary()));
    properties.insert("standbyEligibleCandidateCount",encode(runtime.standbyEligibleCandidateCount()));
    properties.insert("connectionProgress",encode(view.connectionProgress()));
    properties.insert("online",encode(runtime.online()));
    properties.insert("sessionReceivedBytes",encode(runtime.sessionReceivedBytes()));
    properties.insert("sessionSentBytes",encode(runtime.sessionSentBytes()));
    properties.insert("trafficCountersAvailable",encode(runtime.trafficCountersAvailable()));
    properties.insert("automaticBackupAvailable",encode(runtime.automaticBackupAvailable()));
    properties.insert("egressCheckFailing",encode(runtime.egressCheckFailing()));
    properties.insert("busy",encode(runtime.busy()));
    properties.insert("stopping",encode(runtime.stopping()));
    properties.insert("stopRetryAvailable",encode(runtime.stopRetryAvailable()));
    properties.insert("automaticReconnectSeconds",encode(runtime.automaticReconnectSeconds()));
    properties.insert("offlineProtected",encode(runtime.offlineProtected()));
    properties.insert("prototypeProtectionEnabled",encode(runtime.prototypeProtectionEnabled()));
    properties.insert("protectionState",encode(runtime.protectionState()));
    properties.insert("trafficProtected",encode(runtime.trafficProtected()));
    properties.insert("tunnelPaths",encode(view.tunnelPaths()));
    properties.insert("canStart",encode(runtime.canStart()));
    properties.insert("startUnavailableReason",encode(view.startUnavailableReason()));
    properties.insert("canDisconnect",encode(runtime.canDisconnect()));
    properties.insert("desktopRestorePending",encode(runtime.desktopRestorePending()));
    properties.insert("startupConnectBlocked",encode(runtime.startupConnectBlocked()));
    properties.insert("canRetry",encode(runtime.canRetry()));
    properties.insert("demoMode",encode(runtime.demoMode()));
    properties.insert("clientPolicyAvailable",encode(runtime.clientPolicyAvailable()));
    properties.insert("clientPolicyBusy",encode(runtime.clientPolicyBusy()));
    properties.insert("clientPolicyFresh",encode(runtime.clientPolicyFresh()));
    properties.insert("clientPolicyRestricted",encode(runtime.clientPolicyRestricted()));
    properties.insert("clientPolicyUpdateRecommended",encode(runtime.clientPolicyUpdateRecommended()));
    properties.insert("clientPolicyMinimumVersion",encode(runtime.clientPolicyMinimumVersion()));
    properties.insert("clientPolicyRecommendedVersion",encode(runtime.clientPolicyRecommendedVersion()));
    properties.insert("clientPolicyError",encode(runtime.clientPolicyError()));
    properties.insert("devicePairing",encode(runtime.devicePairing()));
    properties.insert("protectionRecoveryMessage",encode(view.protectionRecoveryMessage()));
    properties.insert("protectionRecoveryBusy",encode(runtime.protectionRecoveryBusy()));
    properties.insert("diagnosticsState",encode(runtime.diagnosticsState()));
    properties.insert("openVpnLanAvailable",encode(runtime.openVpnLanAvailable()));
    properties.insert("openVpnLanParentReady",encode(runtime.openVpnLanParentReady()));
    properties.insert("openVpnLanBusy",encode(runtime.openVpnLanBusy()));
    properties.insert("openVpnLanConnected",encode(runtime.openVpnLanConnected()));
    properties.insert("openVpnLanCleanupRequired",encode(runtime.openVpnLanCleanupRequired()));
    properties.insert("openVpnLanProtectionRetained",encode(runtime.openVpnLanProtectionRetained()));
    properties.insert("openVpnLanState",encode(runtime.openVpnLanState()));
    properties.insert("openVpnLanError",encode(runtime.openVpnLanError()));
    properties.insert("openVpnLanRoutes",encode(runtime.openVpnLanRoutes()));
    properties.insert("openVpnComponentState",encode(runtime.openVpnComponentState()));
    properties.insert("openVpnLegacyVersion",encode(runtime.openVpnLegacyVersion()));
    properties.insert("openVpnUnavailableReason",encode(runtime.openVpnUnavailableReason()));
    properties.insert("clientLifecycleConfigured",encode(runtime.clientLifecycleConfigured()));
    properties.insert("clientLifecycleBusy",encode(runtime.clientLifecycleBusy()));
    properties.insert("clientServiceStarting",encode(runtime.clientServiceStarting()));
    properties.insert("clientLifecycleState",encode(runtime.clientLifecycleState()));
    properties.insert("clientLifecycleError",encode(runtime.clientLifecycleError()));
    properties.insert("homeActionError",encode(view.homeActionError()));
    properties.insert("clientProfileReady",encode(runtime.clientProfileReady()));
    properties.insert("clientCanImportProfile",encode(runtime.clientCanImportProfile()));
    properties.insert("clientProfileImportState",encode(runtime.clientProfileImportState()));
    properties.insert("clientProfileImportError",encode(runtime.clientProfileImportError()));
    properties.insert("clientProfileImportRequest",encode(runtime.clientProfileImportRequest()));
    properties.insert("clientNeedsAccessKey",encode(runtime.clientNeedsAccessKey()));
    properties.insert("clientRecoverable",encode(runtime.clientRecoverable()));
    properties.insert("clientAccounts",encode(view.clientAccounts()));
    properties.insert("friendInviteTrialStatusSupported",encode(runtime.friendInviteTrialStatusSupported()));
    properties.insert("applicationInviteRedemptionSupported",encode(runtime.applicationInviteRedemptionSupported()));
    properties.insert("clientCanSwitchAccount",encode(runtime.clientCanSwitchAccount()));
    properties.insert("clientAccountError",encode(runtime.clientAccountError()));
    properties.insert("canResetLocalKeys",encode(runtime.canResetLocalKeys()));
    properties.insert("clientCanDeactivate",encode(runtime.clientCanDeactivate()));
    properties.insert("clientPendingDeactivation",encode(runtime.clientPendingDeactivation()));
    properties.insert("clientCatalogBusy",encode(runtime.clientCatalogBusy()));
    properties.insert("clientCatalogReady",encode(runtime.clientCatalogReady()));
    properties.insert("clientCatalogError",encode(runtime.clientCatalogError()));
    properties.insert("clientCatalogSource",encode(runtime.clientCatalogSource()));
    properties.insert("clientCatalogScheduleError",encode(runtime.clientCatalogScheduleError()));
    properties.insert("clientCatalogProtocols",encode(runtime.clientCatalogProtocols()));
    properties.insert("managedProtocolPin",encode(runtime.managedProtocolPin()));
    properties.insert("routePreferenceError",encode(runtime.routePreferenceError()));
    properties.insert("routeValidationContext",encode(runtime.routeValidationContext()));
    properties.insert("otherVpnName",encode(runtime.otherVpnName()));
    properties.insert("connectionFailure",encode(runtime.connectionFailure()));
    properties.insert("eligibleCandidateCount",encode(runtime.eligibleCandidateCount()));
    properties.insert("entryServers",encode(view.entryServers()));
    properties.insert("exitRegion",encode(runtime.exitRegion()));
    properties.insert("temporaryExitRegion",encode(view.temporaryExitRegion()));
    properties.insert("subscription",encode(view.subscription()));
    properties.insert("exits",encode(view.exits()));
    properties.insert("exitSwitchElapsedSeconds",encode(runtime.exitSwitchElapsedSeconds()));
    if(const auto* object=qobject_cast<const app::ClientKeyPool*>(runtime.keyPool())) {
        QJsonObject model{{"keys",encode(object->keys())},{"busy",encode(object->busy())},
            {"available",encode(object->available())},{"error",encode(object->error())}};
        models.insert("keyPool",model);
    }
    if(const auto* object=runtime.keyPool() ? runtime.keyPool()->property("installer").value<QObject*>() : nullptr) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("awaitingHostKey");index>=0) model.insert("awaitingHostKey",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("fingerprint");index>=0) model.insert("fingerprint",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("target");index>=0) model.insert("target",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("stage");index>=0) model.insert("stage",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("error");index>=0) model.insert("error",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("remoteMayHaveChanged");index>=0) model.insert("remoteMayHaveChanged",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("succeeded");index>=0) model.insert("succeeded",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("importedKeys");index>=0) model.insert("importedKeys",encode(object->metaObject()->property(index).read(object)));
        models.insert("keyPool.installer",model);
    }
    if(const auto* object=runtime.metadataController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("notices");index>=0) model.insert("notices",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("services");index>=0) model.insert("services",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("enabled");index>=0) model.insert("enabled",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("locale");index>=0) model.insert("locale",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("noticesError");index>=0) model.insert("noticesError",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("statusError");index>=0) model.insert("statusError",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("dismissalError");index>=0) model.insert("dismissalError",encode(object->metaObject()->property(index).read(object)));
        models.insert("metadataController",model);
    }
    if(const auto* object=runtime.devicesController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("devices");index>=0) model.insert("devices",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("fresh");index>=0) model.insert("fresh",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pending");index>=0) model.insert("pending",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("message");index>=0) model.insert("message",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("deviceLimit");index>=0) model.insert("deviceLimit",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("confirmationToken");index>=0) model.insert("confirmationToken",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pendingDiscardToken");index>=0) model.insert("pendingDiscardToken",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("offered");index>=0) model.insert("offered",encode(object->metaObject()->property(index).read(object)));
        models.insert("devicesController",model);
    }
    if(const auto* object=runtime.localNetworkController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("networks");index>=0) model.insert("networks",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("enabled");index>=0) model.insert("enabled",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("available");index>=0) model.insert("available",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("offered");index>=0) model.insert("offered",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("message");index>=0) model.insert("message",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("ownSource");index>=0) model.insert("ownSource",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("sourceLabel");index>=0) model.insert("sourceLabel",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("sourceBinding");index>=0) model.insert("sourceBinding",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("ownEntryCode");index>=0) model.insert("ownEntryCode",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("routeUpdatePending");index>=0) model.insert("routeUpdatePending",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("routesExpired");index>=0) model.insert("routesExpired",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("ownedRoomLimit");index>=0) model.insert("ownedRoomLimit",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("savedMembershipLimit");index>=0) model.insert("savedMembershipLimit",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("ownedRooms");index>=0) model.insert("ownedRooms",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("savedMemberships");index>=0) model.insert("savedMemberships",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("tariffExempt");index>=0) model.insert("tariffExempt",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("limitsKnown");index>=0) model.insert("limitsKnown",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("refreshRequired");index>=0) model.insert("refreshRequired",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("activationSupported");index>=0) model.insert("activationSupported",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("renameSupported");index>=0) model.insert("renameSupported",encode(object->metaObject()->property(index).read(object)));
        models.insert("localNetworkController",model);
    }
    if(const auto* object=runtime.subscriptionController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("subscription");index>=0) model.insert("subscription",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("enabled");index>=0) model.insert("enabled",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("locale");index>=0) model.insert("locale",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("renewAvailable");index>=0) model.insert("renewAvailable",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("error");index>=0) model.insert("error",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("notificationError");index>=0) model.insert("notificationError",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("reminder");index>=0) model.insert("reminder",encode(object->metaObject()->property(index).read(object)));
        models.insert("subscriptionController",model);
    }
    if(const auto* object=runtime.diagnosticsController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("state");index>=0) model.insert("state",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("checking");index>=0) model.insert("checking",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("sending");index>=0) model.insert("sending",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("stages");index>=0) model.insert("stages",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("runningStage");index>=0) model.insert("runningStage",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("preview");index>=0) model.insert("preview",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("previewRevision");index>=0) model.insert("previewRevision",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("previewAvailable");index>=0) model.insert("previewAvailable",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("consent");index>=0) model.insert("consent",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("includeCounters");index>=0) model.insert("includeCounters",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canCheck");index>=0) model.insert("canCheck",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canPreparePreview");index>=0) model.insert("canPreparePreview",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canSend");index>=0) model.insert("canSend",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canRetry");index>=0) model.insert("canRetry",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canCancel");index>=0) model.insert("canCancel",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canDiscardPending");index>=0) model.insert("canDiscardPending",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pending");index>=0) model.insert("pending",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("ticket");index>=0) model.insert("ticket",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("retentionUntil");index>=0) model.insert("retentionUntil",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("receiptHistorical");index>=0) model.insert("receiptHistorical",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("canCopyTicket");index>=0) model.insert("canCopyTicket",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("error");index>=0) model.insert("error",encode(object->metaObject()->property(index).read(object)));
        models.insert("diagnosticsController",model);
    }
    if(const auto* object=runtime.protectionController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("available");index>=0) model.insert("available",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("refreshing");index>=0) model.insert("refreshing",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("mode");index>=0) model.insert("mode",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("phase");index>=0) model.insert("phase",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("protectedObserved");index>=0) model.insert("protectedObserved",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("remainingPauseSeconds");index>=0) model.insert("remainingPauseSeconds",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pauseAllowed");index>=0) model.insert("pauseAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("modeChangeAllowed");index>=0) model.insert("modeChangeAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("disableBlockingAllowed");index>=0) model.insert("disableBlockingAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("strictModeAllowed");index>=0) model.insert("strictModeAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("resumeAllowed");index>=0) model.insert("resumeAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("releaseAllowed");index>=0) model.insert("releaseAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("reattachAllowed");index>=0) model.insert("reattachAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("safeMode");index>=0) model.insert("safeMode",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("recoveryRequired");index>=0) model.insert("recoveryRequired",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("lanRestoreRequired");index>=0) model.insert("lanRestoreRequired",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("profileExpired");index>=0) model.insert("profileExpired",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("errorMessage");index>=0) model.insert("errorMessage",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("generationValue");index>=0) model.insert("generationValue",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("consentRevision");index>=0) model.insert("consentRevision",encode(object->metaObject()->property(index).read(object)));
        models.insert("protectionController",model);
    }
    if(const auto* object=runtime.updateController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("phase");index>=0) model.insert("phase",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("version");index>=0) model.insert("version",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("notes");index>=0) model.insert("notes",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("errorMessage");index>=0) model.insert("errorMessage",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("consentToken");index>=0) model.insert("consentToken",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("signatureExplanation");index>=0) model.insert("signatureExplanation",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("downloadAllowed");index>=0) model.insert("downloadAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("installAllowed");index>=0) model.insert("installAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("retryAllowed");index>=0) model.insert("retryAllowed",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("productionInstallSupported");index>=0) model.insert("productionInstallSupported",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("progress");index>=0) model.insert("progress",encode(object->metaObject()->property(index).read(object)));
        models.insert("updateController",model);
    }
    if(const auto* object=runtime.updateDiscoveryController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("available");index>=0) model.insert("available",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("version");index>=0) model.insert("version",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("errorCode");index>=0) model.insert("errorCode",encode(object->metaObject()->property(index).read(object)));
        models.insert("updateDiscoveryController",model);
    }
    if(const auto* object=runtime.windowsUsersController()) {
        QJsonObject model;
        if(const auto index=object->metaObject()->indexOfProperty("users");index>=0) model.insert("users",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("administrator");index>=0) model.insert("administrator",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("capabilityAvailable");index>=0) model.insert("capabilityAvailable",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("busy");index>=0) model.insert("busy",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pendingConfirmation");index>=0) model.insert("pendingConfirmation",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pendingSid");index>=0) model.insert("pendingSid",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pendingDisplayName");index>=0) model.insert("pendingDisplayName",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("pendingAllow");index>=0) model.insert("pendingAllow",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("message");index>=0) model.insert("message",encode(object->metaObject()->property(index).read(object)));
        if(const auto index=object->metaObject()->indexOfProperty("confirmationToken");index>=0) model.insert("confirmationToken",encode(object->metaObject()->property(index).read(object)));
        models.insert("windowsUsersController",model);
    }

    QJsonObject result;
    const QJsonObject candidate{{"schema",1},{"properties",properties},{"models",models},
        {"unavailable",QJsonObject{{"localNetworkController.invite","private_input_required"},{"clientProfileImportRequest","protected_output_required"}}},
        {"account_titles",encode(view.accountPresentationTitles())}};
    if(!redactRuntimePresentation(candidate,&result))return {};
    return attachPresentationTranslations(result);
}
bool redactRuntimePresentation(const QJsonObject& input,QJsonObject* redacted) {
    if(!redacted)return false;*redacted={};if(input.isEmpty())return true;
    if(input.value("schema")!=QJsonValue(1) || !input.value("properties").isObject() || !input.value("models").isObject())return false;
    QJsonObject properties,models;
    if(!projectMap(input.value("properties").toObject(),{},false,&properties))return false;
    const auto supplied=input.value("models").toObject();QSet<QString> scopes;
    for(const auto& field:Fields)if(*field.scope)scopes.insert(QLatin1String(field.scope));
    for(const auto& scope:scopes)if(supplied.contains(scope)) {
        if(!supplied.value(scope).isObject())return false;QJsonObject model;
        if(!projectMap(supplied.value(scope).toObject(),scope,false,&model))return false;models.insert(scope,model);
    }
    QJsonArray accountTitles;
    if(input.contains("account_titles")) {
        if(!input.value("account_titles").isArray() || input.value("account_titles").toArray().size()>512)return false;
        QSet<QString> ids;
        for(const auto& value:input.value("account_titles").toArray()) {
            if(!value.isObject())return false;const auto row=value.toObject();
            QJsonValue id,title;
            if(!projectValue(row.value("id"),"QString","account_titles.id",&id) || id.toString().isEmpty() || ids.contains(id.toString()) ||
                !projectValue(row.value("default_title"),"QString","account_titles.default_title",&title) || !row.value("titles").isObject())return false;
            ids.insert(id.toString());QJsonObject titles;
            for(const auto* locale:{"ru","en","de","fr","hi","zh","es"})if(row.value("titles").toObject().contains(QLatin1String(locale))) {
                QJsonValue localized;
                if(!projectValue(row.value("titles").toObject().value(QLatin1String(locale)),"QString","account_titles.title",&localized))return false;
                titles.insert(QLatin1String(locale),localized);
            }
            accountTitles.append(QJsonObject{{"id",id},{"default_title",title},{"titles",titles}});
        }
    }
    *redacted={{"schema",1},{"properties",properties},{"models",models},
        {"unavailable",QJsonObject{{"localNetworkController.invite","private_input_required"},{"clientProfileImportRequest","protected_output_required"}}}};
    if(!accountTitles.isEmpty())redacted->insert("account_titles",accountTitles);
    if(input.contains("translations")) {
        QJsonObject recipes;
        if(!input.value("translations").isObject() || !redactPresentationTranslations(input.value("translations").toObject(),*redacted,&recipes))return false;
        if(!recipes.isEmpty())redacted->insert("translations",recipes);
    }
    return QJsonDocument(*redacted).toJson(QJsonDocument::Compact).size()<=1024*1024-8192;
}
QJsonObject localizeRuntimePresentation(const QJsonObject& source)
{
    QJsonObject checked;if(!redactRuntimePresentation(source,&checked))return {};
    checked=renderPresentationTranslations(checked);
    const auto locale=QLocale().name().left(2).toLower();
    auto properties=checked.value("properties").toObject();auto accounts=properties.value("clientAccounts").toArray();
    for(auto value=accounts.begin();value!=accounts.end();++value) {
        auto row=value->toObject();
        for(const auto& variant:checked.value("account_titles").toArray()) {
            const auto titles=variant.toObject();if(titles.value("id")!=row.value("id"))continue;
            const auto localized=titles.value("titles").toObject().value(locale).toString();
            row.insert("title",localized.isEmpty()?titles.value("default_title").toString():localized);break;
        }
        *value=row;
    }
    properties.insert("clientAccounts", accounts);
    const auto localizeDescriptions = [&locale](QJsonArray rows) {
        for (auto it = rows.begin(); it != rows.end(); ++it) {
            auto row = it->toObject();
            const auto translations = row.value("descriptionTranslations").toObject();
            if (translations.isEmpty()) continue;
            const auto localized = translations.value(locale).toString();
            row.insert("description", localized.isEmpty() ? translations.value("en").toString() : localized);
            *it = row;
        }
        return rows;
    };
    if (properties.contains("entryServers")) {
        properties.insert("entryServers", localizeDescriptions(properties.value("entryServers").toArray()));
    }
    auto exits = properties.value("exits").toObject();
    if (exits.contains("options")) {
        exits.insert("options", localizeDescriptions(exits.value("options").toArray()));
        properties.insert("exits", exits);
    }
    checked.insert("properties", properties);
    return checked;
}
QVariantMap runtimePresentationProperties(const QJsonObject& source) {
    QJsonObject checked;return redactRuntimePresentation(source,&checked)?values(checked.value("properties").toObject(),{}):QVariantMap{};
}
QVariantMap runtimePresentationModel(const QJsonObject& source,const QString& model) {
    QJsonObject checked;return redactRuntimePresentation(source,&checked)?values(checked.value("models").toObject().value(model).toObject(),model):QVariantMap{};
}
QString runtimePresentationUnavailableReason(const QJsonObject& source,const QString& propertyPath) {
    QJsonObject checked;if(!redactRuntimePresentation(source,&checked))return "invalid_presentation";
    return checked.value("unavailable").toObject().value(propertyPath).toString();
}
}
