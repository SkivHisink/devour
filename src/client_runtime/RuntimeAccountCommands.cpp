#include "client_runtime/RuntimeAccountCommands.h"
#include "client_runtime/ClientOrchestrator.h"
#include "client_runtime/RuntimePresentationView.h"
#include "app/ClientAccounts.h"
#include "profile/SecretBytes.h"
#include <QJsonArray>
#include <QLocale>
#include <QThread>
#include <QStringDecoder>
#include <algorithm>
#include <utility>
namespace devour::client_runtime {
namespace {
using S=RuntimeCommandStatus;
struct PrivateWiper {
    QByteArray& bytes;
    ~PrivateWiper() {if(!bytes.isEmpty()) profile::secureWipe(std::span<std::uint8_t>(
        reinterpret_cast<std::uint8_t*>(bytes.data()),static_cast<std::size_t>(bytes.size())));}
};
struct TextWiper {
    QString& text;
    ~TextWiper() {if(!text.isEmpty()) profile::secureWipe(std::span<std::uint8_t>(
        reinterpret_cast<std::uint8_t*>(text.data()),static_cast<std::size_t>(text.size())*sizeof(QChar)));}
};
RuntimeCommandResult result(S status,QString reason,QString source,QJsonObject payload={})
{ return {status,std::move(reason),std::move(source),0U,std::move(payload)}; }
QJsonObject scopeFor(const app::LifecycleWorkflowObservation& observation)
{
    return {{"kind","lifecycle"},{"sequence",QString::number(observation.sequence)},
        {"effect",observation.effect},{"target",observation.target},
        {"account_generation",QString::number(observation.accountGeneration)},
        {"backend_generation",QString::number(observation.backendGeneration)}};
}
quint64 coordinate(const QJsonObject& scope,const char* name)
{bool ok=false;const auto value=scope.value(QLatin1String(name)).toString().toULongLong(&ok);return ok?value:0U;}
QString publicText(QString value)
{
    value.truncate(256);
    value.removeIf([](QChar c){return c.unicode()<0x20U || c.unicode()==0x7fU;});
    return value;
}
} // namespace
RuntimeAccountCommands::RuntimeAccountCommands(app::ClientOrchestrator& runtime,TicketSource tickets,RuntimeKeyPool* pool)
    :runtime_(runtime),tickets_(std::move(tickets)),pool_(pool) {}
RuntimeKeyPool* RuntimeAccountCommands::pool() const
{ return pool_ ? pool_.data() : qobject_cast<RuntimeKeyPool*>(runtime_.keyPool()); }
QJsonObject RuntimeAccountCommands::snapshot() const
{
    QJsonObject result;
    if(QThread::currentThread()!=runtime_.thread() || !tickets_) return result;
    (void)tickets_().run([&] {
        QJsonArray accounts;
        const auto& accountStore=runtime_.clientLifecycle_->accounts();
        const bool accountsAvailable=accountStore && accountStore->indexReadable();
        if(accountsAvailable) {
            const auto active=accountStore->activeId();
            const auto language=QLocale().name().left(2).toLower();
            for(const auto& account:accountStore->list()) {
                const auto id=QString::fromStdString(account.id);
                auto title=QString::fromStdString(account.title);
                for(const auto& [code,localized]:account.titles)
                    if(QString::fromStdString(code)==language && !localized.empty()) {title=QString::fromStdString(localized);break;}
                accounts.append(QJsonObject{{"account_id",id.isEmpty()?QStringLiteral("default"):id},
                    {"title",publicText(title)},{"active",account.id==active},{"enrolled",account.enrolled}});
            }
        }
        QJsonArray keys;
        auto* source=pool();
        if(source) for(const auto& value:source->keys()) {
            const auto row=value.toMap();
            const auto id=row.value("keyId").toString();
            keys.append(QJsonObject{{"key_id",id},{"server_id",row.value("serverId").toString()},
                {"label",publicText(row.value("label").toString())},
                {"server_label",publicText(row.value("serverLabel").toString())},
                {"protocol",row.value("protocol").toString()},
                {"selected",runtime_.poolSourceActive() && runtime_.selectedPoolKeyId()==id}});
        }
        const bool sourceReady=runtime_.canChangeConnectionSource();
        const bool lifecycleReady=runtime_.clientLifecycle_->localSourceActivationReady();
        const bool poolAvailable=source && source->available() && static_cast<bool>(runtime_.vpnAgentFactory_);
        const QString poolAdmissionReason=!poolAvailable?QStringLiteral("key_pool_backend_unavailable"):
            !sourceReady?QStringLiteral("connection_source_transition_busy"):
            !lifecycleReady?QStringLiteral("operator_lifecycle_work_pending"):QString{};
        result={{"accounts",accounts},{"account_store_composed",static_cast<bool>(accountStore)},
            {"account_store_available",accountsAvailable},{"keys",keys},
            {"pool_selection_available",poolAvailable && sourceReady && lifecycleReady},
            {"pool_selection_reason",poolAdmissionReason},{"account_transition_available",runtime_.clientCanSwitchAccount()},
            {"pool_available",source && source->available()},{"pool_busy",source && source->busy()},
            {"activation_state",runtime_.clientLifecycleState()},{"activation_busy",runtime_.clientLifecycleBusy()},
            {"recovery_available",runtime_.clientRecoverable()},{"profile_import_available",runtime_.clientCanImportProfile()}};
    });
    return result;
}
RuntimeCommandResult RuntimeAccountCommands::completion(const QJsonObject& scope) const
{
    auto out=result(S::OutcomeUnknown,"completion_proof_unavailable","app/ClientLifecycleController.cpp");
    if(QThread::currentThread()!=runtime_.thread() || !tickets_)return out;
    bool admitted=false;
    try {admitted=tickets_().run([&] {
        if(scope.value("kind")==QJsonValue("pool_stage")) {
            const auto* source=pool();if(!source)return;
            const auto observation=source->stageObservation();
            if(!coordinate(scope,"sequence") || observation.sequence!=coordinate(scope,"sequence") ||
                observation.keyId!=scope.value("target").toString()) {
                out=result(S::Superseded,"pool_stage_superseded","src/client_runtime/RuntimeKeyPool.cpp");return;
            }
            if(observation.pending)out=result(S::Pending,"pool_stage_pending","src/client_runtime/RuntimeKeyPool.cpp",{{"completion_scope",scope}});
            else if(observation.superseded)out=result(S::Superseded,"operation_superseded","src/client_runtime/RuntimeKeyPool.cpp");
            else if(observation.succeeded)out=result(S::Pending,"exact_connection_receipt_required","src/client_runtime/RuntimeKeyPool.cpp",
                {{"phase","profile_staged"},{"connection_completed",false},{"key_id",observation.keyId},{"completion_scope",scope}});
            else out=result(S::Rejected,observation.reason,"src/client_runtime/RuntimeKeyPool.cpp");
            return;
        }
        if(scope.value("kind")!=QJsonValue("lifecycle") || !runtime_.clientLifecycle_)return;
        const auto observation=runtime_.clientLifecycle_->runtimeWorkflowObservation();
        if(!coordinate(scope,"sequence") || observation.sequence!=coordinate(scope,"sequence") ||
            observation.effect!=scope.value("effect").toString() || observation.target!=scope.value("target").toString() ||
            observation.accountGeneration!=coordinate(scope,"account_generation") ||
            observation.backendGeneration!=coordinate(scope,"backend_generation")) {
            out=result(S::Superseded,"lifecycle_attempt_superseded","app/ClientLifecycleController.cpp");return;
        }
        if(observation.outcomeUnknown)out=result(S::OutcomeUnknown,observation.reason,"app/ClientLifecycleController.cpp");
        else if(observation.pending)out=result(S::Pending,"lifecycle_attempt_pending","app/ClientLifecycleController.cpp",{{"completion_scope",scope}});
        else out=result(observation.succeeded?S::Completed:S::Rejected,observation.reason,"app/ClientLifecycleController.cpp");
    });}catch(...) {return result(S::OutcomeUnknown,"completion_observation_failed","app/ClientLifecycleController.cpp");}
    return admitted?out:result(S::OutcomeUnknown,"owner_admission_revoked","src/client_runtime/RuntimeAdmission.cpp");
}
RuntimeCommandResult RuntimeAccountCommands::execute(QString command,QJsonObject parameters,QByteArray privateInput)
{
    const PrivateWiper bytesWiper{privateInput};
    auto out=result(S::InvalidRequest,"unknown_account_command","src/client_runtime/RuntimeAccountCommands.cpp");
    if(QThread::currentThread()!=runtime_.thread() || !tickets_)
        return result(S::Rejected,"owner_admission_required","src/client_runtime/RuntimeAdmission.cpp");
    bool effectStarted=false,admitted=false;
    try {admitted=tickets_().run([&] {
        const auto view=snapshot();
        const auto accounts=view.value("accounts").toArray();
        const auto keys=view.value("keys").toArray();
        const auto accountId=parameters.value("account_id").toString();
        const auto keyId=parameters.value("key_id").toString();
        const auto contains=[](const QJsonArray& values,const char* field,const QString& target) {
            return std::any_of(values.begin(),values.end(),[&](const auto& value) {
                return value.toObject().value(QLatin1String(field)).toString()==target;
            });
        };
        const bool privateCommand=command=="activate" || command=="account.add" || command=="profile.import" ||
            command=="keys.add" || command=="keys.import";
        if(!privateCommand && !privateInput.isEmpty()) {
            out=result(S::InvalidRequest,"unexpected_private_input","src/client_runtime/RuntimeAccountCommands.cpp");return;
        }
        if(command=="account.list") {
            if(!view.value("account_store_composed").toBool())out=result(S::Unavailable,"account_index_not_composed","app/ClientLifecycleController.cpp::accounts");
            else if(!view.value("account_store_available").toBool())out=result(S::Unavailable,"account_index_unreadable","app/ClientAccounts.cpp");
            else out=result(S::Completed,{},"app/ClientAccounts.cpp",{{"accounts",accounts}});
            return;
        }
        auto* source=pool();
        if(command=="keys.list" || command=="keys.show") {
            if(!source || !source->available()) {out=result(S::Unavailable,"key_pool_storage_unavailable","src/client_runtime/RuntimeKeyPool.cpp");return;}
            if(command=="keys.list") {out=result(S::Completed,{},"src/client_runtime/RuntimeKeyPool.cpp",{{"keys",keys}});return;}
            for(const auto& value:keys) if(value.toObject().value("key_id").toString()==keyId) {
                out=result(S::Completed,{},"src/client_runtime/RuntimeKeyPool.cpp",{{"key",value}});return;
            }
            out=result(S::NotFound,"key_not_found","src/client_runtime/RuntimeKeyPool.cpp");return;
        }
        if(command=="keys.export") {
            out=result(S::Unavailable,"key_export_backend_missing","src/client_runtime/ClientKeyPool.h");return;
        }
        if(runtime_.applicationResetBusy()) {out=result(S::Busy,"application_reset_in_progress","src/client_runtime/ClientOrchestrator.cpp");return;}
        if(command=="profile.operator") {
            effectStarted=true;
            if(!runtime_.useOperatorProfile()) {out=result(S::Busy,"source_transition_not_admitted","src/client_runtime/ClientOrchestrator.cpp::useOperatorProfile");return;}
            out=result(S::Completed,{},"src/client_runtime/ClientOrchestrator.cpp::useOperatorProfile",
                {{"source","operator"},{"profile_preparation_pending",runtime_.clientLifecycleBusy()},{"connection_completed",false}});return;
        }
        if(command.startsWith("account.") && command!="account.add") {
            if(!view.value("account_store_composed").toBool()) {out=result(S::Unavailable,"account_index_not_composed","app/ClientLifecycleController.cpp::accounts");return;}
            if(!view.value("account_store_available").toBool()) {out=result(S::Unavailable,"account_index_unreadable","app/ClientAccounts.cpp");return;}
            if(!contains(accounts,"account_id",accountId)) {out=result(S::NotFound,"account_not_found","app/ClientAccounts.cpp");return;}
            if(!runtime_.clientCanSwitchAccount()) {
                out=result(S::Busy,"account_transition_not_admitted","src/client_runtime/ClientOrchestrator.cpp::clientCanSwitchAccount");return;
            }
            if(command=="account.remove") {
                effectStarted=true;
                const auto target=accountId=="default"?QString{}:accountId;
                if(runtime_.removeClientAccount(target)) {out=result(S::Completed,{},"app/ClientLifecycleController.cpp::removeAccount");return;}
                const auto now=snapshot().value("accounts").toArray();
                out=!contains(now,"account_id",accountId)?result(S::OutcomeUnknown,"account_remove_cleanup_incomplete","app/ClientAccounts.cpp::remove"):
                    result(S::Rejected,runtime_.clientAccountError().isEmpty()?QStringLiteral("account_remove_not_admitted"):runtime_.clientAccountError(),
                        "app/ClientLifecycleController.cpp::removeAccount");return;
            }
            if(command!="account.select")return;
            for(const auto& value:accounts) if(value.toObject().value("account_id").toString()==accountId &&
                value.toObject().value("active").toBool()) {out=result(S::Completed,{},"app/ClientLifecycleController.cpp::switchAccount");return;}
            runtime_.clientLifecycle_->beginRuntimeWorkflowObservation(command,accountId);
            effectStarted=true;runtime_.switchClientAccount(accountId=="default"?QString{}:accountId);
            const auto observation=runtime_.clientLifecycle_->runtimeWorkflowObservation();
            if(observation.backendGeneration==0U) {out=result(S::Rejected,"account_switch_not_admitted","app/ClientLifecycleController.cpp::switchAccount");return;}
            out=result(S::Pending,"account_switch_pending","app/ClientLifecycleController.cpp::switchAccount",{{"completion_scope",scopeFor(observation)}});return;
        }
        if(command=="keys.select" || command=="keys.remove" || command=="keys.add" || command=="keys.import") {
            if(!source || !source->available()) {out=result(S::Unavailable,"key_pool_storage_unavailable","src/client_runtime/RuntimeKeyPool.cpp");return;}
            if(command=="keys.select" || command=="keys.remove") {
                if(!contains(keys,"key_id",keyId)) {out=result(S::NotFound,"key_not_found","src/client_runtime/RuntimeKeyPool.cpp");return;}
                effectStarted=true;
                if(command=="keys.remove") {
                    out=runtime_.removePoolKey(keyId)?result(S::Completed,{},"src/client_runtime/ClientOrchestrator.cpp::removePoolKey"):
                        result(S::Busy,"key_removal_not_admitted","src/client_runtime/ClientOrchestrator.cpp::removePoolKey");return;
                }
                if(!runtime_.connectPoolKey(keyId)) {out=result(S::Busy,"key_selection_not_admitted","src/client_runtime/ClientOrchestrator.cpp::connectPoolKey");return;}
                const auto observation=source->stageObservation();
                if(!observation.pending && !observation.succeeded) {
                    out=result(observation.superseded?S::Superseded:S::Rejected,source->error(),"src/client_runtime/RuntimeKeyPool.cpp");return;
                }
                out=result(S::Pending,"pool_stage_pending","src/client_runtime/RuntimeKeyPool.cpp",
                    {{"completion_scope",QJsonObject{{"kind","pool_stage"},{"sequence",QString::number(observation.sequence)},{"target",keyId}}}});return;
            }
        }
        if(privateCommand) {
            if(privateInput.isEmpty() || privateInput.size()>64*1024) {out=result(S::InvalidRequest,"private_input_required_or_oversized","src/control/ControlProtocol.h");return;}
            QStringDecoder decoder(QStringDecoder::Utf8,QStringDecoder::Flag::Stateless);
            QString text=decoder.decode(privateInput);const TextWiper textWiper{text};
            if(decoder.hasError() || text.contains(QChar(u'\0'))) {out=result(S::InvalidRequest,"invalid_private_utf8","src/client_runtime/RuntimeAccountCommands.cpp");return;}
            if(command=="keys.add" || command=="keys.import") {
                effectStarted=true;
                if(source->importKey(text))out=result(S::Completed,{},"src/client_runtime/RuntimeKeyPool.cpp::importKey");
                else out=result(source->error()=="storage_write_failed"?S::OutcomeUnknown:S::Rejected,
                    source->error(),"src/client_runtime/RuntimeKeyPool.cpp::importKey");return;
            }
            if(!runtime_.clientLifecycleConfigured()) {out=result(S::Unavailable,"client_lifecycle_unconfigured","app/ClientLifecycleController.cpp");return;}
            if(command=="account.add" && !runtime_.clientCanSwitchAccount()) {out=result(S::Busy,"account_transition_not_admitted","src/client_runtime/ClientOrchestrator.cpp::clientCanSwitchAccount");return;}
            if(command=="profile.import" && !runtime_.clientCanImportProfile()) {out=result(S::Unavailable,"profile_import_not_offered","app/ClientLifecycleController.cpp::canImportProfile");return;}
            if(command=="activate" && runtime_.canDisconnect()) {out=result(S::Busy,"activation_requires_disconnected_source","src/client_runtime/ClientOrchestrator.cpp");return;}
            if(command!="profile.import" && !app::ClientOrchestrator::isCompleteAccessKey(text)) {out=result(S::Rejected,"invalid_access_key","app/ClientLifecycleController.cpp::activate");return;}
            runtime_.clientLifecycle_->beginRuntimeWorkflowObservation(command,"current");effectStarted=true;
            if(command=="activate")runtime_.activateWithAccessKey(text);
            else if(command=="account.add")runtime_.addAccessKey(text);
            else runtime_.importSignedProfileText(text);
            const auto observation=runtime_.clientLifecycle_->runtimeWorkflowObservation();
            if(observation.backendGeneration==0U) {out=result(S::Rejected,"lifecycle_attempt_not_admitted","app/ClientLifecycleController.cpp");return;}
            out=result(S::Pending,"lifecycle_attempt_pending","app/ClientLifecycleController.cpp",{{"completion_scope",scopeFor(observation)}});return;
        }
        if(command=="recover") {
            if(!runtime_.clientRecoverable()) {out=result(S::Unavailable,"recovery_not_offered","app/ClientLifecycleController.cpp::recoverable");return;}
            runtime_.clientLifecycle_->beginRuntimeWorkflowObservation(command,"current");effectStarted=true;runtime_.recoverClient();
            const auto observation=runtime_.clientLifecycle_->runtimeWorkflowObservation();
            if(observation.backendGeneration==0U) {out=result(S::Rejected,"recovery_not_admitted","app/ClientLifecycleController.cpp::recover");return;}
            out=result(S::Pending,"recovery_pending","app/ClientLifecycleController.cpp::recover",{{"completion_scope",scopeFor(observation)}});return;
        }
    });}catch(...) {return result(effectStarted?S::OutcomeUnknown:S::Rejected,"account_backend_failed","src/client_runtime/RuntimeAccountCommands.cpp");}
    return admitted?out:result(effectStarted?S::OutcomeUnknown:S::Rejected,"owner_admission_revoked","src/client_runtime/RuntimeAdmission.cpp");
}
} // namespace devour::client_runtime
