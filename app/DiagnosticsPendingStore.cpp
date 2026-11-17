#include "app/DiagnosticsPendingStore.h"

#include "profile/StorageSupport.h"

#include <QLockFile>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <dpapi.h>
#elif defined(__ANDROID__)
#include <QCoreApplication>
#include <QJniEnvironment>
#include <QJniObject>
#include <jni.h>
#endif

namespace devour::app {
namespace {
using Json=nlohmann::json;
using Error=DiagnosticsPendingStoreError;
constexpr std::size_t MaximumProtectedBytes=64U*1024U;
bool validScope(const DiagnosticsPendingScope& scope)
{return (scope.accountScope.empty() || profile::storage::isCanonicalUuid(scope.accountScope)) && profile::storage::isCanonicalUuid(scope.audience);}
std::string binding(const DiagnosticsPendingScope& scope)
{return "Devour.DiagnosticsPending.v1|"+scope.accountScope+"|"+scope.audience;}
bool validTicket(const std::string_view ticket)
{return ticket.size()>=15U && ticket.size()<=35U && ticket.starts_with("RB-") &&
    std::ranges::all_of(ticket.substr(3U),[](const char c){return (c>='A' && c<='Z') || (c>='0' && c<='9');});}
std::int64_t seconds(const std::chrono::system_clock::time_point value)
{return std::chrono::floor<std::chrono::seconds>(value).time_since_epoch().count();}
std::optional<std::chrono::system_clock::time_point> timestamp(const Json& value)
{
    if(!value.is_number_integer() || (value.is_number_unsigned() && value.get<std::uint64_t>()>static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)())))return {};
    const auto count=value.get<std::int64_t>();
    const auto lower=std::chrono::ceil<std::chrono::seconds>(std::chrono::system_clock::time_point::min()).time_since_epoch().count();
    const auto upper=std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::time_point::max()).time_since_epoch().count();
    if(count<lower || count>upper)return {};
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::seconds(count)));
}
std::optional<std::uint64_t> positiveInteger(const Json& value)
{
    if(!value.is_number_integer() || (!value.is_number_unsigned() && value.get<std::int64_t>()<=0))return {};
    const auto result=value.get<std::uint64_t>();return result>0U ? std::optional(result) : std::nullopt;
}
bool sameRequest(const client::PreparedDiagnosticsRequest& left,const client::PreparedDiagnosticsRequest& right)
{return left.canonicalBody()==right.canonicalBody() && left.idempotencyKey().value()==right.idempotencyKey().value() && left.requestDigest()==right.requestDigest();}
bool validReceipt(const StoredDiagnosticsReceipt& stored,const DiagnosticsPendingScope& scope,const client::PreparedDiagnosticsRequest& request)
{
    const auto& ticket=stored.ticket;
    return validTicket(ticket.ticket) && ticket.version>0U && ticket.audience==scope.audience && ticket.requestDigest==request.requestDigest() &&
        ticket.asOf<=ticket.issuedAt && ticket.issuedAt>std::chrono::system_clock::time_point{} &&
        stored.acceptedAt>=ticket.issuedAt && stored.acceptedAt<ticket.metadataExpiresAt && ticket.metadataExpiresAt<=ticket.retentionExpiresAt &&
        seconds(ticket.retentionExpiresAt)>seconds(ticket.issuedAt) && seconds(ticket.retentionExpiresAt)-seconds(ticket.issuedAt)<=7*24*60*60;
}
bool validOperation(const DiagnosticsSavedOperation& record,const DiagnosticsPendingScope& scope)
{
    if(!validScope(scope) || !profile::storage::isCanonicalUuid(record.operationId) || record.consentRevision==0U ||
        record.createdAt<=std::chrono::system_clock::time_point{})return false;
    const auto parsed=client::parseDiagnosticsPackage(record.request.canonicalBody());
    if(!parsed.accepted())return false;
    const auto rebuilt=client::prepareDiagnosticsRequest(*parsed.package,record.request.idempotencyKey());
    return rebuilt.accepted() && sameRequest(*rebuilt.request,record.request) &&
        (!record.acceptedReceipt || validReceipt(*record.acceptedReceipt,scope,record.request));
}
Json encodeReceipt(const StoredDiagnosticsReceipt& stored)
{
    const auto& ticket=stored.ticket;
    constexpr std::string_view digits="0123456789abcdef";
    std::string digest;for(const auto byte:ticket.requestDigest){digest+=digits[byte>>4U];digest+=digits[byte&15U];}
    return {{"ticket",ticket.ticket},{"version",ticket.version},{"audience",ticket.audience},{"issued_at",seconds(ticket.issuedAt)},
        {"metadata_expires_at",seconds(ticket.metadataExpiresAt)},{"as_of",seconds(ticket.asOf)},
        {"retention_expires_at",seconds(ticket.retentionExpiresAt)},{"request_sha256",digest},{"accepted_at",seconds(stored.acceptedAt)}};
}
std::string encode(const DiagnosticsPendingScope& scope,const DiagnosticsSavedOperation& record)
{
    return Json{{"schema",1},{"account_scope",scope.accountScope},{"audience",scope.audience},{"operation_id",record.operationId},
        {"consent_revision",record.consentRevision},{"created_at",seconds(record.createdAt)},
        {"body",record.request.canonicalBody()},{"key",record.request.idempotencyKey().value()},{"digest",record.request.requestDigestHex()},
        {"accepted",record.acceptedReceipt ? encodeReceipt(*record.acceptedReceipt) : Json(nullptr)}}.dump(-1,' ',true);
}
DiagnosticsPendingLoad decode(const std::span<const std::uint8_t> bytes,const DiagnosticsPendingScope& scope)
{
    try {
        bool invalid=false;std::size_t nodes=0U;std::vector<std::set<std::string>> keys;
        const auto callback=[&](const int depth,const Json::parse_event_t event,Json& parsed){
            if(depth>4 || ++nodes>256U)invalid=true;
            if(event==Json::parse_event_t::object_start)keys.emplace_back();
            if(event==Json::parse_event_t::key && (keys.empty() || !keys.back().insert(parsed.get<std::string>()).second))invalid=true;
            if(event==Json::parse_event_t::object_end && !keys.empty())keys.pop_back();return !invalid;};
        const auto value=Json::parse(bytes.begin(),bytes.end(),callback,false);
        if(invalid || value.is_discarded() || !value.is_object() || value.size()!=10U || !value.contains("schema") || value["schema"]!=1 ||
            !value["schema"].is_number_integer() || !value.contains("account_scope") || !value["account_scope"].is_string() ||
            !value.contains("audience") || !value["audience"].is_string())return {.error=Error::InvalidRecord};
        if(value["account_scope"].get_ref<const std::string&>()!=scope.accountScope || value["audience"].get_ref<const std::string&>()!=scope.audience)
            return {.error=Error::ScopeMismatch};
        for(const auto name:{"operation_id","body","key","digest"})if(!value.contains(name) || !value[name].is_string())return {.error=Error::InvalidRecord};
        if(!value.contains("consent_revision") || !value.contains("created_at") || !value.contains("accepted"))return {.error=Error::InvalidRecord};
        const auto revision=positiveInteger(value["consent_revision"]);const auto created=timestamp(value["created_at"]);
        const auto key=client::DiagnosticsIdempotencyKey::parse(value["key"].get_ref<const std::string&>());
        const auto package=client::parseDiagnosticsPackage(value["body"].get_ref<const std::string&>());
        if(!revision || !created || !key || !package.accepted())return {.error=Error::InvalidRecord};
        const auto prepared=client::prepareDiagnosticsRequest(*package.package,*key);
        if(!prepared.accepted() || prepared.request->canonicalBody()!=value["body"].get_ref<const std::string&>() ||
            prepared.request->requestDigestHex()!=value["digest"].get_ref<const std::string&>())return {.error=Error::InvalidRecord};
        DiagnosticsSavedOperation record{*prepared.request,value["operation_id"].get<std::string>(),*revision,*created,{}};
        const auto& accepted=value["accepted"];
        if(!accepted.is_null()) {
            if(!accepted.is_object() || accepted.size()!=9U)return {.error=Error::InvalidRecord};
            for(const auto name:{"ticket","audience","request_sha256"})if(!accepted.contains(name) || !accepted[name].is_string())return {.error=Error::InvalidRecord};
            for(const auto name:{"version","issued_at","metadata_expires_at","as_of","retention_expires_at","accepted_at"})
                if(!accepted.contains(name))return {.error=Error::InvalidRecord};
            const auto version=positiveInteger(accepted["version"]);const auto issued=timestamp(accepted["issued_at"]);
            const auto metadata=timestamp(accepted["metadata_expires_at"]);const auto asOf=timestamp(accepted["as_of"]);
            const auto retention=timestamp(accepted["retention_expires_at"]);const auto acceptedAt=timestamp(accepted["accepted_at"]);
            if(!version || !issued || !metadata || !asOf || !retention || !acceptedAt ||
                accepted["request_sha256"].get_ref<const std::string&>()!=prepared.request->requestDigestHex())return {.error=Error::InvalidRecord};
            record.acceptedReceipt=StoredDiagnosticsReceipt{{accepted["ticket"].get<std::string>(),*version,accepted["audience"].get<std::string>(),
                *issued,*metadata,*asOf,*retention,prepared.request->requestDigest()},*acceptedAt};
        }
        if(!validOperation(record,scope))return {.error=Error::InvalidRecord};
        return {.operation=std::move(record)};
    } catch(...) {return {.error=Error::InvalidRecord};}
}

QString pathText(const std::filesystem::path& path)
{
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromStdString(path.native());
#endif
}
class FileStorage final:public IDiagnosticsPendingStorage {
public:
    explicit FileStorage(const std::filesystem::path& directory,const bool devices=false,
        std::function<bool(const std::function<void()>&)> admission={}):directory_(directory),
        path_(directory/(devices ? "devices.pending.dpapi" : "diagnostics.pending.dpapi")),
        lock_(pathText(directory/(devices ? ".devices-pending.lock" : ".diagnostics-pending.lock"))),
        admission_(std::move(admission)){lock_.setStaleLockTime(0);}
    Error lock()override
    {
        return mutation(Error::Unavailable,[&] {
        if(profile::storage::ensurePrivateDirectory(directory_)!=profile::storage::PrivateDirectoryError::None)return Error::StorageFailure;
        return lock_.tryLock(0) ? Error::None : lock_.error()==QLockFile::LockFailedError ? Error::Busy : Error::StorageFailure;
        });
    }
    void unlock()noexcept override{lock_.unlock();}
    DiagnosticsProtectedRead read(const std::size_t bound)override
    {
        auto result=profile::storage::readFileBounded(path_,bound);
        if(result.error==profile::storage::BoundedReadError::NotFound)return {.error=Error::NotFound};
        if(!result.loaded())return {.error=result.error==profile::storage::BoundedReadError::TooLarge ? Error::InvalidRecord : Error::StorageFailure};
        return {.bytes=std::move(result.bytes)};
    }
    bool storeAtomically(const std::span<const std::uint8_t> bytes)override
    {return mutation(false,[&]{return profile::storage::atomicWriteFile(path_,bytes)==profile::storage::AtomicWriteError::None;});}
    bool remove()override
    {return mutation(false,[&]{const auto result=profile::storage::removeFile(path_);return result==profile::storage::RemoveFileError::None || result==profile::storage::RemoveFileError::NotFound;});}
private:
    template<class Result,class Function> Result mutation(Result refused,Function&& function)
    {
        if(!admission_)return function();
        Result result=refused;bool executed=false;
        const bool allowed=admission_([&]{if(!executed){executed=true;result=function();}});
        return allowed && executed?result:refused;
    }
    std::filesystem::path directory_,path_;QLockFile lock_;
    std::function<bool(const std::function<void()>&)> admission_;
};
#ifdef _WIN32
class DpapiProtector final:public IDiagnosticsPendingProtector {
public:
    std::optional<profile::SecretBytes> protect(const std::span<const std::uint8_t> input,const std::string_view entropy)override
    {return transform(input,entropy,true);}
    std::optional<profile::SecretBytes> unprotect(const std::span<const std::uint8_t> input,const std::string_view entropy)override
    {return transform(input,entropy,false);}
private:
    static std::optional<profile::SecretBytes> transform(const std::span<const std::uint8_t> input,const std::string_view entropy,const bool encrypt)
    {
        if(input.empty() || input.size()>MaximumProtectedBytes || entropy.empty() || entropy.size()>512U)return {};
        DATA_BLOB source{static_cast<DWORD>(input.size()),const_cast<std::uint8_t*>(input.data())};
        DATA_BLOB bindingBytes{static_cast<DWORD>(entropy.size()),reinterpret_cast<std::uint8_t*>(const_cast<char*>(entropy.data()))};
        DATA_BLOB output{};
        const auto ok=encrypt ? CryptProtectData(&source,L"Devour diagnostics pending request",&bindingBytes,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output)
            :CryptUnprotectData(&source,nullptr,&bindingBytes,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output);
        if(!ok || !output.pbData)return {};
        std::optional<profile::SecretBytes> result;
        try {if(output.cbData<=MaximumProtectedBytes)result.emplace(std::vector<std::uint8_t>(output.pbData,output.pbData+output.cbData));}
        catch(...) {SecureZeroMemory(output.pbData,output.cbData);LocalFree(output.pbData);throw;}
        SecureZeroMemory(output.pbData,output.cbData);LocalFree(output.pbData);return result;
    }
};
#elif defined(__ANDROID__)
// AES-GCM with a non-exportable Android keystore key (DevourRecordProtector):
// the app-private counterpart of DPAPI. The binding is the associated data.
class AndroidKeystoreProtector final:public IDiagnosticsPendingProtector {
public:
    std::optional<profile::SecretBytes> protect(const std::span<const std::uint8_t> input,const std::string_view entropy)override
    {return transform(input,entropy,true);}
    std::optional<profile::SecretBytes> unprotect(const std::span<const std::uint8_t> input,const std::string_view entropy)override
    {return transform(input,entropy,false);}
private:
    // 12-byte IV plus 16-byte tag around the plaintext.
    static constexpr std::size_t Overhead=28U;
    static std::optional<profile::SecretBytes> transform(const std::span<const std::uint8_t> input,const std::string_view entropy,const bool encrypt)
    {
        if(input.empty() || input.size()>MaximumProtectedBytes+(encrypt ? 0U : Overhead) || entropy.empty() || entropy.size()>512U)return {};
        const QJniObject context=QNativeInterface::QAndroidApplication::context();
        if(!context.isValid())return {};
        QJniEnvironment environment;
        JNIEnv* env=environment.jniEnv();
        jclass protectorClass=environment.findClass("app/devour/client/DevourRecordProtector");
        jmethodID method=protectorClass==nullptr ? nullptr
            :environment.findStaticMethod(protectorClass,"transform","(Landroid/content/Context;[B[BZ)[B");
        if(environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || method==nullptr)return {};
        jbyteArray source=env->NewByteArray(static_cast<jsize>(input.size()));
        jbyteArray binding=env->NewByteArray(static_cast<jsize>(entropy.size()));
        jbyteArray output=nullptr;
        if(source!=nullptr && binding!=nullptr) {
            env->SetByteArrayRegion(source,0,static_cast<jsize>(input.size()),reinterpret_cast<const jbyte*>(input.data()));
            env->SetByteArrayRegion(binding,0,static_cast<jsize>(entropy.size()),reinterpret_cast<const jbyte*>(entropy.data()));
            if(!env->ExceptionCheck())
                output=static_cast<jbyteArray>(env->CallStaticObjectMethod(protectorClass,method,context.object<jobject>(),
                    source,binding,encrypt ? JNI_TRUE : JNI_FALSE));
        }
        std::optional<profile::SecretBytes> result;
        const bool failed=environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || output==nullptr;
        if(!failed) {
            const jsize length=env->GetArrayLength(output);
            if(length>0 && static_cast<std::size_t>(length)<=MaximumProtectedBytes+(encrypt ? Overhead : 0U)) {
                std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length));
                env->GetByteArrayRegion(output,0,length,reinterpret_cast<jbyte*>(bytes.data()));
                if(!environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent))result.emplace(std::move(bytes));
                else profile::secureWipe(std::span<std::uint8_t>(bytes));
            }
        }
        // The plaintext copies in Java arrays are zeroed before release.
        if(source!=nullptr) {
            const std::vector<jbyte> zero(input.size(),0);
            env->SetByteArrayRegion(source,0,static_cast<jsize>(zero.size()),zero.data());
            env->DeleteLocalRef(source);
        }
        if(binding!=nullptr)env->DeleteLocalRef(binding);
        if(output!=nullptr) {
            if(!encrypt) {
                const std::vector<jbyte> zero(static_cast<std::size_t>(env->GetArrayLength(output)),0);
                env->SetByteArrayRegion(output,0,static_cast<jsize>(zero.size()),zero.data());
            }
            env->DeleteLocalRef(output);
        }
        environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
        return result;
    }
};
#endif
struct Unlock {IDiagnosticsPendingStorage& storage;~Unlock(){storage.unlock();}};
} // namespace

std::shared_ptr<IDiagnosticsPendingStorage> makeDeviceMutationStorage(const std::filesystem::path& directory,
    std::function<bool(const std::function<void()>&)> admission)
{
    if(!directory.is_absolute() || directory.root_name()=="W:" || directory.root_name()=="w:")return {};
    return std::make_shared<FileStorage>(directory,true,std::move(admission));
}
std::shared_ptr<IDiagnosticsPendingProtector> makeCurrentUserRecordProtector()
{
#ifdef _WIN32
    return std::make_shared<DpapiProtector>();
#elif defined(__ANDROID__)
    return std::make_shared<AndroidKeystoreProtector>();
#else
    return {};
#endif
}

class DiagnosticsPendingStore::Impl {
public:
    explicit Impl(DiagnosticsPendingStoreOptions options):options_(std::move(options)),storage_(options_.storage),protector_(options_.protector)
    {
        if(options_.maximumProtectedBytes==0U || options_.maximumProtectedBytes>MaximumProtectedBytes)throw std::invalid_argument("invalid diagnostics pending bound");
        if(!storage_ && options_.rootDirectory.is_absolute() && options_.rootDirectory.root_name()!="W:" && options_.rootDirectory.root_name()!="w:")
            storage_=std::make_shared<FileStorage>(options_.rootDirectory);
#ifdef _WIN32
        if(!protector_)protector_=std::make_shared<DpapiProtector>();
#endif
    }
    DiagnosticsPendingLoad load(const DiagnosticsPendingScope& scope)
    {const std::scoped_lock guard(mutex_);return transaction(scope,[&]{return read(scope);});}
    Error save(const DiagnosticsPendingScope& scope,const DiagnosticsSavedOperation& record)
    {
        const std::scoped_lock guard(mutex_);
        if(!validOperation(record,scope) || record.acceptedReceipt)return Error::InvalidRecord;
        return transaction(scope,[&]{
            const auto existing=read(scope);
            if(existing.error!=Error::None && existing.error!=Error::NotFound)return existing.error;
            if(existing.loaded() && !existing.operation->acceptedReceipt &&
                (existing.operation->operationId!=record.operationId || !sameRequest(existing.operation->request,record.request) ||
                    existing.operation->createdAt!=record.createdAt))return Error::PendingConflict;
            return write(scope,record);});
    }
    Error commit(const DiagnosticsPendingScope& scope,const std::string_view operationId,const client::PreparedDiagnosticsRequest& request,
        const client::DiagnosticsTicket& ticket,const std::chrono::system_clock::time_point acceptedAt)
    {
        const std::scoped_lock guard(mutex_);
        return transaction(scope,[&]{
            auto existing=read(scope);if(!existing.loaded())return existing.error;
            if(existing.operation->operationId!=operationId || !sameRequest(existing.operation->request,request))return Error::PendingConflict;
            if(existing.operation->acceptedReceipt)return Error::PendingConflict;
            existing.operation->acceptedReceipt=StoredDiagnosticsReceipt{ticket,acceptedAt};
            if(!validOperation(*existing.operation,scope))return Error::InvalidRecord;
            return write(scope,*existing.operation);});
    }
    Error discard(const DiagnosticsPendingScope& scope,const std::string_view id)
    {
        const std::scoped_lock guard(mutex_);
        return transaction(scope,[&]{const auto existing=read(scope);if(!existing.loaded())return existing.error;
            if(existing.operation->operationId!=id)return Error::PendingConflict;
            return storage_->remove() ? Error::None : Error::StorageFailure;});
    }
private:
    template<class Function> auto transaction(const DiagnosticsPendingScope& scope,Function&& function)->decltype(function())
    {
        using Result=decltype(function());
        const auto failed=[](const Error error)->Result{if constexpr(std::is_same_v<Result,Error>)return error;else return {.error=error};};
        if(!validScope(scope))return failed(Error::ScopeMismatch);
        if(!storage_ || !protector_)return failed(Error::Unavailable);
        try {
            const auto execute=[&]() -> Result {const auto result=storage_->lock();if(result!=Error::None)return failed(result);const Unlock unlock{*storage_};return function();};
            if(!options_.storageMutationAdmission)return execute();
            std::optional<Result> result;
            const bool allowed=options_.storageMutationAdmission([&]{if(!result)result.emplace(execute());});
            return allowed && result?std::move(*result):failed(Error::Unavailable);
        }
        catch(...) {return failed(Error::StorageFailure);}
    }
    DiagnosticsPendingLoad read(const DiagnosticsPendingScope& scope)
    {
        const auto loaded=storage_->read(options_.maximumProtectedBytes);
        if(loaded.error!=Error::None)return {.error=loaded.error};
        if(loaded.bytes.empty() || loaded.bytes.size()>options_.maximumProtectedBytes)return {.error=Error::InvalidRecord};
        const auto plaintext=protector_->unprotect(loaded.bytes,binding(scope));
        if(!plaintext || plaintext->size()==0U || plaintext->size()>MaximumProtectedBytes)return {.error=Error::InvalidRecord};
        return decode(plaintext->bytes(),scope);
    }
    Error write(const DiagnosticsPendingScope& scope,const DiagnosticsSavedOperation& record)
    {
        auto plaintext=encode(scope,record);
        const auto protectedBytes=protector_->protect(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(plaintext.data()),plaintext.size()),binding(scope));
        profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(plaintext.data()),plaintext.size()));
        if(!protectedBytes || protectedBytes->size()==0U || protectedBytes->size()>options_.maximumProtectedBytes)return Error::StorageFailure;
        return storage_->storeAtomically(protectedBytes->bytes()) ? Error::None : Error::StorageFailure;
    }
    DiagnosticsPendingStoreOptions options_;std::shared_ptr<IDiagnosticsPendingStorage> storage_;std::shared_ptr<IDiagnosticsPendingProtector> protector_;std::mutex mutex_;
};
DiagnosticsPendingStore::DiagnosticsPendingStore(DiagnosticsPendingStoreOptions options):impl_(std::make_unique<Impl>(std::move(options))){}
DiagnosticsPendingStore::~DiagnosticsPendingStore()=default;
DiagnosticsPendingLoad DiagnosticsPendingStore::load(const DiagnosticsPendingScope& scope){return impl_->load(scope);}
DiagnosticsPendingStoreError DiagnosticsPendingStore::savePending(const DiagnosticsPendingScope& scope,const DiagnosticsSavedOperation& record){return impl_->save(scope,record);}
DiagnosticsPendingStoreError DiagnosticsPendingStore::commitAccepted(const DiagnosticsPendingScope& scope,const std::string_view id,
    const client::PreparedDiagnosticsRequest& request,const client::DiagnosticsTicket& ticket,const std::chrono::system_clock::time_point acceptedAt)
{return impl_->commit(scope,id,request,ticket,acceptedAt);}
DiagnosticsPendingStoreError DiagnosticsPendingStore::discard(const DiagnosticsPendingScope& scope,const std::string_view id){return impl_->discard(scope,id);}
} // namespace devour::app
