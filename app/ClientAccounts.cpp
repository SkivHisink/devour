#include "app/ClientAccounts.h"
#include "profile/StorageSupport.h"
#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <dpapi.h>
#endif

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QString>
#include <QUuid>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <string_view>
#include <system_error>

namespace devour::app {
namespace {

constexpr qint64 MaximumListBytes = 64 * 1024;

#ifdef _WIN32
struct ResetHandle {
    HANDLE value{INVALID_HANDLE_VALUE};
    explicit ResetHandle(HANDLE h=INVALID_HANDLE_VALUE):value(h){}
    ResetHandle(const ResetHandle&)=delete;
    ~ResetHandle(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
struct LocalMemory {void* value{};~LocalMemory(){if(value)LocalFree(value);}};
bool resetObjectSafe(HANDLE handle,bool directory)
{
    if(!agent::windowsCurrentUserStateHandleOwned(handle,directory))return false;
    BY_HANDLE_FILE_INFORMATION facts{};
    if(!GetFileInformationByHandle(handle,&facts)||(!directory&&facts.nNumberOfLinks!=1U))return false;
    LocalMemory descriptor,system,administrators,installer,creatorOwner;
    PSID owner{};PACL dacl{};
    if(GetSecurityInfo(handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        &owner,nullptr,&dacl,nullptr,reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value))!=ERROR_SUCCESS||
        !owner||!IsValidSid(owner)||!dacl||!IsValidAcl(dacl)||!dacl->AceCount)return false;
    // Current-user storage may have the actual user or Administrators as
    // owner. Trust the token SID as well as the fixed privileged SIDs.
    ResetHandle token;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.value))return false;
    DWORD tokenBytes{};
    GetTokenInformation(token.value,TokenUser,nullptr,0U,&tokenBytes);
    if(!tokenBytes||tokenBytes>64U*1024U)return false;
    std::vector<std::uint8_t> user(tokenBytes);
    if(!GetTokenInformation(token.value,TokenUser,user.data(),tokenBytes,&tokenBytes))return false;
    const auto userSid=reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid;
    if(!userSid||!IsValidSid(userSid))return false;
    for(const auto& item: {std::pair{L"S-1-5-18",&system.value},std::pair{L"S-1-5-32-544",&administrators.value},
        std::pair{L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&installer.value},
        std::pair{L"S-1-3-0",&creatorOwner.value}})
        if(!ConvertStringSidToSidW(item.first,item.second))return false;
    for(DWORD i=0;i<dacl->AceCount;++i){
        void* raw{};if(!GetAce(dacl,i,&raw)||!raw)return false;
        const auto* header=static_cast<const ACE_HEADER*>(raw);
        const bool inheritOnly=(header->AceFlags&INHERIT_ONLY_ACE)!=0;
        if(inheritOnly&&(!directory||!(header->AceFlags&(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE))))continue;
        if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE||header->AceSize<offsetof(ACCESS_ALLOWED_ACE,SidStart)+offsetof(SID,SubAuthority))return false;
        const auto* ace=static_cast<const ACCESS_ALLOWED_ACE*>(raw);auto* sid=const_cast<DWORD*>(&ace->SidStart);
        const auto available=header->AceSize- offsetof(ACCESS_ALLOWED_ACE,SidStart);
        if(GetSidLengthRequired(reinterpret_cast<const SID*>(sid)->SubAuthorityCount)>available||!IsValidSid(sid))return false;
        if(EqualSid(sid,userSid)||EqualSid(sid,system.value)||EqualSid(sid,administrators.value)||EqualSid(sid,installer.value)||
            (directory&&inheritOnly&&EqualSid(sid,creatorOwner.value)))continue;
        if(ace->Mask&(GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER|FILE_DELETE_CHILD|
            FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES))return false;
    }
    return true;
}
class IndexWriterLock {
    std::shared_ptr<void> proof_;
    ResetHandle handle_;
    OVERLAPPED lock_{};
    bool locked_{};
public:
    explicit IndexWriterLock(const std::filesystem::path& root){
        const auto path=root/"accounts-index.lock";
        const auto admitted=agent::admitWindowsStateStoragePath(path);
        proof_=admitted.held;
        if(admitted.route!=agent::WindowsStateStorageRoute::CurrentUser)return;
        std::error_code error;std::filesystem::create_directories(root,error);if(error)return;
        handle_.value=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(handle_.value==INVALID_HANDLE_VALUE||!resetObjectSafe(handle_.value,false))return;
        locked_=LockFileEx(handle_.value,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0U,1U,0U,&lock_)!=FALSE;
    }
    ~IndexWriterLock(){if(locked_)UnlockFileEx(handle_.value,0U,1U,0U,&lock_);}
    [[nodiscard]] bool locked() const noexcept{return locked_;}
};
bool readResetIndex(const std::filesystem::path& root,std::vector<std::uint8_t>& bytes)
{
    const auto admitted=agent::admitWindowsStateStoragePath(root/"accounts.json");
    if(admitted.route!=agent::WindowsStateStorageRoute::CurrentUser)return false;
    ResetHandle parent(CreateFileW(root.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
        nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(parent.value==INVALID_HANDLE_VALUE||!resetObjectSafe(parent.value,true))return false;
    const auto accountsParent=root/"accounts";
    if(agent::admitWindowsStateStoragePath(accountsParent).route!=agent::WindowsStateStorageRoute::CurrentUser)return false;
    const auto parentAttributes=GetFileAttributesW(accountsParent.c_str());
    if(parentAttributes!=INVALID_FILE_ATTRIBUTES){
        ResetHandle accounts(CreateFileW(accountsParent.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(accounts.value==INVALID_HANDLE_VALUE||!resetObjectSafe(accounts.value,true))return false;
    }else{const auto error=GetLastError();if(error!=ERROR_FILE_NOT_FOUND&&error!=ERROR_PATH_NOT_FOUND)return false;}
    ResetHandle file(CreateFileW((root/"accounts.json").c_str(),GENERIC_READ|READ_CONTROL,FILE_SHARE_READ,
        nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(file.value==INVALID_HANDLE_VALUE||!resetObjectSafe(file.value,false))return false;
    LARGE_INTEGER size{};if(!GetFileSizeEx(file.value,&size)||size.QuadPart<0||size.QuadPart>MaximumListBytes)return false;
    bytes.resize(static_cast<std::size_t>(size.QuadPart));DWORD read{};
    if(!bytes.empty()&&(!ReadFile(file.value,bytes.data(),static_cast<DWORD>(bytes.size()),&read,nullptr)||read!=bytes.size()))return false;
    // A parseable index must not hide an unsafe referenced object. Missing
    // owned slots are repairable; existing foreign/reparse slots are refused.
    const auto json=QJsonDocument::fromJson(QByteArray(reinterpret_cast<const char*>(bytes.data()),static_cast<qsizetype>(bytes.size())));
    if(json.isObject())for(const auto& value:json.object().value(QStringLiteral("accounts")).toArray()){
        if(!value.isObject())continue;
        const auto id=value.toObject().value(QStringLiteral("id")).toString().toStdString();
        if(id.empty()||id.size()!=32U||!std::ranges::all_of(id,[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');}))continue;
        const auto path=root/"accounts"/id;
        if(agent::admitWindowsStateStoragePath(path).route!=agent::WindowsStateStorageRoute::CurrentUser)return false;
        const auto attributes=GetFileAttributesW(path.c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES){const auto error=GetLastError();if(error!=ERROR_FILE_NOT_FOUND&&error!=ERROR_PATH_NOT_FOUND)return false;continue;}
        ResetHandle account(CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
            nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(account.value==INVALID_HANDLE_VALUE||!resetObjectSafe(account.value,true))return false;
    }
    return true;
}
bool encryptedIndexBackup(const std::filesystem::path& path,std::vector<std::uint8_t>& original)
{
    constexpr char entropyText[]="Devour account index recovery v1";
    constexpr std::string_view magic="RBACCTBK1";
    std::vector<std::uint8_t> plain(magic.begin(),magic.end());plain.insert(plain.end(),original.begin(),original.end());
    struct WipeBytes {std::vector<std::uint8_t>& bytes;~WipeBytes(){SecureZeroMemory(bytes.data(),bytes.size());}} wipe{plain};
    DATA_BLOB input{static_cast<DWORD>(plain.size()),plain.data()};
    DATA_BLOB entropy{sizeof(entropyText)-1U,reinterpret_cast<BYTE*>(const_cast<char*>(entropyText))};
    DATA_BLOB encrypted{};
    if(!CryptProtectData(&input,L"Devour local account index backup",&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&encrypted))return false;
    LocalMemory held{encrypted.pbData};
    const std::span<const std::uint8_t> ciphertext(encrypted.pbData,encrypted.cbData);
    if(profile::storage::atomicWriteFile(path,ciphertext)!=profile::storage::AtomicWriteError::None)return false;
    const auto saved=profile::storage::readFileBounded(path,MaximumListBytes+16384U);
    if(!saved.loaded())return false;
    DATA_BLOB stored{static_cast<DWORD>(saved.bytes.size()),const_cast<BYTE*>(saved.bytes.data())},decoded{};
    if(!CryptUnprotectData(&stored,nullptr,&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&decoded))return false;
    LocalMemory plaintext{decoded.pbData};
    const bool same=decoded.cbData==plain.size()&&std::equal(plain.begin(),plain.end(),decoded.pbData);
    if(decoded.pbData)SecureZeroMemory(decoded.pbData,decoded.cbData);
    return same;
}
#endif

[[nodiscard]] bool admitAccountPath(const std::filesystem::path& path,
    std::shared_ptr<void>& held, const bool replacement = false)
{
#ifdef _WIN32
    const auto admission = agent::admitWindowsStateStoragePath(path,
        replacement ? agent::WindowsStateStorageUse::AtomicReplace : agent::WindowsStateStorageUse::Read);
    held = admission.held;
    return admission.route == agent::WindowsStateStorageRoute::CurrentUser;
#else
    (void)path; (void)held; (void)replacement;
    return true;
#endif
}

[[nodiscard]] bool validId(const std::string& id)
{
    return id.empty() ||
        (id.size() == 32U && std::ranges::all_of(id, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        }));
}

[[nodiscard]] std::string text(const QJsonValue& value, const qsizetype maximum)
{
    const QString string = value.toString();
    return string.size() <= maximum ? string.toStdString() : std::string{};
}

[[nodiscard]] QString listPath(const std::filesystem::path& root)
{
    return QString::fromStdWString((root / "accounts.json").wstring());
}

template<class Result,class Function>
Result accountMutation(const std::function<bool(const std::function<void()>&)>& admission,
    Result refused,Function&& mutation)
{
    if(!admission)return mutation();
    Result result=refused;bool executed=false;
    const bool allowed=admission([&] {if(!executed){executed=true;result=mutation();}});
    return allowed && executed?result:refused;
}

} // namespace

ClientAccounts::ClientAccounts(std::filesystem::path rootDirectory,
    std::function<bool(const std::function<void()>&)> storageMutationAdmission)
    : root_(std::move(rootDirectory))
    , storageMutationAdmission_(std::move(storageMutationAdmission))
{
    load();
}

std::filesystem::path ClientAccounts::directoryOf(const std::string& id) const
{
    return id.empty() ? root_ : root_ / "accounts" / id;
}

std::filesystem::path ClientAccounts::activeDirectory() const
{
    const std::lock_guard lock(mutex_);
    return directoryOf(active_);
}

std::string ClientAccounts::activeId() const
{
    const std::lock_guard lock(mutex_);
    return active_;
}

std::vector<ClientAccount> ClientAccounts::list() const
{
    const std::lock_guard lock(mutex_);
    return accounts_;
}

std::size_t ClientAccounts::size() const
{
    const std::lock_guard lock(mutex_);
    return accounts_.size();
}

bool ClientAccounts::indexReadable() const
{
    const std::lock_guard lock(mutex_);
    return indexReadable_;
}

std::string ClientAccounts::storageError() const
{
    const std::lock_guard lock(mutex_);
    return storageError_;
}

bool ClientAccounts::canResetLocalIndex() const
{
    const std::lock_guard lock(mutex_);
#ifdef _WIN32
    if(indexReadable_||!resettableIndex_)return false;
    std::vector<std::uint8_t> observed;return readResetIndex(root_,observed)&&observed==resetIndexBytes_;
#else
    return false;
#endif
}

bool ClientAccounts::resetLocalIndex()
{
    return accountMutation(storageMutationAdmission_, false, [&]() -> bool {
    const std::lock_guard lock(mutex_);
#ifdef _WIN32
    if(indexReadable_||!resettableIndex_)return false;
    std::vector<std::uint8_t> previous;
    if(!readResetIndex(root_,previous)||previous!=resetIndexBytes_){storageError_="account_index_reset_refused";return false;}
    IndexWriterLock writer(root_);
    if(!writer.locked()){storageError_="account_index_reset_refused";return false;}
    const auto backup=root_/("accounts-index-backup-"+QUuid::createUuid().toString(QUuid::Id128).toStdString()+".dpapi");
    std::shared_ptr<void> backupProof,parentProof,listProof;
    const auto id=QUuid::createUuid().toString(QUuid::Id128).toLower().toStdString();
    if(!admitAccountPath(backup,backupProof,true)||!admitAccountPath(directoryOf(id),parentProof)||
        !admitAccountPath(root_/"accounts.json",listProof,true)||!encryptedIndexBackup(backup,previous)){
        storageError_="account_index_backup_failed";return false;
    }
    std::vector<std::uint8_t> current;
    if(!readResetIndex(root_,current)||current!=previous){storageError_="account_index_reset_refused";return false;}
    std::error_code error;
    if(!std::filesystem::create_directories(directoryOf(id),error)||error){storageError_="account_index_reset_failed";return false;}
    const auto oldAccounts=accounts_;const auto oldActive=active_;
    accounts_={{.id=id}};active_=id;
    if(!save(true)){
        accounts_=oldAccounts;active_=oldActive;
        std::filesystem::remove(directoryOf(id),error);
        return false;
    }
    indexReadable_=true;resettableIndex_=false;resetIndexBytes_.clear();storageError_.clear();return true;
#else
    storageError_="account_index_reset_unavailable";return false;
#endif

    });
}

std::string ClientAccounts::create()
{
    return accountMutation(storageMutationAdmission_, std::string{}, [&]() -> std::string {
    const std::lock_guard lock(mutex_);
    if (!indexReadable_ || accounts_.size() >= MaximumAccounts) {
        return {};
    }
    const std::string id =
        QUuid::createUuid().toString(QUuid::Id128).toLower().toStdString();
    std::shared_ptr<void> directoryProof, listProof;
    if (!admitAccountPath(directoryOf(id), directoryProof) ||
        !admitAccountPath(root_ / "accounts.json", listProof, true)) {
        storageError_ = "account_index_write_failed";
        return {};
    }
    std::error_code error;
    std::filesystem::create_directories(directoryOf(id), error);
    if (error || !validId(id)) {
        return {};
    }
    accounts_.push_back({.id = id});
    if (!save()) {
        accounts_.pop_back();
        // Only this newly created empty directory belongs to the failed
        // transaction. Never recursively remove another account's stores.
        std::filesystem::remove(directoryOf(id), error);
        return {};
    }
    return id;

    });
}

bool ClientAccounts::setActive(const std::string& id)
{
    return accountMutation(storageMutationAdmission_, false, [&]() -> bool {
    const std::lock_guard lock(mutex_);
    if (!indexReadable_) return false;
    std::shared_ptr<void> directoryProof, listProof;
    if (!admitAccountPath(directoryOf(id), directoryProof) ||
        !admitAccountPath(root_ / "accounts.json", listProof, true)) {
        storageError_ = "account_index_write_failed";
        return false;
    }
    if (std::ranges::none_of(accounts_, [&id](const auto& account) {
            return account.id == id;
        })) {
        return false;
    }
    const auto previous = active_;
    active_ = id;
    if (!save()) { active_ = previous; return false; }
    return true;

    });
}

bool ClientAccounts::remove(const std::string& id)
{
    return accountMutation(storageMutationAdmission_, false, [&]() -> bool {
    const std::lock_guard lock(mutex_);
    if (!indexReadable_) return false;
    const auto found = std::ranges::find(accounts_, id, &ClientAccount::id);
    if (found == accounts_.end() || id == active_) {
        return false;
    }
    std::shared_ptr<void> parentProof, directoryProof, listProof;
    if (!admitAccountPath(directoryOf(id).parent_path(), parentProof) ||
        !admitAccountPath(directoryOf(id), directoryProof) ||
        !admitAccountPath(root_ / "accounts.json", listProof, true)) {
        return false;
    }
    const auto previous = accounts_;
    accounts_.erase(found);
    if (!save()) { accounts_ = previous; return false; }
    if (!id.empty()) {
        // Retain canonical parents, not the directory being removed. The
        // no-reparse leaf was proved; remove_all removes links, not targets.
        directoryProof.reset();
        std::error_code error;
        std::filesystem::remove_all(directoryOf(id), error);
        if (error) {
            return false;
        }
    }
    return true;

    });
}

bool ClientAccounts::describe(const ClientAccount& description)
{
    return accountMutation(storageMutationAdmission_, false, [&]() -> bool {
    const std::lock_guard lock(mutex_);
    if (!indexReadable_) return false;
    std::shared_ptr<void> directoryProof, listProof;
    if (!admitAccountPath(directoryOf(active_), directoryProof) ||
        !admitAccountPath(root_ / "accounts.json", listProof, true)) {
        storageError_ = "account_index_write_failed";
        return false;
    }
    const auto found = std::ranges::find(accounts_, active_, &ClientAccount::id);
    if (found == accounts_.end()) {
        return false;
    }
    ClientAccount updated = description;
    updated.id = active_;
    if (found->title == updated.title && found->titles == updated.titles &&
        found->expiresAtUnixSeconds == updated.expiresAtUnixSeconds &&
        found->exitRegion == updated.exitRegion &&
        found->enrolled == updated.enrolled) {
        return true;
    }
    const auto previous = *found;
    *found = std::move(updated);
    if (!save()) { *found = previous; return false; }
    return true;

    });
}

void ClientAccounts::load()
{
    const std::lock_guard lock(mutex_);
    accounts_.clear();
    active_.clear();
    resettableIndex_=false;
    resetIndexBytes_.clear();
    std::shared_ptr<void> listProof;
    if (!admitAccountPath(root_ / "accounts.json", listProof)) {
        indexReadable_ = false;
        storageError_ = "account_index_read_failed";
        return;
    }
    std::error_code existenceError;
    const bool exists = std::filesystem::exists(root_ / "accounts.json", existenceError);
    if (!exists && !existenceError) {
        accounts_.push_back({});
        return;
    }
    QFile file(listPath(root_));
    if (existenceError || !file.open(QIODevice::ReadOnly)) {
        indexReadable_ = false;
        storageError_ = "account_index_read_failed";
        return;
    }
    QJsonParseError parseError;
    const auto bytes = file.read(MaximumListBytes + 1);
    const auto parsed = QJsonDocument::fromJson(bytes, &parseError);
    if (file.error() != QFileDevice::NoError || bytes.size() > MaximumListBytes ||
        parseError.error != QJsonParseError::NoError || !parsed.isObject()) {
        indexReadable_ = false;
        storageError_ = "account_index_invalid";
        resettableIndex_=true;
        resetIndexBytes_.assign(bytes.begin(),bytes.end());
        return;
    }
    const QJsonObject document = parsed.object();
    if (!document.value(QStringLiteral("accounts")).isArray() ||
        !document.value(QStringLiteral("active")).isString() ||
        document.value(QStringLiteral("accounts")).toArray().isEmpty() ||
        document.value(QStringLiteral("accounts")).toArray().size() > static_cast<qsizetype>(MaximumAccounts)) {
        indexReadable_ = false;
        storageError_ = "account_index_invalid";
        resettableIndex_=true;
        resetIndexBytes_.assign(bytes.begin(),bytes.end());
        return;
    }
    {
        for (const QJsonValue& value : document.value(QStringLiteral("accounts")).toArray()) {
            const QJsonObject item = value.toObject();
            ClientAccount account{
                .id = text(item.value(QStringLiteral("id")), 32),
                .title = text(item.value(QStringLiteral("title")), 128),
                .expiresAtUnixSeconds = static_cast<std::int64_t>(
                    item.value(QStringLiteral("expires_at")).toDouble()),
                .exitRegion = text(item.value(QStringLiteral("exit_region")), 2),
                .enrolled = item.value(QStringLiteral("enrolled")).toBool(),
            };
            const QJsonObject titles = item.value(QStringLiteral("titles")).toObject();
            for (auto it = titles.begin(); it != titles.end() && account.titles.size() < 16U; ++it) {
                if (it.key().size() == 2) {
                    account.titles.emplace_back(it.key().toStdString(), text(it.value(), 128));
                }
            }
            std::shared_ptr<void> directoryProof;
            std::error_code directoryError;
            const bool pathAdmitted=validId(account.id)&&admitAccountPath(directoryOf(account.id),directoryProof);
            if (item.value(QStringLiteral("id")).isString() &&
                item.value(QStringLiteral("id")).toString().size() <= 32 && validId(account.id) &&
                std::ranges::none_of(accounts_, [&account](const auto& existing) {
                    return existing.id == account.id;
                }) &&
                accounts_.size() < MaximumAccounts &&
                pathAdmitted &&
                (account.id.empty() || std::filesystem::is_directory(directoryOf(account.id), directoryError)) &&
                !directoryError) {
                accounts_.push_back(std::move(account));
            } else {
                accounts_.clear();
                indexReadable_ = false;
                storageError_ = "account_index_invalid";
                // An unsafe/reparse referenced directory is retained as a
                // refusal. A merely missing owned slot can be reset explicitly.
                resettableIndex_=!validId(account.id)||pathAdmitted;
                if(resettableIndex_)resetIndexBytes_.assign(bytes.begin(),bytes.end());
                return;
            }
        }
        const std::string active = text(document.value(QStringLiteral("active")), 32);
        if (document.value(QStringLiteral("active")).toString().size() <= 32 && validId(active) &&
            std::ranges::any_of(accounts_, [&active](const auto& account) {
                return account.id == active;
            })) {
            active_ = active;
        } else {
            accounts_.clear();
            indexReadable_ = false;
            storageError_ = "account_index_invalid";
            resettableIndex_=true;
            resetIndexBytes_.assign(bytes.begin(),bytes.end());
            return;
        }
    }
}

bool ClientAccounts::save(const bool indexLockHeld)
{
#ifdef _WIN32
    std::unique_ptr<IndexWriterLock> writer;
    if(!indexLockHeld){writer=std::make_unique<IndexWriterLock>(root_);if(!writer->locked()){storageError_="account_index_write_failed";return false;}}
#else
    (void)indexLockHeld;
#endif
    std::shared_ptr<void> listProof;
    if (!admitAccountPath(root_ / "accounts.json", listProof, true)) {
        storageError_ = "account_index_write_failed";
        return false;
    }
    QJsonArray accounts;
    for (const ClientAccount& account : accounts_) {
        QJsonObject titles;
        for (const auto& [language, title] : account.titles) {
            titles.insert(QString::fromStdString(language), QString::fromStdString(title));
        }
        accounts.append(QJsonObject{
            {QStringLiteral("id"), QString::fromStdString(account.id)},
            {QStringLiteral("title"), QString::fromStdString(account.title)},
            {QStringLiteral("titles"), titles},
            {QStringLiteral("expires_at"), static_cast<double>(account.expiresAtUnixSeconds)},
            {QStringLiteral("exit_region"), QString::fromStdString(account.exitRegion)},
            {QStringLiteral("enrolled"), account.enrolled},
        });
    }
    const QJsonObject document{
        {QStringLiteral("active"), QString::fromStdString(active_)},
        {QStringLiteral("accounts"), accounts},
    };
    const auto bytes = QJsonDocument(document).toJson(QJsonDocument::Compact);
    const bool saved = profile::storage::atomicWriteFile(root_ / "accounts.json",
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.constData()), static_cast<std::size_t>(bytes.size()))) ==
        profile::storage::AtomicWriteError::None;
    storageError_ = saved ? std::string{} : "account_index_write_failed";
    return saved;
}

} // namespace devour::app
