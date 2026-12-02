#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::uintmax_t MaximumVerifiedImageBytes =
    256U * 1024U * 1024U;

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.handle_)
    {
        other.handle_ = nullptr;
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    ~UniqueHandle()
    {
        reset();
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return handle_ != nullptr &&
            handle_ != INVALID_HANDLE_VALUE;
    }

private:
    void reset() noexcept
    {
        if (*this) {
            CloseHandle(handle_);
        }
        handle_ = nullptr;
    }

    HANDLE handle_;
};

[[nodiscard]] std::optional<std::wstring> tokenUserSid(
    const HANDLE token)
{
    DWORD required = 0;
    GetTokenInformation(
        token, TokenUser, nullptr, 0U, &required);
    if (required == 0U ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> buffer(required);
    if (!GetTokenInformation(
            token,
            TokenUser,
            buffer.data(),
            required,
            &required)) {
        return std::nullopt;
    }
    const auto* tokenUser =
        reinterpret_cast<const TOKEN_USER*>(buffer.data());
    LPWSTR sidString = nullptr;
    if (!ConvertSidToStringSidW(
            tokenUser->User.Sid, &sidString)) {
        return std::nullopt;
    }
    const std::wstring result(sidString);
    LocalFree(sidString);
    return result;
}

[[nodiscard]] std::optional<std::filesystem::path>
processImagePath(const HANDLE process)
{
    std::vector<wchar_t> buffer(32768U);
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(
            process, 0U, buffer.data(), &size) ||
        size == 0U || size >= buffer.size()) {
        return std::nullopt;
    }
    return std::filesystem::path(
        std::wstring(buffer.data(), size));
}

[[nodiscard]] std::string encodeHex(
    const std::span<const std::uint8_t> bytes)
{
    static constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    };
    std::string encoded;
    encoded.reserve(bytes.size() * 2U);
    for (const std::uint8_t byte : bytes) {
        encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
        encoded.push_back(Hex[byte & 0x0fU]);
    }
    return encoded;
}

struct ImageFileFacts {
    std::uint64_t volume{}, size{};
    std::array<std::uint8_t,16U> fileId{};
    std::int64_t modified{}, changed{};
    [[nodiscard]] bool operator==(const ImageFileFacts&) const noexcept = default;
};
[[nodiscard]] std::optional<ImageFileFacts> imageFileFacts(HANDLE image)
{
    FILE_ID_INFO id{};FILE_STANDARD_INFO standard{};FILE_BASIC_INFO basic{};FILE_ATTRIBUTE_TAG_INFO tag{};
    if(!GetFileInformationByHandleEx(image,FileIdInfo,&id,sizeof(id)) ||
        !GetFileInformationByHandleEx(image,FileStandardInfo,&standard,sizeof(standard)) ||
        !GetFileInformationByHandleEx(image,FileBasicInfo,&basic,sizeof(basic)) ||
        !GetFileInformationByHandleEx(image,FileAttributeTagInfo,&tag,sizeof(tag)) ||
        standard.Directory || standard.DeletePending || standard.EndOfFile.QuadPart<=0 ||
        static_cast<std::uint64_t>(standard.EndOfFile.QuadPart)>MaximumVerifiedImageBytes ||
        (tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return std::nullopt;
    ImageFileFacts result{.volume=id.VolumeSerialNumber,.size=static_cast<std::uint64_t>(standard.EndOfFile.QuadPart),
        .modified=basic.LastWriteTime.QuadPart,.changed=basic.ChangeTime.QuadPart};
    std::copy_n(id.FileId.Identifier,result.fileId.size(),result.fileId.begin());return result;
}
std::atomic<std::uint64_t> ImageHashBytes{},ImageHashes{},ImageCacheHits{};
[[nodiscard]] bool beforeDeadline(const std::optional<std::chrono::steady_clock::time_point>& deadline)
{return !deadline || std::chrono::steady_clock::now()<*deadline;}
[[nodiscard]] std::optional<std::string> hashImageHandle(HANDLE image,const ImageFileFacts& before,
    const std::optional<std::chrono::steady_clock::time_point> deadline, const bool observeAdmission = true)
{
    if(!beforeDeadline(deadline))return std::nullopt;
    LARGE_INTEGER start{};if(!SetFilePointerEx(image,start,nullptr,FILE_BEGIN))return std::nullopt;
    const std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> digest(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!digest || EVP_DigestInit_ex(digest.get(),EVP_sha256(),nullptr)!=1)return std::nullopt;
    std::array<std::uint8_t,65536U> buffer{};std::uint64_t total{};
    while(total<before.size){
        if(!beforeDeadline(deadline))return std::nullopt;
        DWORD read{};const auto wanted=static_cast<DWORD>((std::min<std::uint64_t>)(buffer.size(),before.size-total));
        if(!ReadFile(image,buffer.data(),wanted,&read,nullptr)||read==0U||read>wanted)return std::nullopt;
        total+=read;
        if (observeAdmission) {
            ImageHashBytes.fetch_add(read,std::memory_order_relaxed);
            if (processImageHashObservation) processImageHashObservation->bytesRead += read;
        }
        if(EVP_DigestUpdate(digest.get(),buffer.data(),read)!=1)return std::nullopt;
    }
    const auto after=imageFileFacts(image);
    std::array<std::uint8_t,32U> bytes{};unsigned length{};
    if(!after||*after!=before||!beforeDeadline(deadline)||
        EVP_DigestFinal_ex(digest.get(),bytes.data(),&length)!=1||length!=bytes.size())return std::nullopt;
    if (observeAdmission) {
        ImageHashes.fetch_add(1U,std::memory_order_relaxed);
        if (processImageHashObservation) ++processImageHashObservation->hashes;
    }
    return encodeHex(bytes);
}
[[nodiscard]] std::optional<std::uint64_t> processCreation(HANDLE process)
{
    FILETIME creation{},exit{},kernel{},user{};
    if(!GetProcessTimes(process,&creation,&exit,&kernel,&user))return std::nullopt;
    const auto value=static_cast<std::uint64_t>(creation.dwLowDateTime)|(static_cast<std::uint64_t>(creation.dwHighDateTime)<<32U);
    return value?std::optional{value}:std::nullopt;
}
class ProcessImageCache final {
    struct Entry {
        std::mutex mutex;
        UniqueHandle process,image;
        HANDLE wait{};
        std::uint32_t pid{};std::uint64_t creation{},use{};
        ImageFileFacts facts;
        std::string hash;
        // A callback never erases its own entry or touches the cache mutex.
        // The external owner unregisters/drains it before destroying context.
        static VOID CALLBACK exited(PVOID context,BOOLEAN) noexcept {
            auto& entry=*static_cast<Entry*>(context);
            std::lock_guard lock(entry.mutex);entry.image=UniqueHandle{};
        }
        ~Entry(){if(wait)UnregisterWaitEx(wait,INVALID_HANDLE_VALUE);}
    };
    std::timed_mutex mutex_;
    std::vector<std::unique_ptr<Entry>> entries_;
    std::uint64_t sequence_{};
public:
    [[nodiscard]] std::optional<std::string> hash(HANDLE process,std::uint32_t pid,
        const std::filesystem::path& path,const std::optional<std::chrono::steady_clock::time_point> deadline)
    {
        const auto creation=processCreation(process);
        if(!creation||WaitForSingleObject(process,0U)!=WAIT_TIMEOUT||!beforeDeadline(deadline))return std::nullopt;
        std::unique_lock<std::timed_mutex> cacheLock(mutex_,std::defer_lock);
        if(deadline){if(!cacheLock.try_lock_until(*deadline))return std::nullopt;}else cacheLock.lock();
        // Destruction drains callbacks without holding their entry mutex.
        std::erase_if(entries_,[](const auto& entry){return WaitForSingleObject(entry->process.get(),0U)!=WAIT_TIMEOUT;});
        const UniqueHandle observed(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        const auto observedFacts=observed?imageFileFacts(observed.get()):std::nullopt;
        if(!observedFacts||!beforeDeadline(deadline))return std::nullopt;
        for(auto cursor=entries_.begin();cursor!=entries_.end();++cursor){
            auto& entry=*cursor;
            if(entry->pid!=pid||entry->creation!=*creation)continue;
            {
                std::lock_guard entryLock(entry->mutex);
                const auto retainedFacts=entry->image?imageFileFacts(entry->image.get()):std::nullopt;
                if(retainedFacts&&*retainedFacts==entry->facts&&*observedFacts==entry->facts&&
                    WaitForSingleObject(process,0U)==WAIT_TIMEOUT&&beforeDeadline(deadline)){
                    entry->use=++sequence_;ImageCacheHits.fetch_add(1U,std::memory_order_relaxed);
                    if (processImageHashObservation) ++processImageHashObservation->cacheHits;
                    return entry->hash;
                }
            }
            // Changed identity/metadata drops the old proof. Draining outside
            // entry mutex lets an already queued exit callback finish safely.
            entries_.erase(cursor);break;
        }
        if(WaitForSingleObject(process,0U)!=WAIT_TIMEOUT||!beforeDeadline(deadline))return std::nullopt;
        auto entry=std::make_unique<Entry>();
        HANDLE retainedProcess{};
        if(!DuplicateHandle(GetCurrentProcess(),process,GetCurrentProcess(),&retainedProcess,0U,FALSE,DUPLICATE_SAME_ACCESS))return std::nullopt;
        entry->process=UniqueHandle(retainedProcess);
        // Reject preexisting writers and keep this exact image immutable for
        // the lifetime of the process; exit callback promptly releases it.
        entry->image=UniqueHandle(CreateFileW(path.c_str(),GENERIC_READ|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,
            nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr));
        const auto retainedFacts=entry->image?imageFileFacts(entry->image.get()):std::nullopt;
        if(!retainedFacts||*retainedFacts!=*observedFacts)return std::nullopt;
        const auto actual=hashImageHandle(entry->image.get(),*retainedFacts,deadline);
        if(!actual||WaitForSingleObject(process,0U)!=WAIT_TIMEOUT||processCreation(process)!=creation)return std::nullopt;
        entry->pid=pid;entry->creation=*creation;entry->facts=*retainedFacts;entry->hash=*actual;entry->use=++sequence_;
        if(!RegisterWaitForSingleObject(&entry->wait,entry->process.get(),Entry::exited,entry.get(),INFINITE,WT_EXECUTEONLYONCE))return std::nullopt;
        if(entries_.size()>=64U){
            const auto oldest=std::min_element(entries_.begin(),entries_.end(),[](const auto& a,const auto& b){return a->use<b->use;});
            entries_.erase(oldest);
        }
        entries_.push_back(std::move(entry));return actual;
    }
    [[nodiscard]] WindowsProcessImageHashStatistics statistics(){
        std::lock_guard cacheLock(mutex_);std::size_t retained{};
        for(const auto& entry:entries_){std::lock_guard lock(entry->mutex);retained+=entry->image?1U:0U;}
        return {ImageHashBytes.load(std::memory_order_relaxed),ImageHashes.load(std::memory_order_relaxed),
            ImageCacheHits.load(std::memory_order_relaxed),entries_.size(),retained};
    }
};
ProcessImageCache& processImageCache(){static ProcessImageCache cache;return cache;}

} // namespace

class DiagnosticActorFactory final {
public:
    [[nodiscard]] static AuthenticatedDiagnosticActor create(AuthenticatedDiagnosticActor::OwnerKey key,
        const std::uint64_t epoch, std::shared_ptr<const IDiagnosticActorLifetime> lifetime,
        const WindowsProtectionPrincipalScope& scope)
    { return AuthenticatedDiagnosticActor(key, epoch, std::move(lifetime), scope.principalDigest, scope.logonDigest); }
};

namespace {
[[nodiscard]] bool tokenHasMediumIntegrity(const HANDLE token) noexcept
{
    struct IntegrityInformation {
        TOKEN_MANDATORY_LABEL label{};
        BYTE sidBuffer[SECURITY_MAX_SID_SIZE]{};
    } integrity;
    DWORD returned = 0U;
    if (!GetTokenInformation(token, TokenIntegrityLevel, &integrity, sizeof(integrity), &returned) ||
        returned < sizeof(integrity.label)) return false;
    const auto sid = integrity.label.Label.Sid;
    const SID_IDENTIFIER_AUTHORITY mandatoryAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
    return sid && IsValidSid(sid) && *GetSidSubAuthorityCount(sid) == 1U &&
        std::ranges::equal(GetSidIdentifierAuthority(sid)->Value, mandatoryAuthority.Value) &&
        *GetSidSubAuthority(sid, 0U) >= SECURITY_MANDATORY_MEDIUM_RID;
}

class HeldDiagnosticProcess final : public IDiagnosticActorLifetime {
public:
    HeldDiagnosticProcess(UniqueHandle process, UniqueHandle token)
        : process_(std::move(process)), token_(std::move(token)) { }
    [[nodiscard]] bool alive() const noexcept override
    {
        if (!process_ || !token_) return false;
        const auto result = WaitForSingleObject(process_.get(), 0U);
        if (result == WAIT_FAILED) {
            const auto error = GetLastError();
            return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7000), error);
        }
        // A retained caller may be offered the owner-only escape lane after
        // the pinned runtime rotates. Recheck the live token on that path too.
        return result == WAIT_TIMEOUT && tokenHasMediumIntegrity(token_.get());
    }
private:
    UniqueHandle process_;
    UniqueHandle token_;
};
}

std::optional<AuthenticatedDiagnosticActor::OwnerKey> diagnosticActorOwnerKeyFromEvidence(
    const WindowsDiagnosticIdentityEvidence& input) noexcept
{
    try {
        if (input.processId == 0U || input.creationTime == 0U || input.authorizationEpoch == 0U ||
            input.userSid.size() < 5U || input.userSid.size() > 184U || !input.userSid.starts_with(L"S-1-") ||
            !isCanonicalSha256(input.verifiedImageSha256) || !std::ranges::all_of(input.userSid,
                [](const wchar_t value) { return value >= 0x20 && value < 0x7f; })) return std::nullopt;
        std::vector<std::uint8_t> evidence;
        const auto append = [&evidence](const std::uint64_t value, const std::size_t bytes) {
            for (std::size_t index = 0U; index < bytes; ++index) evidence.push_back(static_cast<std::uint8_t>(value >> (index * 8U)));
        };
        append(input.userSid.size(), 4U);
        for (const wchar_t character : input.userSid) append(static_cast<std::uint16_t>(character), 2U);
        append(input.logonLow, 4U);
        append(input.logonHigh, 4U);
        append(input.processId, 4U);
        append(input.creationTime, 8U);
        append(input.authorizationEpoch, 8U);
        for (const char character : input.verifiedImageSha256) evidence.push_back(static_cast<std::uint8_t>(
            character >= 'A' && character <= 'F' ? character - 'A' + 'a' : character));
        AuthenticatedDiagnosticActor::OwnerKey digest{};
        unsigned int length = 0U;
        if (EVP_Digest(evidence.data(), evidence.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1 || length != digest.size()) return std::nullopt;
        return digest;
    } catch (...) { return std::nullopt; }
}

std::optional<WindowsProtectionPrincipalScope> protectionPrincipalScopeFromEvidence(
    const WindowsDiagnosticIdentityEvidence& input) noexcept
{
    try {
        // The production source is the token held by native capture below.
        // Checking the complete evidence here is not an authentication API.
        if (!diagnosticActorOwnerKeyFromEvidence(input)) return std::nullopt;
        const auto digest = [](const std::vector<std::uint8_t>& bytes,
                               AuthenticatedDiagnosticActor::OwnerKey& output) {
            unsigned int length = 0U;
            return EVP_Digest(bytes.data(), bytes.size(), output.data(), &length,
                EVP_sha256(), nullptr) == 1 && length == output.size() &&
                output != AuthenticatedDiagnosticActor::OwnerKey{};
        };
        const auto domainBytes = [](const std::string_view domain) {
            std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
            bytes.push_back(0U);
            return bytes;
        };
        auto principalBytes = domainBytes("Devour protection principal v1");
        principalBytes.push_back(static_cast<std::uint8_t>(input.userSid.size()));
        principalBytes.push_back(static_cast<std::uint8_t>(input.userSid.size() >> 8U));
        for (const wchar_t character : input.userSid) {
            principalBytes.push_back(static_cast<std::uint8_t>(character));
            principalBytes.push_back(static_cast<std::uint8_t>(static_cast<std::uint16_t>(character) >> 8U));
        }
        WindowsProtectionPrincipalScope scope;
        if (!digest(principalBytes, scope.principalDigest)) return std::nullopt;
        auto logonBytes = domainBytes("Devour protection logon v1");
        logonBytes.insert(logonBytes.end(), scope.principalDigest.begin(), scope.principalDigest.end());
        for (const auto word : {input.logonLow, input.logonHigh}) {
            for (std::size_t index = 0U; index < 4U; ++index)
                logonBytes.push_back(static_cast<std::uint8_t>(word >> (index * 8U)));
        }
        if (!digest(logonBytes, scope.logonDigest)) return std::nullopt;
        return scope;
    } catch (...) { return std::nullopt; }
}

std::optional<AuthenticatedDiagnosticActor> captureAuthenticatedDiagnosticActor(
    const std::uint32_t processId, const std::wstring_view expectedUserSid,
    const std::string_view expectedImageSha256, const std::uint64_t authorizationEpoch) noexcept
{
    try {
        if (processId == 0U || authorizationEpoch == 0U || expectedUserSid.empty() || !isCanonicalSha256(expectedImageSha256)) return std::nullopt;
        UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, processId));
        if (!process || WaitForSingleObject(process.get(), 0U) != WAIT_TIMEOUT) return std::nullopt;
        HANDLE rawToken = nullptr;
        if (!OpenProcessToken(process.get(), TOKEN_QUERY, &rawToken)) return std::nullopt;
        UniqueHandle token(rawToken);
        if (!tokenHasMediumIntegrity(token.get())) return std::nullopt;
        const auto actualSid = tokenUserSid(token.get());
        const auto imagePath = processImagePath(process.get());
        if (!actualSid || *actualSid != expectedUserSid || !imagePath) return std::nullopt;
        const auto actualHash = processImageCache().hash(process.get(),processId,*imagePath,std::nullopt);
        if (!actualHash || !sha256Equals(*actualHash, expectedImageSha256)) return std::nullopt;
        TOKEN_STATISTICS statistics{};
        DWORD returned = 0U;
        FILETIME creation{}, exit{}, kernel{}, user{};
        if (!GetTokenInformation(token.get(), TokenStatistics, &statistics, sizeof(statistics), &returned) ||
            returned < sizeof(statistics) || !GetProcessTimes(process.get(), &creation, &exit, &kernel, &user) ||
            WaitForSingleObject(process.get(), 0U) != WAIT_TIMEOUT) return std::nullopt;
        // Canonical fixed-width evidence and bounded SID text feed only an
        // opaque local owner digest. The held process handle defeats PID reuse.
        const WindowsDiagnosticIdentityEvidence evidence{.userSid = *actualSid,
            .logonLow = statistics.AuthenticationId.LowPart, .logonHigh = static_cast<std::uint32_t>(statistics.AuthenticationId.HighPart),
            .processId = processId, .creationTime = static_cast<std::uint64_t>(creation.dwLowDateTime) |
                (static_cast<std::uint64_t>(creation.dwHighDateTime) << 32U), .authorizationEpoch = authorizationEpoch,
            .verifiedImageSha256 = *actualHash};
        const auto digest = diagnosticActorOwnerKeyFromEvidence(evidence);
        const auto principal = protectionPrincipalScopeFromEvidence(evidence);
        if (!digest || !principal) return std::nullopt;
        auto lifetime = std::make_shared<HeldDiagnosticProcess>(std::move(process), std::move(token));
        if (!lifetime->alive()) return std::nullopt;
        return DiagnosticActorFactory::create(*digest, authorizationEpoch, std::move(lifetime), *principal);
    } catch (...) { return std::nullopt; }
}

std::optional<std::wstring> currentProcessUserSid()
{
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::nullopt;
    }
    const UniqueHandle token(rawToken);
    return tokenUserSid(token.get());
}

static std::optional<std::string> fileSha256Bounded(
    const std::filesystem::path& path, const std::optional<std::chrono::steady_clock::time_point> deadline)
{
    try {
        if (deadline && std::chrono::steady_clock::now() >= *deadline) return std::nullopt;
        // Use the native read result, rather than inferring GetLastError after
        // an iostream has already closed its file or translated the failure.
        const UniqueHandle input(CreateFileW(path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
        if (!input) {
            const auto error = GetLastError();
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7001), error);
            return std::nullopt;
        }
        LARGE_INTEGER nativeSize{};
        if (!GetFileSizeEx(input.get(), &nativeSize)) {
            const auto error = GetLastError();
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7002), error);
            return std::nullopt;
        }
        if (nativeSize.QuadPart < 0 || static_cast<std::uintmax_t>(nativeSize.QuadPart) > MaximumVerifiedImageBytes) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7003));
            return std::nullopt;
        }
        const auto expectedSize = static_cast<std::uintmax_t>(nativeSize.QuadPart);
        using ContextPointer =
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
        ContextPointer context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!context ||
            EVP_DigestInit_ex(
                context.get(), EVP_sha256(), nullptr) != 1) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7004));
            return std::nullopt;
        }

        std::array<char, 64U * 1024U> buffer{};
        std::uintmax_t totalBytes = 0U;
        for (;;) {
            if (deadline && std::chrono::steady_clock::now() >= *deadline) return std::nullopt;
            DWORD count{};
            if (!ReadFile(input.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) {
                const auto error = GetLastError();
                windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7005), error);
                return std::nullopt;
            }
            if (count == 0) break;
            if (count > 0) {
                const auto countBytes =
                    static_cast<std::uintmax_t>(count);
                if (countBytes >
                        MaximumVerifiedImageBytes - totalBytes ||
                    EVP_DigestUpdate(
                        context.get(),
                        buffer.data(),
                        static_cast<std::size_t>(count)) != 1) {
                    windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7006));
                    return std::nullopt;
                }
                totalBytes += countBytes;
            }
        }
        if (totalBytes != expectedSize) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7007));
            return std::nullopt;
        }

        std::array<std::uint8_t, 32> digest{};
        unsigned int digestSize = 0;
        if (EVP_DigestFinal_ex(
                context.get(),
                digest.data(),
                &digestSize) != 1 ||
            digestSize != digest.size()) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(7008));
            return std::nullopt;
        }
        if (deadline && std::chrono::steady_clock::now() >= *deadline) return std::nullopt;
        return encodeHex(digest);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::string> fileSha256(const std::filesystem::path& path)
{ return fileSha256Bounded(path, std::nullopt); }

std::shared_ptr<void> holdWindowsVerifiedImage(const std::filesystem::path& path,
    const std::string_view expectedSha256) noexcept
{
    try {
        if (!isCanonicalSha256(expectedSha256)) return {};
        UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
        if (!file) return {};
        const auto facts = imageFileFacts(file.get());
        if (!facts) return {};
        const auto digest = hashImageHandle(file.get(), *facts, std::nullopt, false);
        if (!digest || !sha256Equals(*digest, expectedSha256)) return {};
        return std::make_shared<UniqueHandle>(std::move(file));
    } catch (...) {
        return {};
    }
}

WindowsProcessImageHashStatistics windowsProcessImageHashStatistics()
{return processImageCache().statistics();}

std::optional<std::string> currentProcessImageSha256()
{
    const auto path = currentProcessImagePath();
    if (!path.has_value()) {
        return std::nullopt;
    }
    return fileSha256(*path);
}

std::optional<std::filesystem::path> currentProcessImagePath()
{
    return processImagePath(GetCurrentProcess());
}

bool isCanonicalSha256(const std::string_view value) noexcept
{
    if (value.size() != 64U) {
        return false;
    }
    // Either case. The digits of a hash carry meaning; their case does not,
    // and every tool disagrees about it -- Get-FileHash returns upper, sha256sum
    // and certutil return lower, and this project pins lower everywhere else.
    // Accepting only one spelling meant the installer's own hashes were
    // rejected by the agent it had just installed, and the service refused to
    // start with a code that says nothing about case.
    return std::ranges::all_of(
        value,
        [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') ||
                (character >= 'A' && character <= 'F');
        });
}

bool sha256Equals(
    const std::string_view left, const std::string_view right) noexcept
{
    // Compared without regard to case for the same reason it is accepted that
    // way. Not constant time on purpose: these are public digests of files
    // anyone holding the machine can hash themselves, not secrets.
    if (left.size() != right.size()) {
        return false;
    }
    return std::equal(
        left.begin(),
        left.end(),
        right.begin(),
        [](const char first, const char second) {
            const auto fold = [](const char character) {
                return (character >= 'A' && character <= 'F')
                    ? static_cast<char>(character - 'A' + 'a')
                    : character;
            };
            return fold(first) == fold(second);
        });
}

bool processIdentityMatches(
    const std::uint32_t processId,
    const std::wstring_view expectedUserSid,
    const std::string_view expectedImageSha256)
{
    if (processId == 0U || expectedUserSid.empty() ||
        !isCanonicalSha256(expectedImageSha256)) {
        return false;
    }

    const UniqueHandle process(OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,
        FALSE,
        processId));
    if (!process) {
        return false;
    }

    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(
            process.get(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    const UniqueHandle token(rawToken);
    const auto actualSid = tokenUserSid(token.get());
    const auto imagePath = processImagePath(process.get());
    if (!actualSid.has_value() || !imagePath.has_value() ||
        *actualSid != expectedUserSid) {
        return false;
    }
    const auto actualHash = processImageCache().hash(process.get(),processId,*imagePath,std::nullopt);
    return WaitForSingleObject(process.get(),0U)==WAIT_TIMEOUT && actualHash.has_value() &&
        sha256Equals(*actualHash, expectedImageSha256);
}

bool processIdentityMatchesBeforeDeadline(
    const std::uint32_t processId,
    const std::wstring_view expectedUserSid,
    const std::string_view expectedImageSha256, const std::chrono::steady_clock::time_point deadline)
{
    if (std::chrono::steady_clock::now() >= deadline) return false;
    if (processId == 0U || expectedUserSid.empty() ||
        !isCanonicalSha256(expectedImageSha256)) {
        return false;
    }

    const UniqueHandle process(OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,
        FALSE,
        processId));
    if (!process) {
        return false;
    }

    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(
            process.get(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    const UniqueHandle token(rawToken);
    const auto actualSid = tokenUserSid(token.get());
    const auto imagePath = processImagePath(process.get());
    if (!actualSid.has_value() || !imagePath.has_value() ||
        *actualSid != expectedUserSid) {
        return false;
    }
    const auto actualHash = processImageCache().hash(process.get(),processId,*imagePath,deadline);
    return std::chrono::steady_clock::now() < deadline && WaitForSingleObject(process.get(),0U)==WAIT_TIMEOUT && actualHash.has_value() &&
        sha256Equals(*actualHash, expectedImageSha256);
}

namespace {

// Adds one allow entry to a kernel object's DACL, keeping everything else.
[[nodiscard]] bool grantKernelObjectAccess(
    const HANDLE object, const DWORD access, const PSID sid,
    const ACCESS_MODE mode = GRANT_ACCESS)
{
    PACL currentDacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(
            object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
            nullptr, nullptr, &currentDacl, nullptr, &descriptor) !=
        ERROR_SUCCESS) {
        return false;
    }
    const std::unique_ptr<void, decltype(&LocalFree)> descriptorOwner(
        descriptor, LocalFree);

    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = access;
    entry.grfAccessMode = mode;
    entry.grfInheritance = NO_INHERITANCE;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_USER;
    entry.Trustee.ptstrName = static_cast<LPWSTR>(sid);
    PACL updatedDacl = nullptr;
    if (SetEntriesInAclW(1U, &entry, currentDacl, &updatedDacl) !=
        ERROR_SUCCESS) {
        return false;
    }
    const std::unique_ptr<void, decltype(&LocalFree)> daclOwner(
        updatedDacl, LocalFree);
    return SetSecurityInfo(
               object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
               nullptr, nullptr, updatedDacl, nullptr) == ERROR_SUCCESS;
}

} // namespace

bool grantProcessIdentityQuery(const std::wstring_view userSid)
{
    if (userSid.empty()) {
        return false;
    }
    const std::wstring sidText(userSid);
    PSID rawSid = nullptr;
    if (!ConvertStringSidToSidW(sidText.c_str(), &rawSid)) {
        return false;
    }
    const std::unique_ptr<void, decltype(&LocalFree)> sidOwner(
        rawSid, LocalFree);
    if (!grantKernelObjectAccess(
            GetCurrentProcess(), PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE, rawSid)) {
        return false;
    }
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(), READ_CONTROL | WRITE_DAC, &rawToken)) {
        return false;
    }
    const UniqueHandle token(rawToken);
    return grantKernelObjectAccess(token.get(), TOKEN_QUERY, rawSid);
}

bool revokeProcessIdentityQuery(const std::wstring_view userSid)
{
    const std::wstring text(userSid);
    PSID rawSid = nullptr;
    if (text.empty() || !ConvertStringSidToSidW(text.c_str(), &rawSid)) return false;
    const std::unique_ptr<void, decltype(&LocalFree)> sidOwner(rawSid, LocalFree);
    if (!grantKernelObjectAccess(GetCurrentProcess(), 0U, rawSid, REVOKE_ACCESS)) return false;
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), READ_CONTROL | WRITE_DAC, &rawToken)) return false;
    const UniqueHandle token(rawToken);
    return grantKernelObjectAccess(token.get(), 0U, rawSid, REVOKE_ACCESS);
}

} // namespace devour::agent

#endif
