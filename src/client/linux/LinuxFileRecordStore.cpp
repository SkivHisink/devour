#include "client/linux/LinuxFileRecordStore.h"

#if defined(__linux__)

#include "client/SecretServiceRecordEnvelope.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace devour::client::linux_secure {
namespace {

using RecordError = LinuxSecretServiceRecordError;

constexpr std::array<std::uint8_t, 8> Magic{'D', 'V', 'R', 'E', 'C', 'v', '1', '\n'};
constexpr char LockName[] = ".lock";
constexpr std::size_t MaximumIdentifierSize = 255U;

class Fd final {
public:
    explicit Fd(int value = -1) noexcept : value_(value) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    ~Fd()
    {
        if (value_ >= 0) ::close(value_);
    }
    [[nodiscard]] int get() const noexcept { return value_; }
    [[nodiscard]] explicit operator bool() const noexcept { return value_ >= 0; }

private:
    int value_;
};

[[nodiscard]] bool privateDirectory(const struct stat& status) noexcept
{
    return S_ISDIR(status.st_mode) && status.st_uid == ::geteuid() && (status.st_mode & 0777U) == 0700U;
}

[[nodiscard]] bool privateFile(const struct stat& status) noexcept
{
    return S_ISREG(status.st_mode) && status.st_uid == ::geteuid() && status.st_nlink == 1U &&
        (status.st_mode & 0777U) == 0600U;
}

// Creates missing components of the secrets directory with mode 0700 and
// returns an O_DIRECTORY descriptor of it, verified as private and ours.
[[nodiscard]] Fd openPrivateDirectory(const std::filesystem::path& path, bool create)
{
    if (create) {
        std::error_code ignored;
        std::filesystem::create_directories(path.parent_path(), ignored);
        if (::mkdir(path.c_str(), 0700) == 0) {
            (void)::chmod(path.c_str(), 0700); // a restrictive umask must not lock us out
        } else if (errno != EEXIST) {
            return Fd{};
        }
    }
    struct stat linkStatus {};
    if (::lstat(path.c_str(), &linkStatus) != 0 || !privateDirectory(linkStatus)) return Fd{};
    Fd directory(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct stat status {};
    if (!directory || ::fstat(directory.get(), &status) != 0 || !privateDirectory(status) ||
        status.st_dev != linkStatus.st_dev || status.st_ino != linkStatus.st_ino) {
        return Fd{};
    }
    return directory;
}

[[nodiscard]] Fd lockDirectory(const Fd& directory)
{
    Fd lock(::openat(directory.get(), LockName, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    struct stat status {};
    if (!lock || ::fstat(lock.get(), &status) != 0 || !privateFile(status)) return Fd{};
    while (::flock(lock.get(), LOCK_EX) != 0) {
        if (errno != EINTR) return Fd{};
    }
    return lock;
}

void appendSize(std::vector<std::uint8_t>& out, std::size_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFFU));
}

[[nodiscard]] bool readSize(std::span<const std::uint8_t> data, std::size_t& offset, std::size_t& value)
{
    if (data.size() < offset || data.size() - offset < 4U) return false;
    value = 0;
    for (int index = 0; index < 4; ++index) value = (value << 8U) | data[offset++];
    return true;
}

struct Envelope {
    profile::SecretBytes binding;
    profile::SecretBytes record;
};

enum class ReadState { Absent, Loaded, Failed, Invalid };

struct ReadResult {
    ReadState state{ReadState::Failed};
    std::optional<Envelope> envelope;
};

[[nodiscard]] ReadResult readEnvelope(const Fd& directory, const std::string& name, std::size_t maximumRecordSize)
{
    Fd file(::openat(directory.get(), name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!file) return {errno == ENOENT ? ReadState::Absent : ReadState::Failed, std::nullopt};
    struct stat status {};
    if (::fstat(file.get(), &status) != 0 || !privateFile(status)) return {ReadState::Failed, std::nullopt};
    const std::size_t limit = Magic.size() + 8U + secret_service::MaximumBindingSize + maximumRecordSize;
    if (status.st_size < 0 || static_cast<std::uintmax_t>(status.st_size) > limit) return {ReadState::Invalid, std::nullopt};
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(status.st_size));
    std::size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t got = ::read(file.get(), bytes.data() + done, bytes.size() - done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            OPENSSL_cleanse(bytes.data(), bytes.size());
            return {ReadState::Failed, std::nullopt};
        }
        done += static_cast<std::size_t>(got);
    }
    const auto clear = [&bytes] { OPENSSL_cleanse(bytes.data(), bytes.size()); };
    const std::span<const std::uint8_t> data(bytes);
    std::size_t offset = Magic.size();
    std::size_t bindingSize = 0;
    std::size_t recordSize = 0;
    if (data.size() < Magic.size() || std::memcmp(data.data(), Magic.data(), Magic.size()) != 0 ||
        !readSize(data, offset, bindingSize) || bindingSize == 0U ||
        bindingSize > secret_service::MaximumBindingSize || data.size() - offset < bindingSize) {
        clear();
        return {ReadState::Invalid, std::nullopt};
    }
    std::vector<std::uint8_t> binding(data.begin() + static_cast<std::ptrdiff_t>(offset),
        data.begin() + static_cast<std::ptrdiff_t>(offset + bindingSize));
    offset += bindingSize;
    if (!readSize(data, offset, recordSize) || recordSize == 0U || recordSize > maximumRecordSize ||
        data.size() - offset != recordSize) {
        OPENSSL_cleanse(binding.data(), binding.size());
        clear();
        return {ReadState::Invalid, std::nullopt};
    }
    std::vector<std::uint8_t> record(data.begin() + static_cast<std::ptrdiff_t>(offset), data.end());
    clear();
    return {ReadState::Loaded, Envelope{profile::SecretBytes(std::move(binding)), profile::SecretBytes(std::move(record))}};
}

[[nodiscard]] bool sameBinding(std::span<const std::uint8_t> left, std::span<const std::uint8_t> right) noexcept
{
    return left.size() == right.size() && CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

[[nodiscard]] RecordError writeEnvelope(const Fd& directory, const std::string& name,
    std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding)
{
    std::vector<std::uint8_t> bytes(Magic.begin(), Magic.end());
    appendSize(bytes, binding.size());
    bytes.insert(bytes.end(), binding.begin(), binding.end());
    appendSize(bytes, record.size());
    bytes.insert(bytes.end(), record.begin(), record.end());
    const std::string temporary = name + ".tmp";
    (void)::unlinkat(directory.get(), temporary.c_str(), 0);
    RecordError result = RecordError::StorageFailure;
    {
        Fd file(::openat(directory.get(), temporary.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
        struct stat status {};
        if (file && ::fstat(file.get(), &status) == 0 && privateFile(status)) {
            std::size_t done = 0;
            bool ok = true;
            while (done < bytes.size()) {
                const ssize_t put = ::write(file.get(), bytes.data() + done, bytes.size() - done);
                if (put < 0 && errno == EINTR) continue;
                if (put <= 0) {
                    ok = false;
                    break;
                }
                done += static_cast<std::size_t>(put);
            }
            if (ok && ::fsync(file.get()) == 0 &&
                ::renameat(directory.get(), temporary.c_str(), directory.get(), name.c_str()) == 0 &&
                ::fsync(directory.get()) == 0) {
                result = RecordError::None;
            }
        }
    }
    OPENSSL_cleanse(bytes.data(), bytes.size());
    if (result != RecordError::None) (void)::unlinkat(directory.get(), temporary.c_str(), 0);
    return result;
}

[[nodiscard]] bool validIdentifier(const std::string& value) noexcept
{
    if (value.empty() || value.size() > MaximumIdentifierSize) return false;
    for (const char character : value) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x21U || byte > 0x7EU) return false;
    }
    return true;
}

} // namespace

LinuxFileRecordStore::LinuxFileRecordStore(std::string service, std::string account, std::size_t maximumRecordSize)
    : maximumRecordSize_(maximumRecordSize)
{
    if (!validIdentifier(service) || !validIdentifier(account) || maximumRecordSize == 0U ||
        maximumRecordSize > (std::numeric_limits<std::uint32_t>::max)()) {
        throw std::invalid_argument("invalid Linux file record store configuration");
    }
    const std::string identity = service + '\n' + account;
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(identity.data()), identity.size(), digest.data());
    static constexpr char Hex[] = "0123456789abcdef";
    for (const unsigned char byte : digest) {
        fileName_.push_back(Hex[byte >> 4U]);
        fileName_.push_back(Hex[byte & 0x0FU]);
    }
    fileName_ += ".record";
}

std::optional<std::filesystem::path> LinuxFileRecordStore::directory() const
{
    std::filesystem::path base;
    if (const char* data = std::getenv("XDG_DATA_HOME"); data != nullptr && *data == '/') {
        base = data;
    } else if (const char* home = std::getenv("HOME"); home != nullptr && *home == '/') {
        base = std::filesystem::path(home) / ".local" / "share";
    } else {
        return std::nullopt;
    }
    return base / "Devour" / "secrets";
}

bool LinuxFileRecordStore::exists() const
{
    const auto path = directory();
    if (!path) return false;
    struct stat status {};
    return ::lstat((*path / fileName_).c_str(), &status) == 0;
}

LinuxSecretServiceRecordLoad LinuxFileRecordStore::load() const
{
    try {
        const auto path = directory();
        if (!path) return {.error = RecordError::AccessDenied};
        const Fd folder = openPrivateDirectory(*path, false);
        if (!folder) {
            struct stat status {};
            return {.error = ::lstat(path->c_str(), &status) != 0 && errno == ENOENT ? RecordError::NotFound
                                                                                      : RecordError::AccessDenied};
        }
        const Fd lock = lockDirectory(folder);
        if (!lock) return {.error = RecordError::AccessDenied};
        auto loaded = readEnvelope(folder, fileName_, maximumRecordSize_);
        switch (loaded.state) {
        case ReadState::Absent:
            return {.error = RecordError::NotFound};
        case ReadState::Invalid:
            return {.error = RecordError::DecodeFailure};
        case ReadState::Failed:
            return {.error = RecordError::AccessDenied};
        case ReadState::Loaded:
            break;
        }
        return {.record = std::move(loaded.envelope->record), .error = RecordError::None};
    } catch (...) {
        return {.error = RecordError::StorageFailure};
    }
}

RecordError LinuxFileRecordStore::write(std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding,
    std::span<const std::uint8_t> expectedBinding, bool requireAbsent, bool requireBindingMatch) const
{
    try {
        if (record.empty() || record.size() > maximumRecordSize_ || binding.empty() ||
            binding.size() > secret_service::MaximumBindingSize ||
            (requireBindingMatch &&
                (expectedBinding.empty() || expectedBinding.size() > secret_service::MaximumBindingSize))) {
            return RecordError::InvalidRecord;
        }
        const auto path = directory();
        if (!path) return RecordError::AccessDenied;
        const Fd folder = openPrivateDirectory(*path, true);
        if (!folder) return RecordError::AccessDenied;
        const Fd lock = lockDirectory(folder);
        if (!lock) return RecordError::AccessDenied;
        auto current = readEnvelope(folder, fileName_, maximumRecordSize_);
        if (current.state == ReadState::Failed) return RecordError::AccessDenied;
        if (requireAbsent && current.state != ReadState::Absent) return RecordError::Conflict;
        if (requireBindingMatch) {
            if (current.state == ReadState::Absent) return RecordError::Conflict;
            if (current.state == ReadState::Invalid) return RecordError::DecodeFailure;
            if (!sameBinding(current.envelope->binding.bytes(), expectedBinding)) return RecordError::Conflict;
        }
        return writeEnvelope(folder, fileName_, record, binding);
    } catch (...) {
        return RecordError::StorageFailure;
    }
}

RecordError LinuxFileRecordStore::erase(std::span<const std::uint8_t> binding) const
{
    try {
        const auto path = directory();
        if (!path) return RecordError::AccessDenied;
        const Fd folder = openPrivateDirectory(*path, false);
        if (!folder) {
            struct stat status {};
            return ::lstat(path->c_str(), &status) != 0 && errno == ENOENT ? RecordError::NotFound
                                                                          : RecordError::AccessDenied;
        }
        const Fd lock = lockDirectory(folder);
        if (!lock) return RecordError::AccessDenied;
        auto current = readEnvelope(folder, fileName_, maximumRecordSize_);
        if (current.state == ReadState::Absent) return RecordError::NotFound;
        if (current.state == ReadState::Failed) return RecordError::AccessDenied;
        if (!binding.empty()) {
            if (current.state == ReadState::Invalid) return RecordError::DecodeFailure;
            if (!sameBinding(current.envelope->binding.bytes(), binding)) return RecordError::NotFound;
        }
        if (::unlinkat(folder.get(), fileName_.c_str(), 0) != 0) return RecordError::StorageFailure;
        return ::fsync(folder.get()) == 0 ? RecordError::None : RecordError::StorageFailure;
    } catch (...) {
        return RecordError::StorageFailure;
    }
}

RecordError LinuxFileRecordStore::save(std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding) const
{
    return write(record, binding, {}, false, false);
}

RecordError LinuxFileRecordStore::addIfAbsent(
    std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding) const
{
    return write(record, binding, {}, true, false);
}

RecordError LinuxFileRecordStore::replaceIfBindingMatches(std::span<const std::uint8_t> record,
    std::span<const std::uint8_t> expectedBinding, std::span<const std::uint8_t> replacementBinding) const
{
    return write(record, replacementBinding, expectedBinding, false, true);
}

RecordError LinuxFileRecordStore::remove() const
{
    return erase({});
}

RecordError LinuxFileRecordStore::removeIfBindingMatches(std::span<const std::uint8_t> binding) const
{
    if (binding.empty() || binding.size() > secret_service::MaximumBindingSize) return RecordError::InvalidRecord;
    return erase(binding);
}

} // namespace devour::client::linux_secure

#endif
