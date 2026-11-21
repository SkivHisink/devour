#include "client/linux/LinuxSecretServiceRecordStore.h"
#if defined(__linux__) && !defined(DEVOUR_LINUX_STORAGE_HOST_CONTRACT)
#include "client/linux/LinuxFileRecordStore.h"
#define DEVOUR_LINUX_FILE_RECORD_FALLBACK 1
#endif

#if defined(__linux__) || \
    defined(DEVOUR_LINUX_STORAGE_HOST_CONTRACT)

#include "client/SecretServiceRecordEnvelope.h"
#include "client/SecretServiceSessionCrypto.h"

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusError>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusVariant>
#include <QList>
#include <QMap>
#include <QString>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <openssl/crypto.h>
#if defined(__linux__)
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client::linux_secure {
namespace {

using RecordError = LinuxSecretServiceRecordError;

constexpr std::string_view ApplicationAttribute =
    "com.devour.client";
constexpr char LockFileName[] = "devour-secret-service.lock";
// Ubuntu 22.04's linux/magic.h predates the CIFS_SUPER_MAGIC symbol. The
// statfs(2) ABI value is stable and must still be rejected as a remote store.
constexpr unsigned long CifsSuperMagic = 0xFF534D42UL;
constexpr char ServiceBusName[] = "org.freedesktop.secrets";
constexpr char ServicePath[] = "/org/freedesktop/secrets";
constexpr char DefaultCollectionPath[] =
    "/org/freedesktop/secrets/aliases/default";
constexpr char ServiceInterface[] = "org.freedesktop.Secret.Service";
constexpr char CollectionInterface[] =
    "org.freedesktop.Secret.Collection";
constexpr char ItemInterface[] = "org.freedesktop.Secret.Item";
constexpr char SessionInterface[] = "org.freedesktop.Secret.Session";
constexpr char PromptInterface[] = "org.freedesktop.Secret.Prompt";
constexpr char EncryptedSessionAlgorithm[] =
    "dh-ietf1024-sha256-aes128-cbc-pkcs7";
constexpr char SecretContentType[] =
    "application/octet-stream";
constexpr char RootObjectPath[] = "/";
constexpr std::size_t MaximumConfigurationValueSize = 255U;
constexpr std::size_t EnvelopeOverhead =
    16U + secret_service::MaximumBindingSize;

struct SecretValue {
    QDBusObjectPath session;
    QByteArray parameters;
    QByteArray value;
    QString contentType;
};

QDBusArgument& operator<<(QDBusArgument& argument, const SecretValue& value)
{
    argument.beginStructure();
    argument << value.session << value.parameters << value.value
             << value.contentType;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(
    const QDBusArgument& argument,
    SecretValue& value)
{
    argument.beginStructure();
    argument >> value.session >> value.parameters >> value.value >>
        value.contentType;
    argument.endStructure();
    return argument;
}

void registerDbusTypes()
{
    static const bool Registered = [] {
        qRegisterMetaType<SecretValue>();
        qDBusRegisterMetaType<SecretValue>();
        qDBusRegisterMetaType<QList<QDBusObjectPath>>();
        qDBusRegisterMetaType<QMap<QString, QString>>();
        return true;
    }();
    static_cast<void>(Registered);
}

#if defined(__linux__)
class OwnedFd final {
public:
    explicit OwnedFd(const int value = -1) noexcept : value_(value) {}
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    OwnedFd(OwnedFd&& other) noexcept
        : value_(std::exchange(other.value_, -1))
    {
    }
    ~OwnedFd()
    {
        if (value_ >= 0) {
            close(value_);
        }
    }
    [[nodiscard]] int get() const noexcept { return value_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return value_ >= 0;
    }

private:
    int value_;
};

[[nodiscard]] bool isRemoteFilesystem(const long type) noexcept
{
    if (static_cast<unsigned long>(type) == CifsSuperMagic) {
        return true;
    }
    switch (type) {
    case NFS_SUPER_MAGIC:
    case NCP_SUPER_MAGIC:
    case CODA_SUPER_MAGIC:
    case AFS_SUPER_MAGIC:
    case V9FS_MAGIC:
        return true;
    default:
        return false;
    }
}

[[nodiscard]] bool validRuntimeDirectory(
    const struct stat& status) noexcept
{
    return S_ISDIR(status.st_mode) && status.st_uid == geteuid() &&
        (status.st_mode & 0777U) == 0700U;
}

[[nodiscard]] std::optional<OwnedFd> acquireProcessLock()
{
    const char* configured = std::getenv("XDG_RUNTIME_DIR");
    if (configured == nullptr || *configured == '\0') {
        return std::nullopt;
    }
    const std::filesystem::path runtimeDirectory(configured);
    if (!runtimeDirectory.is_absolute()) {
        return std::nullopt;
    }

    struct stat pathStatus {};
    if (lstat(runtimeDirectory.c_str(), &pathStatus) != 0 ||
        !validRuntimeDirectory(pathStatus)) {
        return std::nullopt;
    }
    OwnedFd directory(open(
        runtimeDirectory.c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct stat descriptorStatus {};
    struct statfs filesystemStatus {};
    if (!directory || fstat(directory.get(), &descriptorStatus) != 0 ||
        !validRuntimeDirectory(descriptorStatus) ||
        descriptorStatus.st_dev != pathStatus.st_dev ||
        descriptorStatus.st_ino != pathStatus.st_ino ||
        fstatfs(directory.get(), &filesystemStatus) != 0 ||
        isRemoteFilesystem(filesystemStatus.f_type)) {
        return std::nullopt;
    }

    OwnedFd lock(openat(
        directory.get(),
        LockFileName,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
        0600));
    struct stat lockStatus {};
    if (!lock || fstat(lock.get(), &lockStatus) != 0 ||
        !S_ISREG(lockStatus.st_mode) ||
        lockStatus.st_uid != geteuid() || lockStatus.st_nlink != 1 ||
        (lockStatus.st_mode & 0777U) != 0600U) {
        return std::nullopt;
    }
    while (flock(lock.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            return std::nullopt;
        }
    }
    return std::optional<OwnedFd>(std::move(lock));
}
#else
struct HostContractProcessLock final {
};

[[nodiscard]] std::optional<HostContractProcessLock>
acquireProcessLock()
{
    // The host contract compiles Qt D-Bus and every typed adapter only. It
    // cannot substitute for Linux ownership, mode, filesystem, and flock
    // acceptance, so it must never yield a usable runtime lock.
    return std::nullopt;
}
#endif

[[nodiscard]] bool isValidConfigurationValue(
    const std::string_view value) noexcept
{
    if (value.empty() || value.size() > MaximumConfigurationValueSize) {
        return false;
    }
    for (const char character : value) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x21U || byte > 0x7eU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool isAccessDenied(const QDBusError& error)
{
    const QString name = error.name();
    return name.contains(QStringLiteral("AccessDenied"),
                         Qt::CaseInsensitive) ||
        name.endsWith(QStringLiteral(".IsLocked"));
}

[[nodiscard]] RecordError mapDbusError(const QDBusMessage& reply)
{
    if (reply.type() != QDBusMessage::ErrorMessage) {
        return RecordError::None;
    }
    return isAccessDenied(QDBusError(reply))
        ? RecordError::AccessDenied
        : RecordError::StorageFailure;
}

[[nodiscard]] std::optional<QByteArray> byteArrayFromVariant(
    const QVariant& value)
{
    QVariant unwrapped = value;
    if (value.canConvert<QDBusVariant>()) {
        unwrapped = value.value<QDBusVariant>().variant();
    }
    if (!unwrapped.canConvert<QByteArray>()) {
        return std::nullopt;
    }
    return unwrapped.toByteArray();
}

[[nodiscard]] std::optional<QList<QDBusObjectPath>> objectPathsFrom(
    const QVariant& value)
{
    if (value.canConvert<QList<QDBusObjectPath>>()) {
        return value.value<QList<QDBusObjectPath>>();
    }
    if (!value.canConvert<QDBusArgument>()) {
        return std::nullopt;
    }
    QList<QDBusObjectPath> paths;
    const QDBusArgument argument = value.value<QDBusArgument>();
    argument.beginArray();
    while (!argument.atEnd()) {
        QDBusObjectPath path;
        argument >> path;
        paths.push_back(std::move(path));
    }
    argument.endArray();
    return paths;
}

[[nodiscard]] std::optional<QDBusObjectPath> objectPathFrom(
    const QVariant& value)
{
    if (!value.canConvert<QDBusObjectPath>()) {
        return std::nullopt;
    }
    return value.value<QDBusObjectPath>();
}

[[nodiscard]] std::optional<SecretValue> secretValueFrom(
    const QVariant& value)
{
    if (value.canConvert<SecretValue>()) {
        return value.value<SecretValue>();
    }
    if (!value.canConvert<QDBusArgument>()) {
        return std::nullopt;
    }
    SecretValue secret;
    value.value<QDBusArgument>() >> secret;
    return secret;
}

class EncryptedSession final {
public:
    EncryptedSession(QDBusObjectPath path, profile::SecretBytes key)
        : path_(std::move(path)), key_(std::move(key))
    {
    }
    EncryptedSession(const EncryptedSession&) = delete;
    EncryptedSession& operator=(const EncryptedSession&) = delete;
    EncryptedSession(EncryptedSession&&) noexcept = default;

    ~EncryptedSession()
    {
        QDBusInterface session(
            QString::fromLatin1(ServiceBusName),
            path_.path(),
            QString::fromLatin1(SessionInterface),
            QDBusConnection::sessionBus());
        session.call(QDBus::NoBlock, QStringLiteral("Close"));
    }

    [[nodiscard]] const QDBusObjectPath& path() const noexcept
    {
        return path_;
    }
    [[nodiscard]] std::span<const std::uint8_t> key() const noexcept
    {
        return key_.bytes();
    }

private:
    QDBusObjectPath path_;
    profile::SecretBytes key_;
};

struct SessionOpenResult {
    std::optional<EncryptedSession> session;
    RecordError error{RecordError::None};
};

[[nodiscard]] SessionOpenResult openEncryptedSession()
{
    auto keyPair = secret_service::generateDhKeyPair();
    if (!keyPair) {
        return {.error = RecordError::StorageFailure};
    }
    const QByteArray publicKey(
        reinterpret_cast<const char*>(keyPair->publicKey.data()),
        static_cast<qsizetype>(keyPair->publicKey.size()));
    QDBusInterface service(
        QString::fromLatin1(ServiceBusName),
        QString::fromLatin1(ServicePath),
        QString::fromLatin1(ServiceInterface),
        QDBusConnection::sessionBus());
    const QDBusMessage reply = service.callWithArgumentList(
        QDBus::Block,
        QStringLiteral("OpenSession"),
        QVariantList{
            QString::fromLatin1(EncryptedSessionAlgorithm),
            QVariant::fromValue(QDBusVariant(publicKey)),
        });
    const RecordError callError = mapDbusError(reply);
    if (callError != RecordError::None) {
        return {.error = callError};
    }
    const QVariantList arguments = reply.arguments();
    if (arguments.size() != 2) {
        return {.error = RecordError::DecodeFailure};
    }
    const auto peerPublicKey = byteArrayFromVariant(arguments.at(0));
    const auto sessionPath = objectPathFrom(arguments.at(1));
    if (!peerPublicKey || peerPublicKey->isEmpty() || !sessionPath ||
        sessionPath->path() == QString::fromLatin1(RootObjectPath)) {
        return {.error = RecordError::DecodeFailure};
    }
    const auto peerBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(peerPublicKey->constData()),
        static_cast<std::size_t>(peerPublicKey->size()));
    auto key = secret_service::deriveSessionAesKey(
        keyPair->privateKey.bytes(), peerBytes);
    if (!key) {
        return {.error = RecordError::DecodeFailure};
    }
    return {
        .session = EncryptedSession(*sessionPath, std::move(*key)),
        .error = RecordError::None,
    };
}

struct ItemSearchResult {
    std::optional<QDBusObjectPath> item;
    RecordError error{RecordError::None};
};

[[nodiscard]] QMap<QString, QString> itemAttributes(
    const std::string& service,
    const std::string& account)
{
    return {
        {QStringLiteral("application"),
         QString::fromLatin1(
             ApplicationAttribute.data(),
             static_cast<qsizetype>(ApplicationAttribute.size()))},
        {QStringLiteral("service"), QString::fromStdString(service)},
        {QStringLiteral("account"), QString::fromStdString(account)},
    };
}

[[nodiscard]] ItemSearchResult searchItem(
    const std::string& serviceName,
    const std::string& account)
{
    QDBusInterface service(
        QString::fromLatin1(ServiceBusName),
        QString::fromLatin1(ServicePath),
        QString::fromLatin1(ServiceInterface),
        QDBusConnection::sessionBus());
    const QDBusMessage reply = service.callWithArgumentList(
        QDBus::Block,
        QStringLiteral("SearchItems"),
        QVariantList{QVariant::fromValue(
            itemAttributes(serviceName, account))});
    const RecordError callError = mapDbusError(reply);
    if (callError != RecordError::None) {
        return {.error = callError};
    }
    const QVariantList arguments = reply.arguments();
    if (arguments.size() != 2) {
        return {.error = RecordError::DecodeFailure};
    }
    const auto unlocked = objectPathsFrom(arguments.at(0));
    const auto locked = objectPathsFrom(arguments.at(1));
    if (!unlocked || !locked) {
        return {.error = RecordError::DecodeFailure};
    }
    // A background lifecycle operation must never trigger an authentication
    // prompt. A locked match is therefore access-denied, not absent.
    if (!locked->isEmpty()) {
        return {.error = RecordError::AccessDenied};
    }
    if (unlocked->isEmpty()) {
        return {.error = RecordError::NotFound};
    }
    if (unlocked->size() != 1 ||
        unlocked->front().path() == QString::fromLatin1(RootObjectPath)) {
        return {.error = RecordError::InvalidRecord};
    }
    return {.item = unlocked->front(), .error = RecordError::None};
}

[[nodiscard]] std::optional<SecretValue> encryptEnvelope(
    const EncryptedSession& session,
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding,
    const std::size_t maximumRecordSize)
{
    auto envelope = secret_service::serializeRecordEnvelope(
        record, binding, maximumRecordSize);
    if (!envelope) {
        return std::nullopt;
    }
    auto encrypted = secret_service::encryptSessionSecret(
        session.key(),
        envelope->bytes(),
        maximumRecordSize + EnvelopeOverhead);
    if (!encrypted) {
        return std::nullopt;
    }
    return SecretValue{
        .session = session.path(),
        .parameters = QByteArray(
            reinterpret_cast<const char*>(
                encrypted->initializationVector.data()),
            static_cast<qsizetype>(
                encrypted->initializationVector.size())),
        .value = QByteArray(
            reinterpret_cast<const char*>(
                encrypted->ciphertext.bytes().data()),
            static_cast<qsizetype>(encrypted->ciphertext.size())),
        .contentType = QString::fromLatin1(SecretContentType),
    };
}

struct LoadedEnvelope {
    secret_service::RecordEnvelope envelope;
    RecordError error{RecordError::None};
};

[[nodiscard]] std::optional<LoadedEnvelope> decryptEnvelope(
    const EncryptedSession& session,
    const SecretValue& secret,
    const std::size_t maximumRecordSize)
{
    if (secret.session.path() != session.path().path() ||
        secret.parameters.size() !=
            static_cast<qsizetype>(secret_service::SessionAesIvSize) ||
        secret.value.isEmpty() ||
        // GNOME Keyring 40 (Ubuntu 22.04) returns text/plain from GetSecret
        // even for binary secrets created as application/octet-stream:
        // daemon/dbus/gkd-secret-secret.c:gkd_secret_secret_append. This is
        // descriptive MIME metadata, not the negotiated session algorithm.
        // Keep a closed set; both types still require the same encrypted DH
        // session, exact IV, valid ciphertext and strict binary RBSS envelope.
        (secret.contentType != QString::fromLatin1(SecretContentType) &&
         secret.contentType != QStringLiteral("text/plain"))) {
        return std::nullopt;
    }
    const auto iv = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(
            secret.parameters.constData()),
        static_cast<std::size_t>(secret.parameters.size()));
    const auto ciphertext = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(secret.value.constData()),
        static_cast<std::size_t>(secret.value.size()));
    auto plaintext = secret_service::decryptSessionSecret(
        session.key(),
        iv,
        ciphertext,
        maximumRecordSize + EnvelopeOverhead);
    if (!plaintext) {
        return std::nullopt;
    }
    auto envelope = secret_service::parseRecordEnvelope(
        plaintext->bytes(), maximumRecordSize);
    if (!envelope) {
        return std::nullopt;
    }
    return LoadedEnvelope{
        .envelope = std::move(*envelope),
        .error = RecordError::None,
    };
}

struct LoadFromItemResult {
    std::optional<secret_service::RecordEnvelope> envelope;
    RecordError error{RecordError::None};
};

[[nodiscard]] LoadFromItemResult loadFromItem(
    const QDBusObjectPath& itemPath,
    const EncryptedSession& session,
    const std::size_t maximumRecordSize)
{
    QDBusInterface item(
        QString::fromLatin1(ServiceBusName),
        itemPath.path(),
        QString::fromLatin1(ItemInterface),
        QDBusConnection::sessionBus());
    const QDBusMessage reply = item.callWithArgumentList(
        QDBus::Block,
        QStringLiteral("GetSecret"),
        QVariantList{QVariant::fromValue(session.path())});
    const RecordError callError = mapDbusError(reply);
    if (callError != RecordError::None) {
        return {.error = callError};
    }
    const QVariantList arguments = reply.arguments();
    if (arguments.size() != 1) {
        return {.error = RecordError::DecodeFailure};
    }
    const auto secret = secretValueFrom(arguments.front());
    if (!secret) {
        return {.error = RecordError::DecodeFailure};
    }
    auto loaded = decryptEnvelope(session, *secret, maximumRecordSize);
    if (!loaded) {
        return {.error = RecordError::DecodeFailure};
    }
    return {
        .envelope = std::move(loaded->envelope),
        .error = RecordError::None,
    };
}

[[nodiscard]] RecordError setItemSecret(
    const QDBusObjectPath& itemPath,
    const SecretValue& secret)
{
    QDBusInterface item(
        QString::fromLatin1(ServiceBusName),
        itemPath.path(),
        QString::fromLatin1(ItemInterface),
        QDBusConnection::sessionBus());
    return mapDbusError(item.callWithArgumentList(
        QDBus::Block,
        QStringLiteral("SetSecret"),
        QVariantList{QVariant::fromValue(secret)}));
}

void dismissPrompt(const QDBusObjectPath& promptPath)
{
    QDBusInterface prompt(
        QString::fromLatin1(ServiceBusName),
        promptPath.path(),
        QString::fromLatin1(PromptInterface),
        QDBusConnection::sessionBus());
    prompt.call(QDBus::NoBlock, QStringLiteral("Dismiss"));
}

[[nodiscard]] RecordError createItem(
    const std::string& service,
    const std::string& account,
    const SecretValue& secret)
{
    QVariantMap properties;
    properties.insert(
        QStringLiteral("org.freedesktop.Secret.Item.Label"),
        QStringLiteral("Devour secure lifecycle state"));
    properties.insert(
        QStringLiteral("org.freedesktop.Secret.Item.Attributes"),
        QVariant::fromValue(itemAttributes(service, account)));
    QDBusInterface collection(
        QString::fromLatin1(ServiceBusName),
        QString::fromLatin1(DefaultCollectionPath),
        QString::fromLatin1(CollectionInterface),
        QDBusConnection::sessionBus());
    const QDBusMessage reply = collection.callWithArgumentList(
        QDBus::Block,
        QStringLiteral("CreateItem"),
        QVariantList{
            properties,
            QVariant::fromValue(secret),
            false,
        });
    const RecordError callError = mapDbusError(reply);
    if (callError != RecordError::None) {
        return callError;
    }
    const QVariantList arguments = reply.arguments();
    if (arguments.size() != 2) {
        return RecordError::DecodeFailure;
    }
    const auto itemPath = objectPathFrom(arguments.at(0));
    const auto promptPath = objectPathFrom(arguments.at(1));
    if (!itemPath || !promptPath) {
        return RecordError::DecodeFailure;
    }
    if (promptPath->path() != QString::fromLatin1(RootObjectPath)) {
        dismissPrompt(*promptPath);
        return RecordError::AccessDenied;
    }
    return itemPath->path() == QString::fromLatin1(RootObjectPath)
        ? RecordError::StorageFailure
        : RecordError::None;
}

[[nodiscard]] RecordError deleteItem(const QDBusObjectPath& itemPath)
{
    QDBusInterface item(
        QString::fromLatin1(ServiceBusName),
        itemPath.path(),
        QString::fromLatin1(ItemInterface),
        QDBusConnection::sessionBus());
    const QDBusMessage reply = item.call(
        QDBus::Block, QStringLiteral("Delete"));
    const RecordError callError = mapDbusError(reply);
    if (callError != RecordError::None) {
        return callError;
    }
    const QVariantList arguments = reply.arguments();
    if (arguments.size() != 1) {
        return RecordError::DecodeFailure;
    }
    const auto promptPath = objectPathFrom(arguments.front());
    if (!promptPath) {
        return RecordError::DecodeFailure;
    }
    if (promptPath->path() != QString::fromLatin1(RootObjectPath)) {
        dismissPrompt(*promptPath);
        return RecordError::AccessDenied;
    }
    return RecordError::None;
}

[[nodiscard]] bool bindingsMatch(
    const std::span<const std::uint8_t> left,
    const std::span<const std::uint8_t> right) noexcept
{
    return left.size() == right.size() && !left.empty() &&
        CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

} // namespace

#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
// A Secret Service exists when the session bus is up and the name is either
// owned now or activatable on demand. Without it (a server, a console login)
// the owner-approved private file store keeps the record instead.
[[nodiscard]] bool secretServiceReachable()
{
    const auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected() || bus.interface() == nullptr) {
        return false;
    }
    const auto name = QString::fromLatin1(ServiceBusName);
    const auto registered = bus.interface()->isServiceRegistered(name);
    if (registered.isValid() && registered.value()) {
        return true;
    }
    const auto reply = bus.call(QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("ListActivatableNames")));
    return reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty() &&
        reply.arguments().constFirst().toStringList().contains(name);
}
#endif

class LinuxSecretServiceRecordStore::Impl final {
public:
    Impl(
        std::string service,
        std::string account,
        const std::size_t maximumRecordSize)
        : service_(std::move(service)),
          account_(std::move(account)),
          maximumRecordSize_(maximumRecordSize)
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
          ,
          file_(service_, account_, maximumRecordSize)
#endif
    {
        registerDbusTypes();
        if (!isValidConfigurationValue(service_) ||
            !isValidConfigurationValue(account_) ||
            maximumRecordSize_ == 0U ||
            maximumRecordSize_ >
                std::numeric_limits<std::size_t>::max() -
                    EnvelopeOverhead) {
            throw std::invalid_argument(
                "invalid Linux Secret Service configuration");
        }
    }

    [[nodiscard]] RecordError save(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) const
    {
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
        if (useFile()) return file_.save(record, binding);
#endif
        return write(record, binding, {}, false, false);
    }

    [[nodiscard]] RecordError addIfAbsent(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) const
    {
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
        if (useFile()) return file_.addIfAbsent(record, binding);
#endif
        return write(record, binding, {}, true, false);
    }

    [[nodiscard]] RecordError replaceIfBindingMatches(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) const
    {
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
        if (useFile()) return file_.replaceIfBindingMatches(record, expectedBinding, replacementBinding);
#endif
        return write(
            record,
            replacementBinding,
            expectedBinding,
            false,
            true);
    }

    [[nodiscard]] LinuxSecretServiceRecordLoad load() const
    {
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
        if (useFile()) return file_.load();
#endif
        try {
            auto lock = acquireProcessLock();
            if (!lock) {
                return {.error = RecordError::AccessDenied};
            }
            auto session = openEncryptedSession();
            if (!session.session) {
                return {.error = session.error};
            }
            const auto found = searchItem(service_, account_);
            if (!found.item) {
                return {.error = found.error};
            }
            auto loaded = loadFromItem(
                *found.item, *session.session, maximumRecordSize_);
            if (!loaded.envelope) {
                return {.error = loaded.error};
            }
            return {
                .record = std::move(loaded.envelope->record),
                .error = RecordError::None,
            };
        } catch (...) {
            return {.error = RecordError::StorageFailure};
        }
    }

    [[nodiscard]] RecordError remove() const
    {
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
        if (useFile()) return file_.remove();
#endif
        return removeWithBinding({});
    }

    [[nodiscard]] RecordError removeIfBindingMatches(
        const std::span<const std::uint8_t> binding) const
    {
        if (binding.empty() ||
            binding.size() > secret_service::MaximumBindingSize) {
            return RecordError::InvalidRecord;
        }
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
        if (useFile()) return file_.removeIfBindingMatches(binding);
#endif
        return removeWithBinding(binding);
    }

private:
    [[nodiscard]] RecordError write(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding,
        const std::span<const std::uint8_t> expectedBinding,
        const bool requireAbsent,
        const bool requireBindingMatch) const
    {
        try {
            if (record.empty() || record.size() > maximumRecordSize_ ||
                binding.empty() ||
                binding.size() > secret_service::MaximumBindingSize ||
                (requireBindingMatch &&
                 (expectedBinding.empty() ||
                  expectedBinding.size() >
                      secret_service::MaximumBindingSize))) {
                return RecordError::InvalidRecord;
            }
            auto lock = acquireProcessLock();
            if (!lock) {
                return RecordError::AccessDenied;
            }
            auto session = openEncryptedSession();
            if (!session.session) {
                return session.error;
            }
            const auto found = searchItem(service_, account_);
            if (found.error != RecordError::None &&
                found.error != RecordError::NotFound) {
                return found.error;
            }
            if (requireAbsent && found.item) {
                return RecordError::Conflict;
            }
            if (requireBindingMatch) {
                if (!found.item) {
                    return RecordError::Conflict;
                }
                auto loaded = loadFromItem(
                    *found.item, *session.session, maximumRecordSize_);
                if (!loaded.envelope) {
                    return loaded.error;
                }
                if (!bindingsMatch(
                        loaded.envelope->binding.bytes(),
                        expectedBinding)) {
                    return RecordError::Conflict;
                }
            }
            auto encrypted = encryptEnvelope(
                *session.session,
                record,
                binding,
                maximumRecordSize_);
            if (!encrypted) {
                return RecordError::InvalidRecord;
            }
            return found.item
                ? setItemSecret(*found.item, *encrypted)
                : createItem(service_, account_, *encrypted);
        } catch (...) {
            return RecordError::StorageFailure;
        }
    }

    [[nodiscard]] RecordError removeWithBinding(
        const std::span<const std::uint8_t> binding) const
    {
        try {
            auto lock = acquireProcessLock();
            if (!lock) {
                return RecordError::AccessDenied;
            }
            auto session = openEncryptedSession();
            if (!session.session) {
                return session.error;
            }
            const auto found = searchItem(service_, account_);
            if (!found.item) {
                return found.error;
            }
            if (!binding.empty()) {
                auto loaded = loadFromItem(
                    *found.item, *session.session, maximumRecordSize_);
                if (!loaded.envelope) {
                    return loaded.error;
                }
                if (!bindingsMatch(
                        loaded.envelope->binding.bytes(), binding)) {
                    return RecordError::NotFound;
                }
            }
            return deleteItem(*found.item);
        } catch (...) {
            return RecordError::StorageFailure;
        }
    }

#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
    // A record already in the file stays there; otherwise the file is used
    // only while no Secret Service can be reached.
    [[nodiscard]] bool useFile() const
    {
        try {
            return file_.exists() || !secretServiceReachable();
        } catch (...) {
            return false;
        }
    }
#endif

    std::string service_;
    std::string account_;
    std::size_t maximumRecordSize_;
#if defined(DEVOUR_LINUX_FILE_RECORD_FALLBACK)
    LinuxFileRecordStore file_;
#endif
};

LinuxSecretServiceRecordStore::LinuxSecretServiceRecordStore(
    std::string service,
    std::string account,
    const std::size_t maximumRecordSize)
    : impl_(std::make_unique<Impl>(
          std::move(service),
          std::move(account),
          maximumRecordSize))
{
}

LinuxSecretServiceRecordStore::~LinuxSecretServiceRecordStore() = default;

LinuxSecretServiceRecordError LinuxSecretServiceRecordStore::save(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding) const
{
    return impl_->save(record, binding);
}

LinuxSecretServiceRecordError
LinuxSecretServiceRecordStore::addIfAbsent(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding) const
{
    return impl_->addIfAbsent(record, binding);
}

LinuxSecretServiceRecordError
LinuxSecretServiceRecordStore::replaceIfBindingMatches(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> expectedBinding,
    const std::span<const std::uint8_t> replacementBinding) const
{
    return impl_->replaceIfBindingMatches(
        record, expectedBinding, replacementBinding);
}

LinuxSecretServiceRecordLoad LinuxSecretServiceRecordStore::load() const
{
    return impl_->load();
}

LinuxSecretServiceRecordError LinuxSecretServiceRecordStore::remove() const
{
    return impl_->remove();
}

LinuxSecretServiceRecordError
LinuxSecretServiceRecordStore::removeIfBindingMatches(
    const std::span<const std::uint8_t> binding) const
{
    return impl_->removeIfBindingMatches(binding);
}

} // namespace devour::client::linux_secure

#endif
