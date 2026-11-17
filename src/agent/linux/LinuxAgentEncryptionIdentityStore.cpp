#include "agent/linux/LinuxAgentEncryptionIdentityStore.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::string_view RecordName = "agent-identity-v1";
constexpr std::string_view RecordBinding =
    "devour-linux-agent-identity-v1";
// RBAI0001 is the typed plaintext payload inside the RBLJ0001 envelope.
constexpr std::array<std::uint8_t, 8U> PlaintextMagic{
    'R', 'B', 'A', 'I', '0', '0', '0', '1'};
constexpr std::size_t CanonicalKeyIdBytes = 63U;
constexpr std::size_t PlaintextBytes =
    PlaintextMagic.size() + AgentEncryptionKeyBytes * 2U +
    CanonicalKeyIdBytes;

[[nodiscard]] AgentEncryptionIdentityError mapLoadError(
    const LinuxSealedRecordStoreError error) noexcept
{
    switch (error) {
    case LinuxSealedRecordStoreError::None:
        return AgentEncryptionIdentityError::None;
    case LinuxSealedRecordStoreError::NotFound:
        return AgentEncryptionIdentityError::NotFound;
    case LinuxSealedRecordStoreError::InvalidRecord:
        return AgentEncryptionIdentityError::InvalidRecord;
    case LinuxSealedRecordStoreError::StorageFailure:
        return AgentEncryptionIdentityError::StorageFailure;
    }
    return AgentEncryptionIdentityError::StorageFailure;
}

[[nodiscard]] AgentEncryptionIdentityError mapSaveError(
    const LinuxSealedRecordStoreError error) noexcept
{
    return error == LinuxSealedRecordStoreError::None
        ? AgentEncryptionIdentityError::None
        : AgentEncryptionIdentityError::StorageFailure;
}

[[nodiscard]] std::optional<AgentEncryptionIdentityMaterial>
decodeIdentity(const profile::SecretBytes& plaintext) noexcept
{
    try {
        if (plaintext.size() != PlaintextBytes ||
            !std::equal(
                PlaintextMagic.begin(), PlaintextMagic.end(),
                plaintext.bytes().begin())) {
            return std::nullopt;
        }
        AgentEncryptionIdentityMaterial material;
        std::copy_n(
            plaintext.bytes().begin() +
                static_cast<std::ptrdiff_t>(PlaintextMagic.size()),
            AgentEncryptionKeyBytes,
            material.identity.publicKey.begin());
        std::vector<std::uint8_t> privateKey(AgentEncryptionKeyBytes);
        std::copy_n(
            plaintext.bytes().begin() + static_cast<std::ptrdiff_t>(
                PlaintextMagic.size() + AgentEncryptionKeyBytes),
            AgentEncryptionKeyBytes, privateKey.begin());
        material.privateKey = profile::SecretBytes(std::move(privateKey));
        const std::size_t keyIdOffset =
            PlaintextMagic.size() + AgentEncryptionKeyBytes * 2U;
        material.identity.keyId.assign(
            reinterpret_cast<const char*>(
                plaintext.bytes().data() + keyIdOffset),
            CanonicalKeyIdBytes);
        return isValidAgentEncryptionIdentityMaterial(material)
            ? std::optional<AgentEncryptionIdentityMaterial>(
                  std::move(material))
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] profile::SecretBytes encodeIdentity(
    const AgentEncryptionIdentityMaterial& material)
{
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(PlaintextBytes);
    plaintext.insert(
        plaintext.end(), PlaintextMagic.begin(), PlaintextMagic.end());
    plaintext.insert(
        plaintext.end(), material.identity.publicKey.begin(),
        material.identity.publicKey.end());
    const auto privateKey = material.privateKey.bytes();
    plaintext.insert(plaintext.end(), privateKey.begin(), privateKey.end());
    plaintext.insert(
        plaintext.end(), material.identity.keyId.begin(),
        material.identity.keyId.end());
    return profile::SecretBytes(std::move(plaintext));
}

} // namespace

LinuxAgentEncryptionIdentityStore::LinuxAgentEncryptionIdentityStore(
    std::shared_ptr<ILinuxSealedRecordStore> store,
    profile::SecretBytes key)
    : store_(std::move(store)), key_(std::move(key))
{
    if (!store_ || key_.size() != LinuxJournalKeyBytes) {
        throw std::invalid_argument(
            "Linux agent identity store requires sealed storage and key");
    }
}

AgentEncryptionIdentityLoad
LinuxAgentEncryptionIdentityStore::loadOrCreate()
{
    std::scoped_lock lock(mutex_);
    try {
        const auto loaded = store_->load(std::string(RecordName));
        if (loaded.error == LinuxSealedRecordStoreError::None) {
            const auto opened = openLinuxJournalRecord(
                key_, RecordBinding, loaded.record);
            if (!opened.opened()) {
                return {
                    .material = {},
                    .error = opened.error ==
                            LinuxEncryptedJournalError::AuthenticationFailure
                        ? AgentEncryptionIdentityError::UnprotectFailure
                        : AgentEncryptionIdentityError::InvalidRecord,
                };
            }
            auto material = decodeIdentity(*opened.plaintext);
            if (!material.has_value()) {
                return {
                    .material = {},
                    .error = AgentEncryptionIdentityError::InvalidRecord,
                };
            }

            return {.material = std::move(*material)};
        }
        if (loaded.error != LinuxSealedRecordStoreError::NotFound) {
            return {
                .material = {},
                .error = mapLoadError(loaded.error),
            };
        }

        auto generated = generateAgentEncryptionIdentity();
        if (!generated.loaded()) {
            return generated;
        }
        auto plaintext = encodeIdentity(*generated.material);
        const auto sealed = sealLinuxJournalRecord(
            key_, RecordBinding, plaintext);
        if (!sealed.sealed()) {
            return {
                .material = {},
                .error = AgentEncryptionIdentityError::ProtectFailure,
            };
        }
        const auto saved = store_->save(
            std::string(RecordName), sealed.record);
        if (saved != LinuxSealedRecordStoreError::None) {
            return {.material = {}, .error = mapSaveError(saved)};
        }
        return generated;
    } catch (...) {
        return {
            .material = {},
            .error = AgentEncryptionIdentityError::StorageFailure,
        };
    }
}

} // namespace devour::agent
