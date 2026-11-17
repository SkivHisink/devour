#include "agent/linux/LinuxEncryptedJournal.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::LinuxEncryptedJournalError;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes key(const std::uint8_t marker = 0x21U)
{
    return SecretBytes(std::vector<std::uint8_t>(
        devour::agent::LinuxJournalKeyBytes, marker));
}

[[nodiscard]] SecretBytes plaintext(const std::size_t size = 128U)
{
    std::vector<std::uint8_t> bytes(size);
    for (std::size_t index = 0U; index < size; ++index) {
        bytes[index] = static_cast<std::uint8_t>(0x80U | (index % 0x40U));
    }
    return SecretBytes(std::move(bytes));
}

void authenticatedRoundTrip()
{
    const auto secretKey = key();
    const auto value = plaintext();
    const auto sealed = devour::agent::sealLinuxJournalRecord(
        secretKey, "stage/session-0", value);
    expect(sealed.sealed(), "journal record was not sealed");
    expect(
        std::search(
            sealed.record.begin(), sealed.record.end(),
            value.bytes().begin(), value.bytes().end()) == sealed.record.end(),
        "plaintext appeared in encrypted journal record");
    const auto opened = devour::agent::openLinuxJournalRecord(
        secretKey, "stage/session-0", sealed.record);
    expect(opened.opened(), "journal record did not open");
    expect(
        std::ranges::equal(opened.plaintext->bytes(), value.bytes()),
        "journal plaintext changed across round trip");
}

void nonceIsFresh()
{
    const auto secretKey = key();
    const auto value = plaintext();
    const auto first = devour::agent::sealLinuxJournalRecord(
        secretKey, "stage/session-0", value);
    const auto second = devour::agent::sealLinuxJournalRecord(
        secretKey, "stage/session-0", value);
    expect(first.sealed() && second.sealed(), "seal failed");
    expect(first.record != second.record, "AES-GCM nonce was reused");
}

void keyAndBindingAreExact()
{
    const auto secretKey = key();
    const auto value = plaintext();
    const auto sealed = devour::agent::sealLinuxJournalRecord(
        secretKey, "stage/session-0", value);
    expect(sealed.sealed(), "seal failed");
    expect(
        devour::agent::openLinuxJournalRecord(
            key(0x22U), "stage/session-0", sealed.record).error ==
            LinuxEncryptedJournalError::AuthenticationFailure,
        "wrong journal key was accepted");
    expect(
        devour::agent::openLinuxJournalRecord(
            secretKey, "stage/session-1", sealed.record).error ==
            LinuxEncryptedJournalError::AuthenticationFailure,
        "wrong journal binding was accepted");
}

void tamperAndMalformedFailClosed()
{
    const auto secretKey = key();
    const auto value = plaintext();
    auto sealed = devour::agent::sealLinuxJournalRecord(
        secretKey, "stage/session-0", value);
    expect(sealed.sealed(), "seal failed");
    sealed.record[24U] ^= 0x01U;
    expect(
        devour::agent::openLinuxJournalRecord(
            secretKey, "stage/session-0", sealed.record).error ==
            LinuxEncryptedJournalError::AuthenticationFailure,
        "ciphertext tamper was accepted");
    sealed.record.pop_back();
    expect(
        devour::agent::openLinuxJournalRecord(
            secretKey, "stage/session-0", sealed.record).error ==
            LinuxEncryptedJournalError::InvalidRecord,
        "truncated journal was accepted");
}

void boundsAndConfigurationAreStrict()
{
    const auto secretKey = key();
    const SecretBytes empty(std::vector<std::uint8_t>{});
    expect(
        devour::agent::sealLinuxJournalRecord(
            secretKey, "stage/session-0", empty).error ==
            LinuxEncryptedJournalError::InvalidInput,
        "empty journal plaintext was accepted");
    const auto maximum = plaintext(
        devour::agent::MaximumLinuxJournalPlaintextBytes);
    expect(
        devour::agent::sealLinuxJournalRecord(
            secretKey, "stage/session-0", maximum).sealed(),
        "maximum journal plaintext was rejected");
    const auto oversized = plaintext(
        devour::agent::MaximumLinuxJournalPlaintextBytes + 1U);
    expect(
        devour::agent::sealLinuxJournalRecord(
            secretKey, "stage/session-0", oversized).error ==
            LinuxEncryptedJournalError::InvalidInput,
        "oversized journal plaintext was accepted");
    const SecretBytes shortKey(std::vector<std::uint8_t>(31U, 0x21U));
    expect(
        devour::agent::sealLinuxJournalRecord(
            shortKey, "stage/session-0", maximum).error ==
            LinuxEncryptedJournalError::InvalidInput,
        "short key was accepted");
    expect(
        devour::agent::sealLinuxJournalRecord(
            secretKey, "Stage Session", maximum).error ==
            LinuxEncryptedJournalError::InvalidInput,
        "non-canonical binding was accepted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"authenticated round trip", authenticatedRoundTrip},
        {"nonce is fresh", nonceIsFresh},
        {"key and binding exact", keyAndBindingAreExact},
        {"tamper malformed fail closed", tamperAndMalformedFailClosed},
        {"bounds configuration strict", boundsAndConfigurationAreStrict},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
