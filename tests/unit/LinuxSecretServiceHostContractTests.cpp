#include "client/linux/LinuxSecretServiceRecordStore.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::client::linux_secure::LinuxSecretServiceRecordError;
using devour::client::linux_secure::LinuxSecretServiceRecordStore;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void hostLockStubAlwaysFailsClosed()
{
    const std::vector<std::uint8_t> record{1U, 2U, 3U};
    const std::vector<std::uint8_t> binding{4U, 5U};
    LinuxSecretServiceRecordStore store(
        "com.devour.host-contract", "record-v1", 64U);
    expect(
        store.save(record, binding) ==
                LinuxSecretServiceRecordError::AccessDenied &&
            store.addIfAbsent(record, binding) ==
                LinuxSecretServiceRecordError::AccessDenied &&
            store.replaceIfBindingMatches(
                record, binding, binding) ==
                LinuxSecretServiceRecordError::AccessDenied &&
            store.load().error ==
                LinuxSecretServiceRecordError::AccessDenied &&
            store.remove() ==
                LinuxSecretServiceRecordError::AccessDenied &&
            store.removeIfBindingMatches(binding) ==
                LinuxSecretServiceRecordError::AccessDenied,
        "non-Linux host contract reached D-Bus without a native lock");
}

void invalidConfigurationIsRejected()
{
    bool rejected = false;
    try {
        [[maybe_unused]] LinuxSecretServiceRecordStore invalid(
            "", "record-v1", 64U);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "empty Secret Service namespace was accepted");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"host lock fail closed", hostLockStubAlwaysFailsClosed},
            {"configuration validation", invalidConfigurationIsRejected},
        };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
