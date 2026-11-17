#pragma once
#include <string>
#include <vector>
#include <cwctype>

namespace devour::setup {
struct OpenVpnMsiIdentity { std::wstring product, upgrade, version, mainExecutableComponent; };
struct OpenVpnOwnershipEvidence {
    bool protectedReceipt{}, registeredMachineProduct{}, relatedUpgradeFamily{}, canonicalInstallRoot{};
    std::wstring product, upgrade;
};
[[nodiscard]] inline bool onlyOwnedRelatedOpenVpnProducts(const std::vector<std::wstring>& products,
    const std::wstring& ownerProduct) noexcept {
    if (products.empty() || ownerProduct.empty()) return false;
    for (const auto& product : products) {
        if (product.size() != ownerProduct.size()) return false;
        for (std::size_t i = 0U; i < product.size(); ++i)
            if (std::towupper(product[i]) != std::towupper(ownerProduct[i])) return false;
    }
    return true;
}
[[nodiscard]] inline bool mayUpgradeOwnedOpenVpn(const OpenVpnOwnershipEvidence& owned,
    const OpenVpnMsiIdentity& incoming) noexcept {
    return owned.protectedReceipt && owned.registeredMachineProduct && owned.relatedUpgradeFamily &&
        owned.canonicalInstallRoot && !owned.product.empty() && !owned.upgrade.empty() &&
        !incoming.product.empty() && incoming.upgrade == owned.upgrade;
}
} // namespace devour::setup
