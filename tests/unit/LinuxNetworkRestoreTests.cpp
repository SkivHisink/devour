#include "agent/linux/LinuxNetworkRestore.h"
#include "agent/linux/LinuxTunnelLinkOwnership.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using devour::agent::LinuxNetworkRestoreStage;
using devour::agent::LinuxOwnedLink;
using devour::agent::deleteObservedLinuxTunnelLink;
using devour::agent::isLinuxNetworkRestoreGuard;
using devour::agent::runLinuxNetworkRestoreStages;

constexpr std::array expectedOrder{LinuxNetworkRestoreStage::Agent, LinuxNetworkRestoreStage::Routing,
    LinuxNetworkRestoreStage::JournalTable, LinuxNetworkRestoreStage::Guards};

enum class OrdinaryFault { Journal, Adapter, Guard, Nft };

struct NetworkStandIn {
    bool serviceRunning{true};
    bool ownedChildRunning{true};
    bool ownedLink{true};
    bool ownedRoute{true};
    bool ownedRule{true};
    std::set<std::string> inetTables{"devour_rbwg0", "devour_u_xray", "devour_journal", "other_vpn"};
    std::vector<LinuxNetworkRestoreStage> order;

    // Stand-in for the ordinary bounded cleanup lane. A real injected
    // journal or adapter refusal can precede any route mutation, while a
    // guard failure follows the ordinary release of the live admission.
    bool ordinaryStop(const OrdinaryFault fault)
    {
        if (fault == OrdinaryFault::Journal) return false;
        ownedChildRunning = false;
        if (fault == OrdinaryFault::Adapter) return false;
        ownedLink = false;
        ownedRoute = false;
        ownedRule = false;
        if (fault == OrdinaryFault::Nft) return false;
        inetTables.erase("devour_journal");
        if (fault == OrdinaryFault::Guard) return false;
        inetTables.erase("devour_rbwg0");
        return true;
    }

    std::vector<std::string> forceStage(const LinuxNetworkRestoreStage stage)
    {
        order.push_back(stage);
        if (stage != LinuxNetworkRestoreStage::Guards && !inetTables.contains("devour_rbwg0"))
            throw std::runtime_error("guard disappeared before native work was attempted");
        switch (stage) {
        case LinuxNetworkRestoreStage::Agent:
            serviceRunning = false;
            ownedChildRunning = false;
            break;
        case LinuxNetworkRestoreStage::Routing:
            ownedLink = false;
            ownedRoute = false;
            ownedRule = false;
            break;
        case LinuxNetworkRestoreStage::JournalTable:
            inetTables.erase("devour_journal");
            break;
        case LinuxNetworkRestoreStage::Guards:
            std::erase_if(inetTables, isLinuxNetworkRestoreGuard);
            break;
        }
        return {};
    }

    [[nodiscard]] bool isBaseline() const
    {
        return !serviceRunning && !ownedChildRunning && !ownedLink && !ownedRoute && !ownedRule &&
            inetTables == std::set<std::string>{"other_vpn"} && std::ranges::equal(order, expectedOrder);
    }
};

bool restoresWithOrdinaryFaultStillPresent()
{
    for (const auto fault : {OrdinaryFault::Journal, OrdinaryFault::Adapter, OrdinaryFault::Guard, OrdinaryFault::Nft}) {
        NetworkStandIn network;
        // Leave the fault installed in both ordinary attempts. Invoke the
        // independent helper stages with that same leftover native state.
        if (network.ordinaryStop(fault) || network.ordinaryStop(fault) ||
            !network.inetTables.contains("devour_rbwg0")) return false;
        const auto result = runLinuxNetworkRestoreStages([&](const LinuxNetworkRestoreStage stage) {
            return network.forceStage(stage);
        });
        if (!result.empty() || !network.isBaseline()) return false;
    }
    return true;
}

bool restoresBeforeAgentHasABusName()
{
    NetworkStandIn network;
    network.serviceRunning = false;
    network.ownedChildRunning = false;
    network.ownedLink = false;
    network.ownedRoute = false;
    network.ownedRule = false;
    const auto result = runLinuxNetworkRestoreStages([&](const LinuxNetworkRestoreStage stage) {
        return network.forceStage(stage);
    });
    return result.empty() && network.isBaseline();
}

bool guardIsAttemptedAfterPartialFailure()
{
    NetworkStandIn network;
    const auto result = runLinuxNetworkRestoreStages([&](const LinuxNetworkRestoreStage stage) {
        if (stage == LinuxNetworkRestoreStage::Routing) {
            network.order.push_back(stage);
            throw std::runtime_error("route inventory fault");
        }
        if (stage == LinuxNetworkRestoreStage::JournalTable) {
            network.order.push_back(stage);
            return std::vector<std::string>{"table:inet:devour_journal"};
        }
        return network.forceStage(stage);
    });
    return std::ranges::equal(network.order, expectedOrder) &&
        result == std::vector<std::string>{"routing:unverified", "table:inet:devour_journal"} &&
        network.inetTables == std::set<std::string>{"devour_journal", "other_vpn"};
}

bool recognizesOnlyReservedGuardNames()
{
    const auto recognized = {"devour_rbwg0", "devour_rbwg9", "devour_rbwg10", "devour_rbwg99",
        "devour_rbaw0", "devour_rbxr0", "devour_rbov0", "devour_u_hy2", "devour_u_xray", "devour_u_openvpn"};
    const auto foreign = {"devour_rbwg", "devour_rbwg01", "devour_rbwg100", "devour_rbwg-1", "devour_rbwg1x",
        "devour_rbov1", "devour_journal", "devour_u_foreign", "devour_u_hy2_copy", "hy2", "devour_rbaw0_backup"};
    return std::ranges::all_of(recognized, isLinuxNetworkRestoreGuard) &&
        std::ranges::none_of(foreign, isLinuxNetworkRestoreGuard);
}

LinuxOwnedLink ownedLink(std::string_view name, std::string_view kind, unsigned int index)
{
    return {std::string(name), std::string(kind),
        "devour:link:v1:" + std::string(name) + ":0123456789abcdef0123456789abcdef", index};
}

struct TunnelLinkInventory {
    std::vector<LinuxOwnedLink> links;
    std::vector<unsigned int> deleted;
    bool readable{true};

    bool remove(const LinuxOwnedLink& observed)
    {
        return deleteObservedLinuxTunnelLink(observed, [&](const unsigned int index) -> std::optional<LinuxOwnedLink> {
            const auto link = std::ranges::find(links, index, &LinuxOwnedLink::index);
            return readable && link != links.end() ? std::optional(*link) : std::nullopt;
        }, [&](const unsigned int index) {
            deleted.push_back(index);
            return std::erase_if(links, [=](const auto& link) { return link.index == index; }) == 1U;
        });
    }
};

bool preservesSameKindForeignTunnelLinks()
{
    const auto wireguard = ownedLink("rbwg0", "wireguard", 43U);
    const auto tun = ownedLink("rbov0", "tun", 44U);
    const LinuxOwnedLink foreignWg{"rbwg1", "wireguard", "administrator-managed", 31U};
    const LinuxOwnedLink foreignTun{"DevourHy2", "tun", "", 42U};
    LinuxOwnedLink foreignKind = ownedLink("rbxr0", "dummy", 41U);
    LinuxOwnedLink foreignAlias = ownedLink("rbaw0", "tun", 45U);
    foreignAlias.alias = "devour:link:v1:rbov0:0123456789abcdef0123456789abcdef";
    TunnelLinkInventory inventory{
        .links = {foreignWg, foreignTun, foreignKind, foreignAlias, wireguard, tun}, .deleted = {}};
    const auto observed = inventory.links;
    for (const auto& link : observed) {
        if (inventory.remove(link) != (link == wireguard || link == tun)) return false;
    }
    return inventory.links == std::vector{foreignWg, foreignTun, foreignKind, foreignAlias} &&
        inventory.deleted == std::vector{43U, 44U};
}

bool preservesTunnelReplacedAfterInventory()
{
    const auto observed = ownedLink("rbwg0", "wireguard", 43U);
    const auto second = ownedLink("rbxr0", "tun", 44U);
    // The foreign link recycles the index and name. The creation marker is
    // part of the race check, so the delete must never reach this index.
    const LinuxOwnedLink replacement{observed.name, observed.kind, "", observed.index};
    TunnelLinkInventory inventory{.links = {replacement, second}, .deleted = {}};
    return !inventory.remove(observed) && inventory.remove(second) &&
        inventory.links == std::vector{replacement} && inventory.deleted == std::vector{44U};
}

bool failedTunnelInventoryMutatesNothing()
{
    const auto owned = ownedLink("rbwg0", "wireguard", 43U);
    const LinuxOwnedLink foreign{"rbwg1", "wireguard", "", 42U};
    TunnelLinkInventory inventory{.links = {owned, foreign}, .deleted = {}, .readable = false};
    if (inventory.remove(owned) || !inventory.deleted.empty() ||
        inventory.links != std::vector{owned, foreign}) return false;
    inventory.readable = true;
    return inventory.remove(owned) && inventory.links == std::vector{foreign} &&
        inventory.deleted == std::vector{43U};
}

} // namespace

int main()
{
    const auto tests = std::array{
        std::pair{"persistent ordinary cleanup faults", restoresWithOrdinaryFaultStillPresent()},
        std::pair{"pre-name guard", restoresBeforeAgentHasABusName()},
        std::pair{"guard removal after partial debt", guardIsAttemptedAfterPartialFailure()},
        std::pair{"reserved guard scope", recognizesOnlyReservedGuardNames()},
        std::pair{"same-kind foreign tunnel links", preservesSameKindForeignTunnelLinks()},
        std::pair{"tunnel replacement after inventory", preservesTunnelReplacedAfterInventory()},
        std::pair{"failed tunnel inventory preserves state", failedTunnelInventoryMutatesNothing()},
    };
    bool passed = true;
    for (const auto& [name, result] : tests) {
        std::cout << (result ? "PASS " : "FAIL ") << name << '\n';
        passed = passed && result;
    }
    return passed ? 0 : 1;
}
