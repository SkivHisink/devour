#include "client/LocalNetworkInvite.h"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using namespace devour::client;

constexpr std::string_view DeploymentId = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view EntryCode = "fixture-entry";
constexpr std::string_view NetworkId = "22222222-2222-4222-8222-222222222222";
constexpr std::string_view Bearer = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
constexpr std::string_view QrPrefix = "devour://local-network/join?invite=";

static_assert(!std::is_copy_constructible_v<LocalNetworkInvite>);
static_assert(!std::is_copy_assignable_v<LocalNetworkInvite>);
static_assert(std::is_nothrow_move_constructible_v<LocalNetworkInvite>);
static_assert(!std::is_copy_constructible_v<LocalNetworkInviteParse>);

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

std::string key(
    const std::string_view deployment = DeploymentId,
    const std::string_view entry = EntryCode,
    const std::string_view network = NetworkId,
    const std::string_view bearer = Bearer)
{
    return "RBLN1." + std::string(deployment) + '.' + std::string(entry) + '.' +
        std::string(network) + '.' + std::string(bearer);
}

void expectRejected(const std::string_view input, const std::string_view message)
{
    const auto result = parseLocalNetworkInvite(input);
    expect(!result.parsed() && !result.invite &&
        result.error != LocalNetworkInviteError::None, message);
    const auto code = localNetworkInviteErrorCode(result.error);
    expect(code.starts_with("local_network_invite_") &&
        code.find(Bearer) == std::string_view::npos &&
        code.find(DeploymentId) == std::string_view::npos &&
        code.find(NetworkId) == std::string_view::npos,
        "diagnostics must contain a fixed code without invitation material");
}

void sharedVectorAndExplicitRendering()
{
    for (const std::string& input : {key(), std::string(QrPrefix) + key()}) {
        auto result = parseLocalNetworkInvite(input);
        expect(result.parsed(), "shared server/client vector must parse as key and QR payload");
        const auto& invite = *result.invite;
        expect(invite.deploymentId == DeploymentId && invite.entryCode == EntryCode &&
            invite.networkId == NetworkId && invite.bearer.size() == 32U,
            "parsed vector identifiers or secret length changed");
        for (std::size_t index = 0U; index < invite.bearer.size(); ++index) {
            expect(invite.bearer.bytes()[index] == static_cast<std::uint8_t>(index),
                "shared vector must decode exact secret bytes 0 through 31");
        }
        expect(renderLocalNetworkInviteKey(invite) == key(),
            "canonical special key must round-trip byte for byte");
        expect(renderLocalNetworkInviteQrPayload(invite) == std::string(QrPrefix) + key(),
            "QR payload must use the exact app URI without encoding or endpoints");
        LocalNetworkInvite moved = std::move(*result.invite);
        expect(renderLocalNetworkInviteKey(moved) == key(),
            "moving secret material must preserve explicit rendering");
    }
}

void deploymentAndEntryAudienceAreBothRequired()
{
    const auto parsed = parseLocalNetworkInvite(key());
    expect(parsed.parsed(), "audience test fixture must parse");
    const auto& invite = *parsed.invite;
    expect(localNetworkInviteMatchesAudience(invite, DeploymentId, EntryCode),
        "matching deployment and entry must match structurally");
    expect(!localNetworkInviteMatchesAudience(invite, NetworkId, EntryCode),
        "same entry name in another deployment must not match");
    expect(!localNetworkInviteMatchesAudience(invite, DeploymentId, "other-entry"),
        "a network invitation must not follow another entry");
    expect(!localNetworkInviteMatchesAudience(invite, DeploymentId, "FIXTURE-ENTRY") &&
        !localNetworkInviteMatchesAudience(invite, DeploymentId, " fixture-entry"),
        "audience comparisons must not normalize the trusted context");
    expect(!localNetworkInviteMatchesAudience(invite, "", EntryCode) &&
        !localNetworkInviteMatchesAudience(invite, DeploymentId, ""),
        "missing trusted audience must not be inferred from the invitation");
    const auto anotherDeployment = parseLocalNetworkInvite(key(NetworkId));
    expect(anotherDeployment.parsed(),
        "parsing alone must not pretend to authenticate an audience");
    expect(!localNetworkInviteMatchesAudience(*anotherDeployment.invite, DeploymentId, EntryCode),
        "structurally valid invitation for another deployment must fail audience binding");
}

void canonicalUuidAndEntryBoundaries()
{
    for (const char version : std::string_view("12345678")) {
        for (const char variant : std::string_view("89ab")) {
            std::string uuid(DeploymentId);
            uuid[14] = version;
            uuid[19] = variant;
            expect(parseLocalNetworkInvite(key(uuid, "0_a-z", uuid)).parsed(),
                "all canonical UUID versions and variants from the server contract must parse");
        }
    }
    expect(parseLocalNetworkInvite(key(DeploymentId, "a")).parsed() &&
        parseLocalNetworkInvite(key(DeploymentId, std::string(32U, 'a'))).parsed(),
        "entry code minimum and maximum lengths must parse");
    for (const std::size_t field : {0U, 1U}) {
        for (const std::string& uuid : {
                 std::string("11111111-1111-0111-8111-111111111111"),
                 std::string("11111111-1111-9111-8111-111111111111"),
                 std::string("11111111-1111-4111-7111-111111111111"),
                 std::string("11111111-1111-4111-c111-111111111111"),
                 std::string("11111111-1111-4111-A111-111111111111"),
                 std::string("A1111111-1111-4111-8111-111111111111"),
                 std::string("11111111111141118111111111111111"),
                 std::string("{11111111-1111-4111-8111-111111111111}"),
                 std::string("00000000-0000-0000-0000-000000000000"),
                 std::string("11111111_1111-4111-8111-111111111111")}) {
            expectRejected(field == 0U ? key(uuid) : key(DeploymentId, EntryCode, uuid),
                "noncanonical UUID in either identifier must be rejected");
        }
    }
    for (const std::string& entry : {std::string(), std::string(33U, 'a'),
             std::string("-entry"), std::string("_entry"), std::string("Entry"),
             std::string("entry.code"), std::string("entry/code"), std::string("entry code"),
             std::string("entry:443"), std::string("entry%2dcode"), std::string("entry\x80")}) {
        expectRejected(key(DeploymentId, entry), "invalid entry identifier must be rejected");
    }
}

void canonicalBase64UrlIsMandatory()
{
    constexpr std::string_view Alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (std::size_t index = 0U; index < Alphabet.size(); ++index) {
        std::string secret(43U, '_');
        secret.back() = Alphabet[index];
        const auto parsed = parseLocalNetworkInvite(key(DeploymentId, EntryCode, NetworkId, secret));
        expect(parsed.parsed() == (index % 4U == 0U),
            "only a final sextet with zero trailing two bits is canonical");
        if (parsed.parsed()) {
            expect(renderLocalNetworkInviteKey(*parsed.invite) ==
                key(DeploymentId, EntryCode, NetworkId, secret),
                "all canonical final sextets must round-trip without repair");
        }
    }
    for (const std::string& secret : {std::string(), std::string(42U, 'A'),
             std::string(44U, 'A'), std::string(Bearer) + '=', std::string(42U, 'A') + '+',
             std::string(42U, 'A') + '/', std::string(42U, 'A') + ' ',
             std::string(42U, 'A') + '\0', std::string(42U, 'A') + '\x80'}) {
        expectRejected(key(DeploymentId, EntryCode, NetworkId, secret),
            "wrong length, standard base64, padding, whitespace and non-ASCII must fail");
    }
}

void exactInputAndUriOnly()
{
    for (const std::string& input : {std::string(), std::string(257U, 'A'),
             " " + key(), key() + ' ', key() + '\n', key() + '\0', '"' + key() + '"',
             "Key: " + key(), "rbln1." + key().substr(6U), "RBLN2." + key().substr(6U),
             key() + ".extra", key().substr(0U, key().size() - 1U),
             "DEVOUR://local-network/join?invite=" + key(),
             "devour://LOCAL-NETWORK/join?invite=" + key(),
             "devour://local-network:443/join?invite=" + key(),
             "devour://user@local-network/join?invite=" + key(),
             "devour://local-network/join/?invite=" + key(),
             "devour://local-network/join?Invite=" + key(),
             "devour://local-network/join?other=x&invite=" + key(),
             std::string(QrPrefix) + key() + "&other=x",
             std::string(QrPrefix) + key() + "&invite=" + key(),
             std::string(QrPrefix) + key() + '#',
             std::string(QrPrefix) + "RBLN1%2e" + key().substr(6U),
             std::string(QrPrefix) + std::string(QrPrefix) + key(),
             "https://entry.example/join?invite=" + key()}) {
        expectRejected(input, "input must match the exact special key or exact QR URI grammar");
    }
    const auto boundary = parseLocalNetworkInvite(std::string(256U, 'A'));
    expect(boundary.error != LocalNetworkInviteError::TooLarge,
        "input size bound must reject more than 256 bytes, including the QR wrapper");
    const auto oversized = parseLocalNetworkInvite(std::string(257U, 'A'));
    expect(oversized.error == LocalNetworkInviteError::TooLarge,
        "oversized input must be rejected before parsing any fields");
}

void invalidMaterialCannotRender()
{
    LocalNetworkInvite invite;
    expect(!renderLocalNetworkInviteKey(invite) && !renderLocalNetworkInviteQrPayload(invite),
        "empty material must not render as an invitation");
    invite.deploymentId = DeploymentId;
    invite.entryCode = EntryCode;
    invite.networkId = NetworkId;
    for (const std::size_t length : {0U, 31U, 33U}) {
        invite.bearer = devour::profile::SecretBytes(std::vector<std::uint8_t>(length, 0U));
        expect(!renderLocalNetworkInviteKey(invite),
            "only an exact 32-byte bearer may render");
    }
    invite.bearer = devour::profile::SecretBytes(std::vector<std::uint8_t>(32U, 0U));
    expect(renderLocalNetworkInviteKey(invite).has_value(), "valid manually supplied material may render");
    invite.entryCode = "Entry";
    expect(!renderLocalNetworkInviteKey(invite), "renderer must not normalize identifiers");
    expect(localNetworkInviteErrorCode(static_cast<LocalNetworkInviteError>(999)) ==
        "local_network_invite_unknown_error", "unknown errors must remain redaction-safe");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string_view, void (*)()>> tests{
        {"shared vector and explicit secret rendering", sharedVectorAndExplicitRendering},
        {"deployment and entry audience binding", deploymentAndEntryAudienceAreBothRequired},
        {"canonical UUID and entry boundaries", canonicalUuidAndEntryBoundaries},
        {"canonical base64url and padding bits", canonicalBase64UrlIsMandatory},
        {"exact key and QR URI grammar", exactInputAndUriOnly},
        {"invalid material cannot render", invalidMaterialCannotRender},
    };
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
            return 1;
        }
    }
    return 0;
}
