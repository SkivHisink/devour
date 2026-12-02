#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Json loadJsonFile(const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        throw std::runtime_error("unable to open JSON contract");
    }
    return Json::parse(stream);
}

Json loadContract()
{
    return loadJsonFile(DEVOUR_CLIENT_API_CONTRACT);
}

const Json& operation(
    const Json& contract,
    const std::string_view path,
    const std::string_view method)
{
    return contract.at("paths")
        .at(std::string(path))
        .at(std::string(method));
}

bool hasParameterReference(
    const Json& operationDocument,
    const std::string_view reference)
{
    const auto& parameters = operationDocument.at("parameters");
    return std::ranges::any_of(
        parameters, [reference](const Json& parameter) {
            return parameter.value("$ref", "") == reference;
        });
}

void openApiVersionAndEndpointSetAreStable()
{
    const Json contract = loadContract();
    expect(
        contract.at("openapi") == "3.1.0",
        "contract is not OpenAPI 3.1.0");
    expect(
        contract.at("info").at("version") == "1.0.0",
        "client API major contract version drifted");

    const std::set<std::string> expected{
        "/v1/catalog",
        "/v1/devices/{device_id}",
        "/v1/enrollment/challenge",
        "/v1/enrollment/complete",
        "/v1/exits",
        "/v1/locations",
        "/v1/profile",
        "/v1/profile/reconcile",
        "/v1/public-configuration",
        "/v1/session/refresh",
        "/v1/subscription",
    };
    std::set<std::string> actual;
    for (const auto& [path, ignored] :
         contract.at("paths").items()) {
        static_cast<void>(ignored);
        actual.insert(path);
    }
    expect(actual == expected, "client API endpoint set drifted");
}

void requestAndIdempotencyHeadersCoverOperations()
{
    const Json contract = loadContract();
    const std::vector<std::pair<std::string, std::string>> operations{
        {"/v1/enrollment/challenge", "post"},
        {"/v1/enrollment/complete", "post"},
        {"/v1/session/refresh", "post"},
        {"/v1/profile", "get"},
        {"/v1/profile/reconcile", "post"},
        {"/v1/devices/{device_id}", "delete"},
        {"/v1/catalog", "get"},
        {"/v1/public-configuration", "get"},
        {"/v1/subscription", "get"},
        {"/v1/exits", "get"},
    };
    for (const auto& [path, method] : operations) {
        const auto& document = operation(contract, path, method);
        expect(
            document.contains("summary") &&
                !document.at("summary").get<std::string>().empty(),
            "operation is missing a summary: " + method + " " + path);
        expect(
            hasParameterReference(
                document,
                "#/components/parameters/RequestId"),
            "operation is missing X-Request-ID: " + method + " " +
                path);
        if (method == "post" || method == "delete") {
            expect(
                hasParameterReference(
                    document,
                    "#/components/parameters/IdempotencyKey"),
                "mutation is missing Idempotency-Key: " + method +
                    " " + path);
        }
    }

    const auto& idempotency =
        contract.at("components")
            .at("parameters")
            .at("IdempotencyKey");
    const std::string description =
        idempotency.at("description");
    for (const std::string_view marker :
         {"same logical mutation", "fresh X-Request-ID",
          "fresh DPoP proof", "revalidates every proof",
          "409 Conflict"}) {
        expect(
            description.find(marker) != std::string::npos,
            "idempotency replay semantics lost marker: " +
                std::string(marker));
    }
    expect(
        idempotency.at("x-idempotency-retention-seconds") ==
            86400,
        "idempotency replay retention drifted from client window");

    const std::string completionDescription =
        operation(
            contract,
            "/v1/enrollment/complete",
            "post")
            .at("responses")
            .at("200")
            .at("description");
    for (const std::string_view marker :
         {"original idempotent outcome",
          "access token can already be expired",
          "refresh credential"}) {
        expect(
            completionDescription.find(marker) !=
                std::string::npos,
            "enrollment replay response semantics lost marker: " +
                std::string(marker));
    }
}

void senderConstrainedSecurityIsExplicit()
{
    const Json contract = loadContract();
    const auto& schemes =
        contract.at("components").at("securitySchemes");
    expect(
        schemes.at("DpopAccessToken").at("scheme") == "DPoP",
        "access token scheme allows bearer fallback");
    expect(
        schemes.at("DpopProof").at("name") == "DPoP",
        "proof header name drifted");

    for (const auto& [path, method] :
         std::vector<std::pair<std::string, std::string>>{
             {"/v1/profile", "get"},
             {"/v1/profile/reconcile", "post"},
             {"/v1/devices/{device_id}", "delete"},
             {"/v1/subscription", "get"},
             {"/v1/exits", "get"},
             {"/v1/exits", "post"},
         }) {
        const auto& security =
            operation(contract, path, method).at("security").at(0);
        expect(
            security.contains("DpopAccessToken") &&
                security.contains("DpopProof"),
            "protected resource is not sender-constrained: " + path);
    }
    for (const auto& path :
         {"/v1/enrollment/complete", "/v1/session/refresh"}) {
        const auto& security =
            operation(contract, path, "post").at("security").at(0);
        expect(
            security.contains("DpopProof") &&
                !security.contains("DpopAccessToken"),
            "proof-only operation has wrong security: " +
                std::string(path));
    }
    for (const auto& [path, method] :
         std::vector<std::pair<std::string, std::string>>{
             {"/v1/catalog", "get"},
         }) {
        const auto& security =
            operation(contract, path, method).at("security");
        expect(
            security.is_array() && security.empty(),
            "public operation is not explicitly marked public: " + path);
    }

    // Enrolment authorises two ways: a single-use code carries its own
    // authorisation in the body, and an account access key proves possession
    // with a signature. Both alternatives must be spelled out, and neither may
    // admit an access token - no session exists yet at this point.
    const auto& challengeSecurity =
        operation(contract, "/v1/enrollment/challenge", "post")
            .at("security");
    expect(
        challengeSecurity.is_array() && challengeSecurity.size() == 2U &&
            challengeSecurity.at(0).is_object() &&
            challengeSecurity.at(0).empty() &&
            challengeSecurity.at(1).contains("DpopProof") &&
            !challengeSecurity.at(1).contains("DpopAccessToken"),
        "enrollment challenge does not spell out both authorisations");

    // Exactly one authorisation per request. Permitting both would let a
    // caller pair a live access key id with someone else's code and leave the
    // service to decide which one it honoured.
    const auto& challengeRequest = contract.at("components")
                                       .at("schemas")
                                       .at("EnrollmentChallengeRequest");
    expect(
        challengeRequest.at("oneOf") ==
            Json::array(
                {
                    Json{{"required", Json::array({"enrollment_code"})}},
                    Json{{"required", Json::array({"access_key_id"})}},
                }),
        "enrollment challenge stopped requiring exactly one authorisation");
    expect(
        !challengeRequest.at("properties")
             .at("access_key_id")
             .contains("x-sensitive"),
        "access key id is marked sensitive, which would imply it is a secret");
}

void mutationCompletionSemanticsMatchLifecycle()
{
    const Json contract = loadContract();
    const auto& reconcile =
        operation(contract, "/v1/profile/reconcile", "post");
    const auto& reasons =
        contract.at("components")
            .at("schemas")
            .at("ReconcileRequest")
            .at("properties")
            .at("reason")
            .at("enum");
    expect(
        reasons == Json::array(
            {"missing_candidate", "credential_rotation",
             "cache_recovery", "manual_repair"}),
        "reconcile reasons drifted from typed client enum");
    expect(
        reconcile.at("responses").contains("202"),
        "reconcile no longer returns an accepted operation");

    const auto& revoke =
        operation(
            contract,
            "/v1/devices/{device_id}",
            "delete");
    expect(
        revoke.at("responses").contains("200") &&
            !revoke.at("responses").contains("204"),
        "revoke does not return a cleanup-authorizing body");
    expect(
        revoke.at("responses")
                .at("200")
                .at("content")
                .at("application/json")
                .at("schema")
                .at("$ref") ==
            "#/components/schemas/OperationCompleted",
        "revoke response is not bound to completed operation");
    expect(
        contract.at("components")
                .at("schemas")
                .at("OperationCompleted")
                .at("properties")
                .at("state")
                .at("const") ==
            "completed",
        "revoke completion state is not exact");
}

void profileAndTokenSchemasPreserveTrustBoundaries()
{
    const Json contract = loadContract();
    const auto& profileContent =
        operation(contract, "/v1/profile", "get")
            .at("responses")
            .at("200")
            .at("content")
            .at("application/vnd.devour.profile+json")
            .at("schema");
    expect(
        profileContent.at("oneOf") == Json::array({
            Json{{"$ref", "./profile-manifest.schema.json"}},
            Json{{"$ref", "./profile-manifest-v2.schema.json"}},
        }),
        "profile response stopped using exact signed schema alternatives");

    const auto& enrollmentManifest = contract.at("components")
                                         .at("schemas")
                                         .at("EnrollmentCompleteResponse")
                                         .at("allOf")
                                         .at(1)
                                         .at("properties")
                                         .at("signed_manifest");
    expect(
        enrollmentManifest == profileContent,
        "enrollment and refresh profile schemas diverged");

    const auto& tokens = contract.at("components")
                             .at("schemas")
                             .at("SessionTokens")
                             .at("properties");
    expect(
        tokens.at("token_type").at("const") == "DPoP",
        "token response permits bearer token type");
    expect(
        tokens.at("access_token").at("x-sensitive") == true &&
            tokens.at("refresh_credential").at("x-sensitive") ==
                true,
        "token fields lost sensitive markers");
    expect(
        contract.at("components")
                .at("schemas")
                .at("EnrollmentChallengeRequest")
                .at("properties")
                .at("enrollment_code")
                .at("x-sensitive") == true,
        "enrollment code lost sensitive marker");
}

void profileManifestSchemasAreSeparatedAndExact()
{
    const Json schema1 = loadJsonFile(
        DEVOUR_PROFILE_MANIFEST_V1_CONTRACT);
    const Json schema2 = loadJsonFile(
        DEVOUR_PROFILE_MANIFEST_V2_CONTRACT);
    const auto requiresField = [](
                                   const Json& schema,
                                   const std::string_view field) {
        return std::ranges::any_of(
            schema.at("required"),
            [field](const Json& value) {
                return value.is_string() &&
                    value.get<std::string>() == field;
            });
    };

    expect(
        schema1.at("properties").at("schema").at("const") == 1 &&
            requiresField(schema1, "expires_at") &&
            !schema1.at("properties").contains("offline_usable_until") &&
            !schema1.at("properties").contains("boot_session_id") &&
            !schema1.at("properties").contains("boot_elapsed_milliseconds"),
        "schema 1 was reinterpreted while adding schema 2");

    const Json expectedRequired = Json::array(
        {
            "schema",
            "profile_id",
            "device_id",
            "version",
            "issued_at",
            "refresh_after",
            "not_before",
            "not_after",
            "offline_usable_until",
            "continue_existing_until",
            "epoch",
            "boot_session_id",
            "boot_elapsed_milliseconds",
            "min_client_version",
            "strategy",
            "exit_policy",
            "failover",
            "candidates",
            "signature",
        });
    expect(
        schema2.at("additionalProperties") == false &&
            schema2.at("required") == expectedRequired &&
            schema2.at("properties").at("schema").at("const") == 2 &&
            !schema2.at("properties").contains("expires_at"),
        "schema-2 top-level shape drifted");
    expect(
        schema2.at("$defs")
                .at("signature")
                .at("properties")
                .at("canonicalization")
                .at("const") == "devour-json-v2",
        "schema 2 does not require its distinct canonicalization profile");
    const auto& bootIdentity = schema2.at("properties").at("boot_session_id");
    const auto& bootElapsed = schema2.at("properties").at("boot_elapsed_milliseconds");
    expect(bootElapsed.at("type") == "integer" &&
               bootElapsed.at("minimum") == 0 &&
               bootElapsed.at("maximum").is_number_unsigned() &&
               bootElapsed.at("maximum").get<std::uint64_t>() ==
                   (std::numeric_limits<std::uint64_t>::max)(),
           "schema 2 boot elapsed sample is not the full uint64 range");
    expect(bootIdentity.at("type") == "string" &&
               bootIdentity.at("minLength") == 64 &&
               bootIdentity.at("maxLength") == 64 &&
               bootIdentity.at("pattern") == "^[0-9a-f]{64}$",
           "schema 2 does not require an exact canonical boot identity");
    const std::regex bootPattern(bootIdentity.at("pattern").get<std::string>());
    expect(std::regex_match(std::string(64U, 'a'), bootPattern),
           "schema 2 boot identity pattern rejects canonical values");
    for (const std::string& invalid : std::vector<std::string>{
             "", std::string(63U, 'a'), std::string(65U, 'a'),
             std::string(64U, 'A'), std::string(64U, 'g'),
             std::string(32U, 'a') + "-" + std::string(31U, 'a'),
         }) {
        expect(!std::regex_match(invalid, bootPattern),
               "schema 2 boot identity pattern permits malformed values");
    }
}

void catalogSchemaPreservesTrustBoundaries()
{
    const Json contract = loadContract();
    const auto& catalog = contract.at("components")
                              .at("schemas")
                              .at("CatalogDocument");
    expect(
        catalog.at("additionalProperties") == false,
        "catalog permits unsigned extension fields");
    expect(
        catalog.at("required") ==
            Json::array(
                {
                    "schema",
                    "issued_at",
                    "expires_at",
                    "minimum_client_version",
                    "protocols",
                    "signature",
                }),
        "catalog required fields drifted");

    const auto& protocols =
        catalog.at("properties").at("protocols");
    expect(
        protocols.at("minItems") == 1 &&
            protocols.at("maxItems") == 64 &&
            protocols.at("uniqueItems") == true,
        "catalog protocol bounds or uniqueness drifted");

    const auto& signature =
        catalog.at("properties").at("signature");
    expect(
        signature.at("additionalProperties") == false &&
            signature.at("required") ==
                Json::array(
                    {"alg", "canonicalization", "key_id", "value"}) &&
            signature.at("properties").at("alg").at("const") ==
                "ed25519" &&
            signature.at("properties")
                    .at("canonicalization")
                    .at("const") ==
                "devour-json-v1" &&
            signature.at("properties").at("value").at("minLength") ==
                88 &&
            signature.at("properties").at("value").at("maxLength") ==
                88,
        "catalog signature trust contract drifted");
}

void offlineProfileRequestIsPublicExactAndBounded()
{
    const auto contractDirectory = std::filesystem::path(DEVOUR_CLIENT_API_CONTRACT).parent_path();
    const auto schema = loadJsonFile(contractDirectory / "offline-profile-request-v1.schema.json");
    const std::set<std::string> expected{
        "schema", "kind", "device_id", "profile_id", "recipient_key_id", "boot_session_id",
        "boot_elapsed_milliseconds", "minimum_manifest_version"};
    std::set<std::string> properties;
    for (const auto& [name, ignored] : schema.at("properties").items()) {
        static_cast<void>(ignored);
        properties.insert(name);
    }
    const auto required = schema.at("required").get<std::set<std::string>>();
    expect(properties == expected && required == expected && schema.at("additionalProperties") == false,
           "offline metadata request gained authority, secrets or optional fields");
    const auto& fields = schema.at("properties");
    expect(fields.at("schema").at("const") == 1 && fields.at("kind").at("const") ==
               "devour-offline-profile-request", "offline request version/discriminator drifted");
    expect(fields.at("recipient_key_id").at("maxLength") == 64 &&
           fields.at("recipient_key_id").at("pattern") == "^[a-z0-9][a-z0-9._-]{0,63}$",
           "offline recipient key differs from signed recipient grammar");
    expect(fields.at("boot_session_id").at("pattern") == "^[0-9a-f]{64}$" &&
           fields.at("boot_elapsed_milliseconds").at("type") == "integer" &&
           fields.at("boot_elapsed_milliseconds").at("minimum") == 0 &&
           fields.at("boot_elapsed_milliseconds").at("maximum").get<std::uint64_t>() ==
               (std::numeric_limits<std::uint64_t>::max)(), "offline boot proof bounds drifted");
    expect(fields.at("minimum_manifest_version").at("type") == "integer" &&
           fields.at("minimum_manifest_version").at("minimum") == 1 &&
           fields.at("minimum_manifest_version").at("maximum") ==
               (std::numeric_limits<std::int64_t>::max)(), "inclusive manifest minimum bounds drifted");
}

void publicConfigurationIsDiscoveryOnly()
{
    const auto contract = loadContract();
    const auto& document = operation(contract, "/v1/public-configuration", "get");
    expect(document.at("security") == Json::array() &&
        document.at("responses").contains("429") && document.at("responses").contains("503"),
        "public discovery authentication or refusal contract drifted");
    expect(document.at("description").get<std::string>().find("never authorizes") != std::string::npos,
        "unsigned discovery became a trust authority");
    expect(document.at("responses").at("200").at("content").at("application/json").at("schema").at("$ref") ==
        "./public-configuration.schema.json", "public discovery schema reference drifted");
    const auto schema = loadJsonFile(std::filesystem::path(DEVOUR_CLIENT_API_CONTRACT).parent_path() /
        "public-configuration.schema.json");
    const std::set<std::string> expected{"schema", "kind", "origins", "manifest", "signing"};
    std::set<std::string> actual;
    for (const auto& [name, ignored] : schema.at("properties").items()) {
        static_cast<void>(ignored);
        actual.insert(name);
    }
    expect(actual == expected && schema.at("required").get<std::set<std::string>>() == expected &&
        schema.at("additionalProperties") == false, "public discovery gained authority or secret fields");
    const auto& signing = schema.at("properties").at("signing");
    expect(signing.at("additionalProperties") == false && signing.at("required").get<std::set<std::string>>() ==
        std::set<std::string>{"alg", "key_id", "public_key_hex"} &&
        signing.at("properties").at("public_key_hex").at("pattern") == "^[0-9a-f]{64}$",
        "public signer metadata is no longer exact and bounded");
}

void contractDoesNotExposeControlPlaneSecrets()
{
    const std::string serialized = loadContract().dump();
    for (const std::string_view forbidden :
         {
             "\"ssh_private_key\"",
             "\"db_password\"",
             "\"config_text\"",
             "\"server_private_key\"",
             "\"control_plane_secret\"",
         }) {
        expect(
            serialized.find(forbidden) == std::string::npos,
            "contract exposes forbidden control-plane field");
    }
}

void stableErrorsAreRedactedByContract()
{
    const Json contract = loadContract();
    const auto& problem = contract.at("components")
                              .at("schemas")
                              .at("ApiProblem");
    const std::set<std::string> allowed{
        "code",
        "request_id",
        "retry_after_sec",
        "status",
        "title",
        "type",
    };
    std::set<std::string> actual;
    for (const auto& [name, ignored] :
         problem.at("properties").items()) {
        static_cast<void>(ignored);
        actual.insert(name);
    }
    expect(actual == allowed, "API problem schema gained unsafe fields");

    const std::string description =
        contract.at("components")
            .at("responses")
            .at("ApiError")
            .at("description");
    for (const std::string_view marker :
         {"Credentials", "enrollment codes", "tokens", "proofs",
          "manifest envelopes"}) {
        expect(
            description.find(marker) != std::string::npos,
            "redaction contract lost a sensitive category");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"OpenAPI version and endpoints stable", openApiVersionAndEndpointSetAreStable},
        {"request and idempotency headers complete", requestAndIdempotencyHeadersCoverOperations},
        {"sender-constrained security explicit", senderConstrainedSecurityIsExplicit},
        {"mutation completion semantics match lifecycle", mutationCompletionSemanticsMatchLifecycle},
        {"profile and token trust boundaries", profileAndTokenSchemasPreserveTrustBoundaries},
        {"profile manifest schemas separated and exact", profileManifestSchemasAreSeparatedAndExact},
        {"catalog trust boundary", catalogSchemaPreservesTrustBoundaries},
        {"no control-plane secrets", contractDoesNotExposeControlPlaneSecrets},
        {"stable errors redacted", stableErrorsAreRedactedByContract},
        {"offline profile request exact public metadata", offlineProfileRequestIsPublicExactAndBounded},
        {"public configuration discovery-only trust boundary", publicConfigurationIsDiscoveryOnly},
    };

    std::size_t passed = 0;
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
