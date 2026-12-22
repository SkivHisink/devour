// Standalone synthetic child for the UDP transport's production process owner.
// No Qt, networking, certificates, production configuration or secret files.
#define NOMINMAX
#include <windows.h>
#include <fcntl.h>
#include <io.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <iostream>
#include <string>
#include <string_view>

namespace {
using Json = nlohmann::json;
std::string lower(std::string value)
{
    for (auto& c : value) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return value;
}
std::string header(const Json& request, const std::string& wanted)
{
    for (const auto& item : request.at("headers"))
        if (lower(item.at("name").get<std::string>()) == lower(wanted)) return item.at("value").get<std::string>();
    return {};
}
std::string base64(std::string_view bytes)
{
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    result.reserve((bytes.size() + 2U) / 3U * 4U);
    for (std::size_t offset = 0; offset < bytes.size(); offset += 3U) {
        const auto a = static_cast<unsigned char>(bytes[offset]);
        const auto b = offset + 1U < bytes.size() ? static_cast<unsigned char>(bytes[offset + 1U]) : 0U;
        const auto c = offset + 2U < bytes.size() ? static_cast<unsigned char>(bytes[offset + 2U]) : 0U;
        result += alphabet[a >> 2U];
        result += alphabet[((a & 3U) << 4U) | (b >> 4U)];
        result += offset + 1U < bytes.size() ? alphabet[((b & 15U) << 2U) | (c >> 6U)] : '=';
        result += offset + 2U < bytes.size() ? alphabet[c & 63U] : '=';
    }
    return result;
}
int exchange()
{
    _setmode(_fileno(stdin), _O_BINARY); _setmode(_fileno(stdout), _O_BINARY);
    std::string input;
    std::array<char, 16384> chunk{};
    while (std::cin) {
        std::cin.read(chunk.data(), chunk.size());
        input.append(chunk.data(), static_cast<std::size_t>(std::cin.gcount()));
        if (input.size() > 1024U * 1024U) return 4;
    }
    const auto request = Json::parse(input);
    const auto probeId = header(request, "X-Request-ID");
    if (request.at("method") == "GET" && request.at("url").get<std::string>().ends_with("/healthz") &&
        probeId == "11111111-2222-4333-8444-555555555559") {
        Sleep(request.at("timeout_ms").get<DWORD>());
        std::cout << Json{{"schema", 1}, {"status", 0}, {"headers", Json::array()},
            {"body_base64", ""}, {"error_code", "deadline"}}.dump();
        return 0;
    }
    const bool activationProbe = request.at("url") == "https://198.51.100.123:8443/healthz" &&
        (probeId == "11111111-2222-4333-8444-555555555555" || probeId == "11111111-2222-4333-8444-555555555556" ||
         probeId == "11111111-2222-4333-8444-555555555557");
    const bool activationCatalog = request.at("url") == "https://198.51.100.123:8443/v1/catalog" &&
        probeId == "11111111-2222-4333-8444-555555555558";
    if (request.at("method") == "GET" && (activationProbe || activationCatalog)) {
        const bool missed = probeId == "11111111-2222-4333-8444-555555555555" ||
            (probeId == "11111111-2222-4333-8444-555555555557" && request.at("timeout_ms").get<int>() < 2800);
        if (missed) {
            std::cout << Json{{"schema", 2}, {"status", 0}, {"headers", Json::array()}, {"body_base64", ""},
                {"error_code", "deadline"}, {"udp_sent_datagrams", 2}, {"udp_write_attempts", 2},
                {"udp_write_errors", 0}, {"udp_raw_received_datagrams", 0}, {"udp_accepted_datagrams", 0},
                {"udp_rejected_peer_datagrams", 0}, {"udp_first_sent_ms", 1}, {"udp_first_raw_received_ms", 0},
                {"udp_first_accepted_ms", 0}, {"udp_socket_mode", 1}, {"udp_failure_stage", 4}}.dump();
        } else {
            std::cout << Json{{"schema", 1}, {"status", 200},
                {"headers", Json::array({{{"name", "Content-Type"}, {"value", "application/json"}}})},
                {"body_base64", base64("{}")}, {"error_code", "none"}}.dump();
        }
        return 0;
    }
    if (request.at("method") == "POST" && request.at("url").get<std::string>().ends_with("/v1/exits")) {
        const auto proof = header(request, "DPoP");
        const bool pending = proof.starts_with(std::string(24U, 'P') + ".");
        const bool completed = proof.starts_with(std::string(24U, 'F') + ".");
        const auto requestId = header(request, "X-Request-ID");
        if ((!pending && !completed) || request.at("timeout_ms").get<int>() > 30000 ||
            header(request, "Idempotency-Key") != "22222222-2222-4222-8222-222222222222" ||
            request.at("body_base64") != base64(R"({"exit":"de"})")) return 5;
        const auto body = pending ? Json{{"type", "https://api.invalid/problems/request_in_progress"},
                {"title", "Working"}, {"status", 409}, {"code", "request_in_progress"},
                {"request_id", requestId}, {"retry_after_seconds", 0U}}.dump()
            : R"({"schema":1,"current":"de","choose_entry":true,"choose_exit":true,"options":[{"code":"de","region":"de","label":"Germany"}]})";
        std::cout << Json{{"schema", 1}, {"status", pending ? 409 : 200},
            {"headers", Json::array({
                {{"name", "Content-Type"}, {"value", pending ? "application/problem+json" : "application/json"}},
                {{"name", "X-Request-ID"}, {"value", requestId}}})},
            {"body_base64", base64(body)}, {"error_code", "none"}}.dump();
        return 0;
    }
    // Diagnostics-only ambiguous delivery fixtures. The real console helper
    // consumes the POST then terminates or reports an unauthenticated deadline;
    // it never opens a socket and never produces an OS crash/error dialog.
    if (request.at("method") == "POST" && request.at("url").get<std::string>().ends_with("/v1/diagnostics")) {
        const auto originalProof = header(request, "DPoP");
        if (originalProof.starts_with(std::string(24U, 'J') + ".")) ExitProcess(0xE0000107U);
        if (originalProof.starts_with(std::string(24U, 'D') + ".")) {
            std::cout << Json{{"schema", 1}, {"status", 0}, {"headers", Json::array()},
                {"body_base64", ""}, {"error_code", "deadline"}}.dump();
            return 0;
        }
    }
    // A synthetic authenticated mutation reached the UDP service, but its
    // response is deliberately lost. Validate the first transport's immutable
    // wire tuple before waiting; malformed tuples fail instead of falling back.
    if (header(request, "DPoP").starts_with(std::string(24U, 'L') + ".")) {
        const auto observed = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\DevourApiDpopReplayRegression");
        if (observed) { SetEvent(observed); CloseHandle(observed); }
        const auto body = "{\"profile_id\":\"55555555-5555-4555-8555-555555555555\",\"reason\":\"manual_repair\",\"last_accepted_version\":7}";
        if (request.at("method") != "POST" || !request.at("url").get<std::string>().ends_with("/v1/profile/reconcile") ||
            header(request, "X-Request-ID") != "11111111-1111-4111-8111-111111111111" ||
            header(request, "Idempotency-Key") != "22222222-2222-4222-8222-222222222222" ||
            header(request, "Authorization") != "DPoP access-token-generation-one-000000000000000" ||
            request.at("body_base64") != base64(body)) {
            std::cout << "synthetic-invalid-original-mutation"; return 0;
        }
        Sleep(10000); return 0;
    }
    auto mode = header(request, "X-Test-Mode");
    if (mode.empty()) {
        mode = header(request, "If-None-Match");
        if (mode.size() >= 2U) mode = mode.substr(1U, mode.size() - 2U);
    }
    if (mode == "deadline") { Sleep(10000); return 0; }
    // A real, valid hash-pinned executable consumes the request and exits
    // locally without a helper response. Never invoke a crash dialog or WER.
    if (mode == "local-abort") {
        Sleep(90);
        ExitProcess(0xE0000107U);
    }
    if (mode == "nonzero") return 3;
    if (mode == "oversized") { for (int i = 0; i < 800; ++i) std::cout.write(chunk.data(), chunk.size()); return 0; }
    if (mode == "duplicate") { std::cout << "{\"schema\":1,\"schema\":1,\"status\":200,\"headers\":[],\"body_base64\":\"\",\"error_code\":\"none\"}"; return 0; }
    if (mode == "malformed") { std::cout << "private-invalid-response-marker"; return 0; }
    if (mode == "old-helper" && request.at("schema").get<int>() == 3) {
        std::cout << "{\"schema\":1,\"status\":0,\"headers\":[],\"body_base64\":\"\",\"error_code\":\"invalid_request\"}";
        return 0;
    }
    if (mode == "old-helper-route-error" && request.at("schema").get<int>() == 3) {
        std::cout << "{\"schema\":1,\"status\":0,\"headers\":[],\"body_base64\":\"\",\"error_code\":\"route_unavailable\"}";
        return 0;
    }
    if (mode == "old-helper-delay" && request.at("schema").get<int>() == 3) {
        Sleep(250);
        std::cout << "{\"schema\":1,\"status\":0,\"headers\":[],\"body_base64\":\"\",\"error_code\":\"invalid_request\"}";
        return 0;
    }
    if (mode == "old-helper-delay" && request.at("schema").get<int>() == 1) Sleep(250);
    if (mode.starts_with("helper-error-")) {
        std::cout << Json{{"schema", 1}, {"status", 0}, {"headers", Json::array()}, {"body_base64", ""},
            {"error_code", mode.substr(13)}}.dump();
        return 0;
    }
    if (mode == "schema2-blocked" || mode == "schema2-slow-server" || mode == "schema2-tls-intercepted") {
        const bool blocked = mode == "schema2-blocked";
        std::cout << Json{{"schema", 2}, {"status", 0}, {"headers", Json::array()}, {"body_base64", ""},
            {"error_code", mode == "schema2-tls-intercepted" ? "tls_verification" : "deadline"},
            {"udp_sent_datagrams", 7}, {"udp_write_attempts", 7}, {"udp_write_errors", 0},
            {"udp_raw_received_datagrams", blocked ? 0 : 3}, {"udp_accepted_datagrams", blocked ? 0 : 3},
            {"udp_rejected_peer_datagrams", 0}, {"udp_first_sent_ms", 1}, {"udp_first_raw_received_ms", blocked ? 0 : 2},
            {"udp_first_accepted_ms", blocked ? 0 : 2}, {"udp_socket_mode", 1}, {"udp_failure_stage", 4}}.dump();
        return 0;
    }
    Json response{{"schema", 1}, {"status", 200}, {"headers", Json::array()}, {"body_base64", ""}, {"error_code", "none"}};
    if (mode == "schema2" || mode == "schema2-error" || mode == "schema2-bad-count" ||
        mode == "schema2-bad-write-count" || mode == "schema2-bad-received-aggregate" ||
        mode == "schema2-bad-write-aggregate" || mode == "schema2-bad-stage" || mode == "schema2-overflow" ||
        mode == "schema2-missing-diagnostics") {
        response = Json{{"schema", 2}, {"status", mode == "schema2" ? 200 : 0}, {"headers", Json::array()},
            {"body_base64", ""}, {"error_code", mode == "schema2" ? "none" : "deadline"},
            {"udp_sent_datagrams", 3}, {"udp_write_attempts", 4}, {"udp_write_errors", 1},
            {"udp_raw_received_datagrams", 2}, {"udp_accepted_datagrams", 1},
            {"udp_rejected_peer_datagrams", 1}, {"udp_first_sent_ms", 1}, {"udp_first_raw_received_ms", 2},
            {"udp_first_accepted_ms", 3}, {"udp_socket_mode", 2}, {"udp_failure_stage", mode == "schema2" ? 0 : 4}};
        if (mode == "schema2-bad-count") response["udp_accepted_datagrams"] = 3;
        if (mode == "schema2-bad-write-count") response["udp_sent_datagrams"] = 5;
        if (mode == "schema2-bad-received-aggregate") response["udp_accepted_datagrams"] = 2;
        if (mode == "schema2-bad-write-aggregate") response["udp_write_errors"] = 2;
        if (mode == "schema2-bad-stage") response["udp_failure_stage"] = 8;
        if (mode == "schema2-overflow") response["udp_first_sent_ms"] = 4294967296ULL;
        if (mode == "schema2-missing-diagnostics") response.erase("udp_socket_mode");
    }
    if (mode == "helper-error") { response["status"] = 0; response["error_code"] = "tls_verification"; }
    else if (mode != "schema2-error" && mode != "schema2-bad-count" && mode != "schema2-bad-write-count" &&
        mode != "schema2-bad-received-aggregate" && mode != "schema2-bad-write-aggregate" &&
        mode != "schema2-bad-stage" && mode != "schema2-overflow" && mode != "schema2-missing-diagnostics") {
        auto echoed = request;
        echoed["environment_clean"] = GetEnvironmentVariableW(L"HTTP_PROXY", nullptr, 0) == 0 &&
            GetEnvironmentVariableW(L"HTTPS_PROXY", nullptr, 0) == 0 &&
            GetEnvironmentVariableW(L"ALL_PROXY", nullptr, 0) == 0 &&
            GetEnvironmentVariableW(L"SSL_CERT_FILE", nullptr, 0) == 0;
        std::array<wchar_t, 32768> ownPath{};
        if (!GetModuleFileNameW(nullptr, ownPath.data(), static_cast<DWORD>(ownPath.size()))) return 4;
        const auto attemptedWrite = CreateFileW(ownPath.data(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        echoed["binary_write_blocked"] = attemptedWrite == INVALID_HANDLE_VALUE;
        if (attemptedWrite != INVALID_HANDLE_VALUE) CloseHandle(attemptedWrite);
        auto body = echoed.dump();
        const auto url = request.at("url").get<std::string>();
        const bool problem = mode == "problem" || (!url.ends_with("/v1/profile") && mode.empty());
        if (problem) {
            response["status"] = 401;
            body = Json{{"type", "https://api.devour.invalid/problems/unauthorized"}, {"title", "Unauthorized"},
                {"status", 401}, {"code", "unauthorized"}, {"request_id", header(request, "X-Request-ID")}}.dump();
        }
        response["headers"] = Json::array({{{"name", "Content-Type"}, {"value", problem ? "application/problem+json" : "application/vnd.devour.profile+json"}},
            {{"name", "ETag"}, {"value", "\"synthetic\""}}, {{"name", "X-Request-ID"}, {"value", header(request, "X-Request-ID")}}});
        if (mode == "wrong-request") response["headers"][2]["value"] = "22222222-2222-4222-8222-222222222222";
        if (mode == "duplicate-header") response["headers"].push_back(response["headers"][0]);
        if (mode == "bad-length") response["headers"].push_back({{"name", "Content-Length"}, {"value", "999999999"}});
        if (mode == "redirect") response["status"] = 307;
        response["body_base64"] = base64(body);
        if (mode == "bad-base64") response["body_base64"] = "%%%";
        if (mode == "unknown-field") response["private_field"] = "private-marker";
        if (mode == "string-status") response["status"] = "200";
    }
    std::cout << response.dump();
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 2 || std::string_view(argv[1]) != "--stdio-json-v1") return 4;
    try { return exchange(); } catch (...) { return 4; }
}
