#include "client/RulesetContract.h"
#include "client/RulesetTrust.h"
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>

using namespace devour::client;
namespace {
void expect(bool yes, const char *message) {
  if (!yes)
    throw std::runtime_error(message);
}
std::string read(const std::string &p) {
  std::ifstream f(p, std::ios::binary);
  if (!f)
    throw std::runtime_error("fixture unavailable");
  return {std::istreambuf_iterator<char>(f), {}};
}
void refusal(const std::function<void()> &action) {
  bool refused = false;
  try {
    action();
  } catch (const std::exception &) {
    refused = true;
  }
  expect(refused, "expected refusal");
}
RulesetDestination destination(const RulesetJson &input) {
  RulesetDestination d;
  d.preset = input.value("preset", "ru-direct");
  if (input.contains("domain") && !input["domain"].is_null())
    d.domain = input["domain"].get<std::string>();
  if (input.contains("destination_ip") && !input["destination_ip"].is_null())
    d.destinationIp = input["destination_ip"].get<std::string>();
  d.dnsFailed = !input.value("dns_failed", RulesetJson(false)).is_boolean() ||
                input.value("dns_failed", true);
  if (!input.contains("dns_failed"))
    d.dnsFailed = false;
  if (input.contains("proto") && input["proto"].is_string())
    d.protocol = input["proto"].get<std::string>();
  if (input.contains("destination_port") &&
      input["destination_port"].is_number_unsigned() &&
      input["destination_port"].get<std::uint64_t>() <= 65535)
    d.destinationPort = input["destination_port"].get<std::uint32_t>();
  d.now = input.value("now", std::int64_t(0));
  return d;
}
void oracle(const RulesetJson &fixture) {
  const auto caps =
      std::vector<std::string>{"ruleset-ports-v1", "ruleset-learned-ip-v1"};
  RulesetEvaluator evaluator(fixture["content"],
                             fixture["content"]["synthetic"].get<bool>(), caps);
  for (const auto &row : fixture["vectors"]) {
    auto action = evaluator.decide(destination(row["input"]));
    expect((action == RulesetAction::Direct ? "direct" : "vpn") ==
               row["expected"],
           "reference differential mismatch");
  }
  std::cout << "reference vectors=" << fixture["vectors"].size() << " PASS\n";
}
} // namespace
int main(int argc, char **argv) {
  try {
    if (argc == 3 && std::string_view(argv[1]) == "--oracle") {
      oracle(RulesetJson::parse(read(argv[2])));
      return 0;
    }
    refusal([] { (void)parseRulesetJson("{\"a\":1,\"a\":2}"); });
    refusal([] { (void)parseRulesetJson("{\"a\":1.0}"); });
    refusal([] { (void)parseRulesetJson("{\"a\":\"\\u0440\"}"); });
    expect(canonicalRulesetJson(parseRulesetJson("{\"z\":2,\"a\":1}")) ==
               "{\"a\":1,\"z\":2}",
           "canonical form");
    expect(normalizeRulesetDomain("EXAMPLE.TEST...") == "example.test",
           "ASCII normalization");
    refusal([] { (void)normalizeRulesetDomain("192.0.2.1"); });
    refusal([] { (void)normalizeRulesetDomain("xn--.test"); });
    RulesetJson rows = RulesetJson::array(
        {{{"category", "never_direct"},
          {"match_type", "domain_suffix"},
          {"value", "guard.test"}},
         {{"category", "blocked_via_vpn"},
          {"match_type", "cidr"},
          {"value", "192.0.2.0/24"}},
         {{"category", "via_vpn_ports"}, {"proto", "tcp"}, {"port", 9339U}}});
    auto content = normalizeRulesetRecords(rows, true);
    RulesetEvaluator e(content, true, {"ruleset-ports-v1"});
    RulesetDestination d;
    d.protocol = "tcp";
    d.destinationPort = 9340;
    d.domain = "allowed.test";
    d.destinationIp = "192.0.2.2";
    expect(e.decide(d) == RulesetAction::Vpn,
           "IP protection over name allowance");
    d.destinationIp = "198.51.100.1";
    expect(e.decide(d) == RulesetAction::Direct, "default direct");
    d.destinationPort = 9339;
    expect(e.decide(d) == RulesetAction::Vpn, "TCP9339");
    d.protocol = "udp";
    expect(e.decide(d) == RulesetAction::Direct, "UDP9339");
    d.domain = "a.guard.test";
    expect(e.decide(d) == RulesetAction::Vpn, "suffix");
    d.domain = "evilguard.test";
    expect(e.decide(d) == RulesetAction::Direct, "suffix boundary");
    refusal([&] { (void)RulesetEvaluator(content, true, {}); });
    refusal([&] { (void)validateRulesetContent(content, false); });
    auto fixture = RulesetJson::parse(
        read(std::string(DEVOUR_W2_FIXTURE_DIR) + "/golden.json"));
    oracle(fixture);
    // Exercise the legacy conditional schemas; `not` and dependentRequired
    // must not silently turn a supported ports document into ruleset-v1.
    auto legacy = fixture["legacy"]["document"];
    validateRulesetSchema(legacy, "ruleset.schema.json");
    auto missingCaps = legacy;
    missingCaps.erase("required_capabilities");
    refusal([&] { validateRulesetSchema(missingCaps, "ruleset.schema.json"); });
    legacy.erase("via_vpn_ports");
    legacy.erase("required_capabilities");
    legacy["minimum_consumer_contract"] = "ruleset-v1";
    validateRulesetSchema(legacy, "ruleset.schema.json");
    legacy["required_capabilities"] = RulesetJson::array({"ruleset-ports-v1"});
    refusal([&] { validateRulesetSchema(legacy, "ruleset.schema.json"); });
    std::cout << "ruleset contract PASS\n";
    return 0;
  } catch (const std::exception &ex) {
    std::cerr << "FAIL " << ex.what() << '\n';
    return 1;
  }
}
