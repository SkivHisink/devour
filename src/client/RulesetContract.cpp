#include "client/RulesetContract.h"
#include "client/RulesetIdnaTables.h"
#include "client/RulesetSchemaSnapshot.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <memory>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <regex>
#include <set>
namespace devour::client {
namespace {
using J = RulesetJson;
[[noreturn]] void fail(const char *code) { throw RulesetRefusal(code); }
void fields(const J &j, const std::set<std::string> &keys) {
  if (!j.is_object() || j.size() != keys.size())
    fail("invalid_fields");
  for (const auto &k : keys)
    if (!j.contains(k))
      fail("invalid_fields");
}
bool integer(const J &j, std::uint64_t lo, std::uint64_t hi) {
  return j.is_number_unsigned() && j.get<std::uint64_t>() >= lo &&
         j.get<std::uint64_t>() <= hi;
}
void ascii(const J &j) {
  auto test = [](std::string_view s) {
    for (unsigned char c : s)
      if (c >= 128)
        fail("non_ascii_json");
  };
  if (j.is_string())
    test(j.get_ref<const std::string &>());
  else if (j.is_object())
    for (auto it = j.begin(); it != j.end(); ++it) {
      test(it.key());
      ascii(it.value());
    }
  else if (j.is_array())
    for (const auto &v : j)
      ascii(v);
  else if (j.is_number_float())
    fail("noninteger_json");
}
bool schemaMatches(const J &value, const J &s) {
  if (s.is_boolean())
    return s.get<bool>();
  if (s.contains("not") && schemaMatches(value, s["not"]))
    return false;
  if (s.contains("const") && value != s["const"])
    return false;
  if (s.contains("enum") &&
      std::find(s["enum"].begin(), s["enum"].end(), value) == s["enum"].end())
    return false;
  for (auto k : {"allOf", "anyOf", "oneOf"})
    if (s.contains(k)) {
      std::size_t n = 0;
      for (const auto &sub : s[k])
        if (schemaMatches(value, sub))
          ++n;
      if ((std::string_view(k) == "allOf" && n != s[k].size()) ||
          (std::string_view(k) == "anyOf" && n == 0) ||
          (std::string_view(k) == "oneOf" && n != 1))
        return false;
    }
  if (s.contains("if")) {
    auto k = schemaMatches(value, s["if"]) ? "then" : "else";
    if (s.contains(k) && !schemaMatches(value, s[k]))
      return false;
  }
  if (s.contains("type")) {
    auto matches = [&](const J &t) {
      auto str = t.get<std::string>();
      return (str == "object" && value.is_object()) ||
             (str == "array" && value.is_array()) ||
             (str == "string" && value.is_string()) ||
             (str == "integer" && value.is_number_integer()) ||
             (str == "boolean" && value.is_boolean()) ||
             (str == "null" && value.is_null());
    };
    if (s["type"].is_array()) {
      bool ok = false;
      for (const auto &t : s["type"])
        ok |= matches(t);
      if (!ok)
        return false;
    } else if (!matches(s["type"]))
      return false;
  }
  if (value.is_number_integer()) {
    if (s.contains("minimum") && value < s["minimum"])
      return false;
    if (s.contains("maximum") && value > s["maximum"])
      return false;
  }
  if (value.is_string()) {
    const auto &v = value.get_ref<const std::string &>();
    if (s.contains("minLength") && v.size() < s["minLength"].get<std::size_t>())
      return false;
    if (s.contains("maxLength") && v.size() > s["maxLength"].get<std::size_t>())
      return false;
    if (s.contains("pattern") &&
        !std::regex_search(v, std::regex(s["pattern"].get<std::string>())))
      return false;
    if (s.value("format", "") == "date-time") {
      try {
        (void)rulesetTimestamp(value);
      } catch (...) {
        return false;
      }
    }
  }
  if (value.is_array()) {
    if (s.contains("minItems") &&
        value.size() < s["minItems"].get<std::size_t>())
      return false;
    if (s.contains("maxItems") &&
        value.size() > s["maxItems"].get<std::size_t>())
      return false;
    if (s.value("uniqueItems", false)) {
      std::set<std::string> seen;
      for (const auto &v : value)
        if (!seen.insert(v.dump()).second)
          return false;
    }
    if (s.contains("items"))
      for (const auto &v : value)
        if (!schemaMatches(v, s["items"]))
          return false;
  }
  if (value.is_object()) {
    if (s.contains("minProperties") &&
        value.size() < s["minProperties"].get<std::size_t>())
      return false;
    if (s.contains("maxProperties") &&
        value.size() > s["maxProperties"].get<std::size_t>())
      return false;
    if (s.contains("required"))
      for (const auto &k : s["required"])
        if (!value.contains(k.get<std::string>()))
          return false;
    if (s.contains("dependentRequired"))
      for (auto it = s["dependentRequired"].begin();
           it != s["dependentRequired"].end(); ++it)
        if (value.contains(it.key()))
          for (const auto &key : it.value())
            if (!value.contains(key.get<std::string>()))
              return false;
    for (auto it = value.begin(); it != value.end(); ++it) {
      if (s.contains("propertyNames") &&
          !schemaMatches(J(it.key()), s["propertyNames"]))
        return false;
      if (s.contains("properties") && s["properties"].contains(it.key())) {
        if (!schemaMatches(it.value(), s["properties"][it.key()]))
          return false;
      } else if (s.contains("additionalProperties") &&
                 !schemaMatches(it.value(), s["additionalProperties"]))
        return false;
    }
  }
  return true;
}
struct Ip {
  std::array<unsigned char, 16> bytes{};
  unsigned width{0};
};
std::optional<Ip> address(std::string_view input) {
  if (input.empty() || input.size() > 45 || input.find('%') != input.npos ||
      input.find('\0') != input.npos)
    return {};
  if (input.find(':') == input.npos) {
    std::size_t start = 0;
    for (unsigned i = 0; i < 4; ++i) {
      auto end = input.find('.', start);
      if (i == 3)
        end = input.size();
      else if (end == input.npos)
        return {};
      auto p = input.substr(start, end - start);
      unsigned v = 0;
      auto rc = std::from_chars(p.data(), p.data() + p.size(), v);
      if (p.empty() || (p.size() > 1 && p[0] == '0') || rc.ec != std::errc{} ||
          rc.ptr != p.data() + p.size() || v > 255)
        return {};
      start = end + 1;
    }
    if (start != input.size() + 1)
      return {};
  }
  std::string s(input);
  std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> a(
      a2i_IPADDRESS(s.c_str()), ASN1_OCTET_STRING_free);
  if (!a || (a->length != 4 && a->length != 16))
    return {};
  Ip out;
  out.width = static_cast<unsigned>(a->length) * 8;
  std::copy(a->data, a->data + a->length, out.bytes.begin());
  return out;
}
struct Net {
  Ip ip;
  unsigned prefix;
};
bool contains(const Net &n, const Ip &ip) {
  if (n.ip.width != ip.width)
    return false;
  for (unsigned i = 0; i < n.prefix; ++i)
    if ((n.ip.bytes[i / 8] & (128U >> (i % 8))) !=
        (ip.bytes[i / 8] & (128U >> (i % 8))))
      return false;
  return true;
}
Net network(std::string_view value) {
  auto slash = value.find('/');
  if (slash == value.npos)
    fail("invalid_cidr");
  auto ip = address(value.substr(0, slash));
  auto p = value.substr(slash + 1);
  unsigned prefix = 0;
  auto rc = std::from_chars(p.data(), p.data() + p.size(), prefix);
  if (!ip || p.empty() || rc.ec != std::errc{} ||
      rc.ptr != p.data() + p.size() || prefix > ip->width)
    fail("invalid_cidr");
  for (unsigned i = prefix; i < ip->width; ++i)
    if (ip->bytes[i / 8] & (128U >> (i % 8)))
      fail("invalid_cidr");
  return {*ip, prefix};
}
std::string ipText(const Ip &ip) {
  if (ip.width == 32)
    return std::to_string(ip.bytes[0]) + "." + std::to_string(ip.bytes[1]) +
           "." + std::to_string(ip.bytes[2]) + "." +
           std::to_string(ip.bytes[3]);
  std::array<unsigned, 8> w{};
  for (std::size_t i = 0; i < 8; ++i)
    w[i] = ip.bytes[i * 2] * 256U + ip.bytes[i * 2 + 1];
  std::size_t best = 8, len = 0;
  for (std::size_t i = 0; i < 8;) {
    if (w[i] != 0) {
      ++i;
      continue;
    }
    auto b = i;
    while (i < 8 && w[i] == 0)
      ++i;
    if (i - b > len) {
      best = b;
      len = i - b;
    }
  }
  if (len < 2)
    best = 8;
  std::string out;
  for (std::size_t i = 0; i < 8;) {
    if (i == best) {
      out += "::";
      i += len;
      continue;
    }
    if (!out.empty() && out.back() != ':')
      out += ':';
    char b[5]{};
    auto rc = std::to_chars(b, b + 5, w[i], 16);
    out.append(b, rc.ptr);
    ++i;
  }
  return out;
}
std::string normalizedCidr(std::string_view value, bool synthetic) {
  auto net = network(value);
  if (net.prefix == 0)
    fail("forbidden_cidr");
  constexpr std::array forbidden{
      "0.0.0.0/8",      "10.0.0.0/8",    "100.64.0.0/10", "127.0.0.0/8",
      "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",  "192.168.0.0/16",
      "198.18.0.0/15",  "224.0.0.0/4",   "240.0.0.0/4",   "::/128",
      "::1/128",        "::ffff:0:0/96", "64:ff9b::/96",  "64:ff9b:1::/48",
      "100::/64",       "2001::/32",     "2001:2::/48",   "fc00::/7",
      "fe80::/10",      "ff00::/8"};
  for (auto s : forbidden) {
    auto n = network(s);
    if (contains(n, net.ip) || contains(net, n.ip))
      fail("forbidden_cidr");
  }
  bool documentation = false;
  constexpr std::array docs{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                            "2001:db8::/32"};
  for (auto s : docs) {
    auto n = network(s);
    if (contains(n, net.ip))
      documentation = net.prefix >= n.prefix;
    else if (contains(net, n.ip))
      fail("forbidden_cidr");
  }
  if (documentation && !synthetic)
    fail("synthetic_cidr");
  // Same non-global IPv6 allocation range as the Python reference.
  if (!documentation) {
    auto n = network("2001::/23");
    if (contains(n, net.ip) || contains(net, n.ip))
      fail("forbidden_cidr");
  }
  return ipText(net.ip) + "/" + std::to_string(net.prefix);
}
J normalizedRecord(const J &r, bool synthetic) {
  if (r.value("category", "") == "via_vpn_ports") {
    fields(r, {"category", "proto", "port"});
    if ((r["proto"] != "tcp" && r["proto"] != "udp") ||
        !integer(r["port"], 1, 65535))
      fail("invalid_port_rule");
    return r;
  }
  fields(r, {"category", "match_type", "value"});
  auto c = r["category"].get<std::string>(),
       t = r["match_type"].get<std::string>(),
       v = r["value"].get<std::string>();
  if (c != "never_direct" && c != "blocked_via_vpn")
    fail("invalid_category");
  if (t == "domain_exact" || t == "domain_suffix")
    v = normalizeRulesetDomain(v);
  else if (t == "cidr" || t == "learned_ip") {
    if (t == "learned_ip" && c != "blocked_via_vpn")
      fail("invalid_learned_category");
    v = normalizedCidr(v, synthetic);
  } else
    fail("unsupported_match_type");
  return {{"category", c}, {"match_type", t}, {"value", v}};
}
} // namespace
RulesetJson parseRulesetJson(std::string_view raw, std::size_t budget) {
  if (raw.empty() || raw.size() > budget)
    fail("json_budget");
  std::vector<std::set<std::string>> keys;
  try {
    auto j = J::parse(raw, [&](int depth, J::parse_event_t e, J &v) {
      if (depth > 12)
        fail("json_depth");
      if (e == J::parse_event_t::object_start)
        keys.emplace_back();
      else if (e == J::parse_event_t::object_end)
        keys.pop_back();
      else if (e == J::parse_event_t::key &&
               !keys.back().insert(v.get<std::string>()).second)
        fail("duplicate_json_key");
      return true;
    });
    if (!j.is_object())
      fail("invalid_json_object");
    ascii(j);
    return j;
  } catch (const J::exception &) {
    fail("invalid_json");
  }
}
std::string canonicalRulesetJson(const J &value) {
  ascii(value);
  return value.dump(-1, ' ', false, J::error_handler_t::strict);
}
std::string rulesetSha256(std::string_view raw) {
  std::array<unsigned char, 32> digest{};
  unsigned n = 0;
  if (EVP_Digest(raw.data(), raw.size(), digest.data(), &n, EVP_sha256(),
                 nullptr) != 1 ||
      n != 32)
    fail("crypto_unavailable");
  constexpr char h[] = "0123456789abcdef";
  std::string out;
  for (auto b : digest) {
    out += h[b >> 4];
    out += h[b & 15];
  }
  return out;
}
std::int64_t rulesetTimestamp(const J &j) {
  if (!j.is_string())
    fail("invalid_timestamp");
  auto s = j.get<std::string>();
  if (!std::regex_match(s,
                        std::regex(R"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")))
    fail("invalid_timestamp");
  auto n = [&](std::size_t at, std::size_t len) {
    unsigned v = 0;
    (void)std::from_chars(s.data() + at, s.data() + at + len, v);
    return v;
  };
  auto y = n(0, 4), m = n(5, 2), d = n(8, 2), h = n(11, 2), mi = n(14, 2),
       sec = n(17, 2);
  auto date =
      std::chrono::year_month_day(std::chrono::year(static_cast<int>(y)),
                                  std::chrono::month(m), std::chrono::day(d));
  if (y == 0 || !date.ok() || h > 23 || mi > 59 || sec > 59)
    fail("invalid_timestamp");
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::sys_days(date).time_since_epoch())
             .count() +
         static_cast<std::int64_t>(h) * 3600 + mi * 60 + sec;
}
void validateRulesetSchema(const J &j, std::string_view name) {
  ascii(j);
  auto it = ruleset_detail::schemas().find(std::string(name));
  if (it == ruleset_detail::schemas().end() || !schemaMatches(j, it->second))
    fail("ruleset_schema");
}
std::string normalizeRulesetDomain(std::string_view input) {
  if (input.empty() || input.size() > 1024)
    fail("invalid_domain");
  std::string s(input);
  for (char &c : s) {
    if (static_cast<unsigned char>(c) >= 128)
      fail("non_ascii_domain");
    if (c >= 'A' && c <= 'Z')
      c = static_cast<char>(c + 32);
  }
  while (!s.empty() && s.back() == '.')
    s.pop_back();
  if (s.size() > 253 || s.find('.') == s.npos)
    fail("invalid_domain");
  std::size_t at = 0;
  while (at < s.size()) {
    auto end = s.find('.', at);
    if (end == s.npos)
      end = s.size();
    auto label = s.substr(at, end - at);
    if (!std::regex_match(label,
                          std::regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")))
      fail("invalid_domain");
    if (label.starts_with("xn--") && !ruleset_detail::validAlabel(label))
      fail("ambiguous_alabel");
    at = end + 1;
  }
  if (address(s))
    fail("ip_as_domain");
  return s;
}
RulesetJson normalizeRulesetRecords(const J &records, bool synthetic,
                                    const std::optional<J> &learned) {
  if (!records.is_array() || records.size() > 200000)
    fail("record_budget");
  std::set<std::tuple<std::string, std::string, std::string>> rows;
  std::set<std::pair<std::string, std::uint64_t>> ports;
  std::set<std::string> learnedRows;
  for (const auto &r : records) {
    auto n = normalizedRecord(r, synthetic);
    auto c = n["category"].get<std::string>();
    if (c == "via_vpn_ports")
      ports.emplace(n["proto"].get<std::string>(),
                    n["port"].get<std::uint64_t>());
    else if (n["match_type"] == "learned_ip")
      learnedRows.insert(n["value"].get<std::string>());
    else
      rows.emplace(c, n["match_type"].get<std::string>(),
                   n["value"].get<std::string>());
  }
  J result = {
      {"schema", 1U},
      {"semantics_version", 1U},
      {"synthetic", synthetic},
      {"source_kind", "entry-routing-snapshot-v1"},
      {"default_action", "direct"},
      {"precedence", J::array({"never_direct", "blocked_via_vpn"})},
      {"categories",
       {{"never_direct", J::array()}, {"blocked_via_vpn", J::array()}}}};
  for (const auto &[c, t, v] : rows)
    result["categories"][c].push_back({{"match_type", t}, {"value", v}});
  if (!ports.empty()) {
    result["via_vpn_ports"] = J::array();
    for (const auto &[p, n] : ports)
      result["via_vpn_ports"].push_back({{"proto", p}, {"port", n}});
  }
  if (learned) {
    fields(*learned, {"exported_at", "expires_at"});
    auto duration = rulesetTimestamp((*learned)["expires_at"]) -
                    rulesetTimestamp((*learned)["exported_at"]);
    if (duration <= 0 || duration > 86400)
      fail("invalid_learned_lifetime");
    result["learned_ip"] = *learned;
    result["learned_ip"]["records"] = J::array();
    for (const auto &v : learnedRows)
      result["learned_ip"]["records"].push_back(
          {{"match_type", "learned_ip"}, {"value", v}});
    if (learnedRows.size() > 100000 ||
        canonicalRulesetJson(result["learned_ip"]).size() > 2097152)
      fail("learned_budget");
  } else if (!learnedRows.empty())
    fail("learned_inventory_missing");
  if (canonicalRulesetJson(result).size() > 16777216)
    fail("content_budget");
  return result;
}
RulesetJson rulesetContentRecords(const J &c) {
  J rows = J::array();
  for (auto it = c["categories"].begin(); it != c["categories"].end(); ++it)
    for (auto r : it.value()) {
      r["category"] = it.key();
      rows.push_back(r);
    }
  if (c.contains("via_vpn_ports"))
    for (auto r : c["via_vpn_ports"]) {
      r["category"] = "via_vpn_ports";
      rows.push_back(r);
    }
  if (c.contains("learned_ip"))
    for (auto r : c["learned_ip"]["records"]) {
      r["category"] = "blocked_via_vpn";
      rows.push_back(r);
    }
  return rows;
}
RulesetJson validateRulesetContent(const J &c, bool allow) {
  auto keys = std::set<std::string>{
      "schema",         "semantics_version", "synthetic", "source_kind",
      "default_action", "precedence",        "categories"};
  if (c.contains("via_vpn_ports"))
    keys.insert("via_vpn_ports");
  if (c.contains("learned_ip"))
    keys.insert("learned_ip");
  fields(c, keys);
  if (!integer(c["schema"], 1, 1) || !integer(c["semantics_version"], 1, 1) ||
      !c["synthetic"].is_boolean() || (c["synthetic"].get<bool>() && !allow))
    fail("invalid_content_schema");
  fields(c["categories"], {"never_direct", "blocked_via_vpn"});
  for (const auto &rows : c["categories"]) {
    if (!rows.is_array())
      fail("invalid_content_records");
    for (const auto &r : rows)
      fields(r, {"match_type", "value"});
  }
  if (c.contains("via_vpn_ports")) {
    if (!c["via_vpn_ports"].is_array())
      fail("invalid_port_rule");
    for (const auto &r : c["via_vpn_ports"])
      fields(r, {"proto", "port"});
  }
  std::optional<J> times;
  if (c.contains("learned_ip")) {
    auto ld = c["learned_ip"];
    fields(ld, {"exported_at", "expires_at", "records"});
    if (!ld["records"].is_array())
      fail("invalid_learned_shard");
    for (const auto &r : ld["records"]) {
      fields(r, {"match_type", "value"});
      if (r["match_type"] != "learned_ip")
        fail("invalid_learned_shard");
    }
    times =
        J{{"exported_at", ld["exported_at"]}, {"expires_at", ld["expires_at"]}};
  }
  auto normalized = normalizeRulesetRecords(rulesetContentRecords(c),
                                            c["synthetic"].get<bool>(), times);
  if (normalized != c)
    fail("noncanonical_content");
  return normalized;
}
RulesetEvaluator::RulesetEvaluator(J c, bool allow,
                                   const std::vector<std::string> &caps)
    : content_(validateRulesetContent(c, allow)) {
  auto need = [&](std::string_view cap) {
    if (std::find(caps.begin(), caps.end(), cap) == caps.end())
      fail("consumer_capability_missing");
  };
  if (content_.contains("via_vpn_ports"))
    need("ruleset-ports-v1");
  if (content_.contains("learned_ip"))
    need("ruleset-learned-ip-v1");
}
RulesetAction
RulesetEvaluator::decide(const RulesetDestination &d) const noexcept {
  try {
    if (d.preset != "ru-direct" && d.preset != "blocked-only")
      return RulesetAction::Vpn;
    if (d.dnsFailed)
      return RulesetAction::Vpn;
    if (content_.contains("learned_ip")) {
      const auto &ld = content_["learned_ip"];
      if (d.now < rulesetTimestamp(ld["exported_at"]) ||
          d.now >= rulesetTimestamp(ld["expires_at"]))
        return RulesetAction::Vpn;
    }
    if (content_.contains("via_vpn_ports")) {
      if (!d.protocol || (*d.protocol != "tcp" && *d.protocol != "udp") ||
          !d.destinationPort || *d.destinationPort < 1 ||
          *d.destinationPort > 65535)
        return RulesetAction::Vpn;
      for (const auto &r : content_["via_vpn_ports"])
        if (r["proto"] == *d.protocol && r["port"] == *d.destinationPort)
          return RulesetAction::Vpn;
    }
    std::optional<std::string> name;
    if (d.domain)
      name = normalizeRulesetDomain(*d.domain);
    std::optional<Ip> ip;
    if (d.destinationIp) {
      ip = address(*d.destinationIp);
      if (!ip)
        return RulesetAction::Vpn;
    }
    if (ip && ip->width == 128) {
      bool mapped = true;
      for (unsigned i = 0; i < 10; ++i)
        mapped &= ip->bytes[i] == 0;
      mapped &= ip->bytes[10] == 255 && ip->bytes[11] == 255;
      if (mapped) {
        Ip v4;
        v4.width = 32;
        std::copy(ip->bytes.begin() + 12, ip->bytes.end(), v4.bytes.begin());
        ip = v4;
      }
    }
    auto matches = [&](const J &r) {
      auto t = r["match_type"].get<std::string>(),
           v = r["value"].get<std::string>();
      return (t == "domain_exact" && name && *name == v) ||
             (t == "domain_suffix" && name &&
              (*name == v || name->ends_with("." + v))) ||
             ((t == "cidr" || t == "learned_ip") && ip &&
              contains(network(v), *ip));
    };
    if (content_.contains("learned_ip"))
      for (const auto &r : content_["learned_ip"]["records"])
        if (matches(r))
          return RulesetAction::Vpn;
    for (auto c : {"never_direct", "blocked_via_vpn"})
      for (const auto &r : content_["categories"][c])
        if (matches(r))
          return RulesetAction::Vpn;
    return RulesetAction::Direct;
  } catch (...) {
    return RulesetAction::Vpn;
  }
}
} // namespace devour::client
