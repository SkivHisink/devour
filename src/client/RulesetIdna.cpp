#include "client/RulesetIdnaData.h"
#include "client/RulesetIdnaTables.h"
#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace devour::client::ruleset_detail {
namespace {
std::uint64_t adapt(std::uint64_t delta, std::uint64_t count, bool first) {
  delta = first ? delta / 700 : delta / 2;
  delta += delta / count;
  std::uint64_t k = 0;
  while (delta > 455) {
    delta /= 35;
    k += 36;
  }
  return k + 36 * delta / (delta + 38);
}
unsigned digit(char c) {
  return c >= 'a' && c <= 'z'   ? static_cast<unsigned>(c - 'a')
         : c >= '0' && c <= '9' ? static_cast<unsigned>(c - '0' + 26)
                                : 36;
}
char encodedDigit(std::uint64_t d) {
  return d < 26 ? static_cast<char>('a' + d) : static_cast<char>('0' + d - 26);
}
bool decode(std::string_view input, std::vector<std::uint32_t> &out) {
  auto delimiter = input.rfind('-');
  std::size_t at = 0;
  if (delimiter != input.npos) {
    for (char c : input.substr(0, delimiter)) {
      if (static_cast<unsigned char>(c) >= 128)
        return false;
      out.push_back(static_cast<std::uint32_t>(c));
    }
    at = delimiter + 1;
  }
  std::uint64_t n = 128, i = 0, bias = 72;
  while (at < input.size()) {
    auto old = i;
    std::uint64_t w = 1;
    for (std::uint64_t k = 36;; k += 36) {
      if (at >= input.size())
        return false;
      auto d = digit(input[at++]);
      if (d == 36 || w > 0xffffffffULL / 36 ||
          i > 0xffffffffULL - static_cast<std::uint64_t>(d) * w)
        return false;
      i += d * w;
      auto t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (d < t)
        break;
      w *= 36 - t;
    }
    auto count = out.size() + 1;
    bias = adapt(i - old, count, old == 0);
    n += i / count;
    i %= count;
    if (n > 0x10ffff)
      return false;
    out.insert(out.begin() + static_cast<std::ptrdiff_t>(i),
               static_cast<std::uint32_t>(n));
    ++i;
  }
  return !out.empty();
}
std::string encode(const std::vector<std::uint32_t> &points) {
  std::string out;
  for (auto c : points)
    if (c < 128)
      out += static_cast<char>(c);
  auto basic = out.size(), handled = basic;
  if (basic > 0)
    out += '-';
  std::uint64_t n = 128, delta = 0, bias = 72;
  while (handled < points.size()) {
    std::uint64_t m = 0x10ffff;
    for (auto c : points)
      if (c >= n)
        m = std::min(m, static_cast<std::uint64_t>(c));
    delta += (m - n) * (handled + 1);
    n = m;
    for (auto c : points) {
      if (c < n)
        ++delta;
      if (c == n) {
        auto q = delta;
        for (std::uint64_t k = 36;; k += 36) {
          auto t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
          if (q < t)
            break;
          out += encodedDigit(t + (q - t) % (36 - t));
          q = (q - t) / (36 - t);
        }
        out += encodedDigit(q);
        bias = adapt(delta, handled + 1, handled == basic);
        delta = 0;
        ++handled;
      }
    }
    ++delta;
    ++n;
  }
  return out;
}
template <class R> bool member(const R &ranges, std::uint32_t c) {
  auto it = std::upper_bound(
      ranges.begin(), ranges.end(), c,
      [](std::uint32_t v, const auto &row) { return v < row[0]; });
  if (it == ranges.begin())
    return false;
  --it;
  return c <= (*it)[1];
}
unsigned combiningClass(std::uint32_t c) {
  auto it = std::lower_bound(
      idnaCombining.begin(), idnaCombining.end(), c,
      [](const auto &row, std::uint32_t v) { return row[0] < v; });
  return it != idnaCombining.end() && (*it)[0] == c ? (*it)[1] : 0;
}
bool composition(std::uint32_t a, std::uint32_t b) {
  if (a >= 0x1100 && a <= 0x1112 && b >= 0x1161 && b <= 0x1175)
    return true;
  if (a >= 0xac00 && a <= 0xd7a3 && (a - 0xac00) % 28 == 0 && b >= 0x11a8 &&
      b <= 0x11c2)
    return true;
  std::array<std::uint32_t, 2> pair{a, b};
  return std::binary_search(idnaComposition.begin(), idnaComposition.end(),
                            pair);
}
} // namespace
bool validAlabel(std::string_view label) {
  if (!label.starts_with("xn--"))
    return false;
  std::vector<std::uint32_t> points;
  if (!decode(label.substr(4), points) || encode(points) != label.substr(4) ||
      std::none_of(points.begin(), points.end(),
                   [](auto c) { return c >= 128; }))
    return false;
  bool randal = false, l = false;
  std::uint32_t starter = 0;
  unsigned previousClass = 0;
  for (auto c : points) {
    if (member(idnaReject, c))
      return false;
    randal |= member(idnaRandAL, c);
    l |= member(idnaL, c);
    auto cc = combiningClass(c);
    if (cc != 0 && previousClass > cc)
      return false;
    if (starter != 0 && (previousClass == 0 || previousClass < cc) &&
        composition(starter, c))
      return false;
    if (cc == 0)
      starter = c;
    previousClass = cc;
  }
  return !randal || (!l && member(idnaRandAL, points.front()) &&
                     member(idnaRandAL, points.back()));
}
} // namespace devour::client::ruleset_detail
