#include "client/ClientEncoding.h"

#include <openssl/evp.h>

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace devour::client {

std::string base64UrlEncode(const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() >
        static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        throw std::invalid_argument("base64url input is too large");
    }
    if (bytes.empty()) {
        return {};
    }

    std::string encoded(((bytes.size() + 2U) / 3U) * 4U, '\0');
    const int size = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(encoded.data()),
        bytes.data(),
        static_cast<int>(bytes.size()));
    if (size < 0 || static_cast<std::size_t>(size) != encoded.size()) {
        throw std::runtime_error("base64url encoding failed");
    }
    std::ranges::replace(encoded, '+', '-');
    std::ranges::replace(encoded, '/', '_');
    while (!encoded.empty() && encoded.back() == '=') {
        encoded.pop_back();
    }
    return encoded;
}

} // namespace devour::client
