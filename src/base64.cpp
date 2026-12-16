// Copyright (c) 2014-2026 Savoir-faire Linux Inc.
// SPDX-License-Identifier: MIT

#include "base64.h"
#include "utils.h"

#include <simdutf.h>

#include <vector>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>

namespace dht {

using namespace std::literals;

#if defined(_MSC_VER)
static std::string error_to_string(simdutf::error_code err) {
    switch (err) {
        case simdutf::SUCCESS: return "Success";
        case simdutf::HEADER_BITS: return "Header bits error";
        case simdutf::TOO_SHORT: return "Input too short";
        case simdutf::TOO_LONG: return "Input too long";
        case simdutf::OVERLONG: return "Overlong encoding";
        case simdutf::TOO_LARGE: return "Character too large";
        case simdutf::SURROGATE: return "Surrogate pair error";
        case simdutf::INVALID_BASE64_CHARACTER: return "Invalid base64 character";
        case simdutf::BASE64_INPUT_REMAINDER: return "Base64 input remainder";
        case simdutf::BASE64_EXTRA_BITS: return "Base64 extra bits";
        case simdutf::OUTPUT_BUFFER_TOO_SMALL: return "Output buffer too small";
        case simdutf::OTHER: return "Other error";
        default: return "Unknown error";
    }
}
#endif

std::string
base64_encode(const std::vector<unsigned char>& str)
{
    std::string buffer(simdutf::base64_length_from_binary(str.size()), '\0');
    simdutf::binary_to_base64((const char*) str.data(), str.size(), buffer.data());
    return buffer;
}

std::vector<unsigned char>
base64_decode(std::string_view str)
{
    std::vector<unsigned char> buffer(simdutf::maximal_binary_length_from_base64(str.data(), str.size()));
    simdutf::result r = simdutf::base64_to_binary(str.data(), str.size(), (char*) buffer.data());
    if (r.error) {
    #if defined(_MSC_VER)
        throw std::invalid_argument(concat("Invalid base64 input: "sv, error_to_string(r.error)));
    #else
        throw std::invalid_argument(concat("Invalid base64 input: "sv, simdutf::error_to_string(r.error)));
    #endif
    } else {
        buffer.resize(r.count);
    }
    return buffer;
}

std::vector<unsigned char>
base64_default_or_url_decode(std::string_view str)
{
    std::vector<unsigned char> buffer(simdutf::maximal_binary_length_from_base64(str.data(), str.size()));
    simdutf::result r = simdutf::base64_to_binary(str.data(),
    #if defined(_MSC_VER)
                                                   str.size(),
                                                   (char*) buffer.data(),
                                                   simdutf::base64_default);
    if (r.error == simdutf::INVALID_BASE64_CHARACTER) {
        r = simdutf::base64_to_binary(str.data(),
                                      str.size(),
                                      (char*) buffer.data(),
                                      simdutf::base64_url);
    }
    #else
                                                   str.size(),
                                                   (char*) buffer.data(),
                                                   simdutf::base64_options::base64_default_or_url);
    #endif
    if (r.error) {
        throw std::invalid_argument(concat("Invalid base64 input: "sv, error_to_string(r.error)));
    } else {
        buffer.resize(r.count);
    }
    return buffer;
}
} // namespace dht