#pragma once

#include <string>
#include <string_view>
#include <unordered_map>

namespace xaline::util {

// Localizes Waline error keys and email templates across all 14 official Waline locales.
std::string localize(std::string_view key, std::string_view lang = "en-us");

std::string localizeAndRender(
    std::string_view key,
    std::string_view lang,
    const std::unordered_map<std::string, std::string>& vars,
    bool escapeHtml = false
);

} // namespace xaline::util
