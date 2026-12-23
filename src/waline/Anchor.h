#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "util/Json.h"

namespace xaline::waline {

// Validates and serializes a Waline v1 selection/image anchor object to canonical JSON.
// Returns std::nullopt if invalid.
std::optional<std::string> normalizeAndSerializeAnchor(yyjson_val* val);

// Parses and validates a stored JSON anchor string, adding the normalized object into `doc`.
// Returns nullptr if stored string is empty or malformed.
yyjson_mut_val* readNormalizedAnchor(std::string_view storedJson, json::WriteDoc& doc);

} // namespace xaline::waline
