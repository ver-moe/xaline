#pragma once

#include <string>
#include <string_view>

#include "config/Config.h"

namespace xaline::waline {

std::string resolveAvatar(
    const Config& cfg,
    std::string_view explicitAvatar,
    std::string_view mail,
    std::string_view nick
);

} // namespace xaline::waline
