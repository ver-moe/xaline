#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "config/Config.h"
#include "db/SqliteStore.h"
#include "markdown/MarkdownRenderer.h"
#include "waline/Security.h"

namespace xaline::waline {

std::string renderDemoHtml(const Config& cfg);

std::string renderDashboardHtml(
    const Config& cfg,
    const std::vector<OAuthServiceInfo>& oauthServices,
    std::string_view requestServerOrigin
);

std::string renderRssXml(
    const Config& cfg,
    db::SqliteStore& store,
    const MarkdownRenderer& md,
    std::string_view path,
    std::string_view email,
    std::string_view userId,
    int limit,
    std::string_view requestServerOrigin
);

} // namespace xaline::waline
