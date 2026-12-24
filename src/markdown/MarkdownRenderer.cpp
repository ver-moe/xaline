#include "markdown/MarkdownRenderer.h"

#include <algorithm>
#include <cctype>
#include <unordered_map>

#include <md4c.h>

#include "util/StringUtil.h"

namespace xaline {

namespace {

const std::unordered_map<std::string_view, std::string_view>& getEmojiMap() {
    static const std::unordered_map<std::string_view, std::string_view> kEmoji = {
        {"smile", "😄"}, {"grinning", "😀"}, {"joy", "😂"}, {"rofl", "🤣"}, {"wink", "😉"},
        {"blush", "😊"}, {"heart_eyes", "😍"}, {"kissing_heart", "😘"}, {"thinking", "🤔"},
        {"sunglasses", "😎"}, {"cry", "😢"}, {"sob", "😭"}, {"angry", "😠"}, {"rage", "😡"},
        {"scream", "😱"}, {"sweat_smile", "😅"}, {"flushed", "😳"}, {"sleeping", "😴"},
        {"wave", "👋"}, {"ok_hand", "👌"}, {"+1", "👍"}, {"thumbsup", "👍"}, {"-1", "👎"},
        {"thumbsdown", "👎"}, {"clap", "👏"}, {"pray", "🙏"}, {"muscle", "💪"}, {"fire", "🔥"},
        {"sparkles", "✨"}, {"star", "⭐"}, {"heart", "❤️"}, {"broken_heart", "💔"},
        {"100", "💯"}, {"tada", "🎉"}, {"rocket", "🚀"}, {"eyes", "👀"}, {"check", "✅"},
        {"white_check_mark", "✅"}, {"x", "❌"}, {"warning", "⚠️"}, {"bulb", "💡"},
        {"bug", "🐛"}, {"memo", "📝"}, {"book", "📖"}, {"coffee", "☕"}, {"beer", "🍺"},
        {"dog", "🐶"}, {"cat", "🐱"}, {"poop", "💩"}, {"ghost", "👻"}, {"skull", "💀"},
        {"alien", "👽"}, {"robot", "🤖"}, {"crown", "👑"}, {"gem", "💎"}, {"gift", "🎁"},
    };
    return kEmoji;
}

void appendHtmlEscaped(std::string& out, std::string_view s) {
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (static_cast<unsigned char>(s[i]) == 0xEE && i + 2 < s.size() &&
            static_cast<unsigned char>(s[i + 1]) == 0x80 &&
            static_cast<unsigned char>(s[i + 2]) == 0x82) {
            out.push_back('~');
            i += 2;
            continue;
        }
        switch (s[i]) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out.push_back(s[i]); break;
        }
    }
}

void appendAttrSafe(std::string& out, const MD_ATTRIBUTE& attr) {
    if (!attr.text || attr.size == 0) return;
    appendHtmlEscaped(out, std::string_view(attr.text, attr.size));
}

constexpr std::string_view kSubOpen = "\xEE\x80\x80";      // U+E000
constexpr std::string_view kSubClose = "\xEE\x80\x81";     // U+E001
constexpr std::string_view kLiteralTilde = "\xEE\x80\x82"; // U+E002

// Preserve single ~sub~ before md4c parses ~ as GFM strikethrough, while leaving ~~del~~,
// fenced code blocks (``` / ~~~), inline code, and URLs (http(s)://.../~a/~b) untouched.
std::string protectSubscriptTokens(std::string_view md) {
    if (md.find('~') == std::string_view::npos) return {};
    std::string out;
    out.reserve(md.size() + 16);
    const std::size_t n = md.size();
    bool inInlineCode = false;
    std::size_t codeTickLen = 0;
    bool inTildeFence = false;
    std::size_t tildeFenceLen = 0;
    bool atLineStart = true;

    for (std::size_t i = 0; i < n; ) {
        if (atLineStart && !inInlineCode) {
            std::size_t sp = i;
            while (sp < n && sp - i < 3 && md[sp] == ' ') ++sp;
            if (sp + 2 < n && md[sp] == '~' && md[sp + 1] == '~' && md[sp + 2] == '~') {
                std::size_t j = sp;
                while (j < n && md[j] == '~') ++j;
                std::size_t len = j - sp;
                if (!inTildeFence) {
                    inTildeFence = true;
                    tildeFenceLen = len;
                } else if (len >= tildeFenceLen) {
                    inTildeFence = false;
                    tildeFenceLen = 0;
                }
                std::size_t eol = md.find('\n', j);
                std::size_t endLine = (eol == std::string_view::npos) ? n : (eol + 1);
                out.append(md.substr(i, endLine - i));
                i = endLine;
                atLineStart = true;
                continue;
            }
        }
        if (inTildeFence) {
            char c = md[i++];
            out.push_back(c);
            atLineStart = (c == '\n');
            continue;
        }
        if (md[i] == '`') {
            std::size_t j = i;
            while (j < n && md[j] == '`') ++j;
            std::size_t len = j - i;
            if (!inInlineCode) {
                inInlineCode = true;
                codeTickLen = len;
            } else if (len == codeTickLen) {
                inInlineCode = false;
                codeTickLen = 0;
            }
            out.append(md.substr(i, len));
            i = j;
            atLineStart = false;
            continue;
        }
        if (!inInlineCode && (md.substr(i).starts_with("http://") || md.substr(i).starts_with("https://"))) {
            // Protect '~' inside URLs so neither md4c strikethrough nor subscript mangles ~user/~page
            std::size_t j = i;
            while (j < n && !std::isspace(static_cast<unsigned char>(md[j])) &&
                   md[j] != ')' && md[j] != '>' && md[j] != '"' && md[j] != '\'') {
                if (md[j] == '~') out.append(kLiteralTilde);
                else out.push_back(md[j]);
                ++j;
            }
            i = j;
            atLineStart = false;
            continue;
        }
        if (!inInlineCode && md[i] == '~') {
            if (i + 1 < n && md[i + 1] == '~') {
                // Leave ~~ or ~~~ (strikethrough / fenced code) untouched
                while (i < n && md[i] == '~') out.push_back(md[i++]);
                atLineStart = false;
                continue;
            }
            // Do not match ~ preceded by '/' (relative URLs like /~user/~page)
            bool precededBySlash = (i > 0 && md[i - 1] == '/');
            // Single '~': check if closed by another single '~' with no space/newline
            if (!precededBySlash && i + 2 < n && !std::isspace(static_cast<unsigned char>(md[i + 1]))) {
                std::size_t end = i + 1;
                while (end < n && md[end] != '~' && !std::isspace(static_cast<unsigned char>(md[end]))) {
                    ++end;
                }
                if (end < n && md[end] == '~' && (end + 1 >= n || md[end + 1] != '~') && end > i + 1) {
                    out.append(kSubOpen);
                    out.append(md.substr(i + 1, end - (i + 1)));
                    out.append(kSubClose);
                    i = end + 1;
                    atLineStart = false;
                    continue;
                }
            }
        }
        char c = md[i++];
        out.push_back(c);
        atLineStart = (c == '\n');
    }
    return out;
}

// Render inline Waline extensions (!!spoiler!!, ~sub~, ^sup^, :emoji:) on plain text nodes
void appendTextWithInlineExtensions(std::string& out, std::string_view text, const MarkdownOptions& opts) {
    const std::size_t n = text.size();
    std::size_t i = 0;

    while (i < n) {
        // Protected subscript marker from pre-pass
        if (opts.enableSub && text.substr(i).starts_with(kSubOpen)) {
            auto end = text.find(kSubClose, i + kSubOpen.size());
            if (end != std::string_view::npos) {
                out += "<sub>";
                appendHtmlEscaped(out, text.substr(i + kSubOpen.size(), end - (i + kSubOpen.size())));
                out += "</sub>";
                i = end + kSubClose.size();
                continue;
            }
        }
        // !!spoiler!!
        if (opts.enableSpoiler && i + 4 < n && text[i] == '!' && text[i + 1] == '!') {
            auto end = text.find("!!", i + 2);
            if (end != std::string_view::npos && end > i + 2) {
                out += "<span class=\"wl-spoiler\" tabindex=\"0\">";
                appendHtmlEscaped(out, text.substr(i + 2, end - (i + 2)));
                out += "</span>";
                i = end + 2;
                continue;
            }
        }

        // ^sup^
        if (opts.enableSup && text[i] == '^' && i + 2 < n && !std::isspace(static_cast<unsigned char>(text[i + 1]))) {
            auto end = text.find('^', i + 1);
            if (end != std::string_view::npos && end > i + 1) {
                std::string_view inner = text.substr(i + 1, end - (i + 1));
                if (inner.find(' ') == std::string_view::npos && inner.find('\n') == std::string_view::npos) {
                    out += "<sup>";
                    appendHtmlEscaped(out, inner);
                    out += "</sup>";
                    i = end + 1;
                    continue;
                }
            }
        }

        // Skip URLs verbatim so ~user/~page is not turned into <sub>
        if (text.substr(i).starts_with("http://") || text.substr(i).starts_with("https://")) {
            std::size_t j = i;
            while (j < n && !std::isspace(static_cast<unsigned char>(text[j])) &&
                   text[j] != ')' && text[j] != '>' && text[j] != '"' && text[j] != '\'') {
                ++j;
            }
            appendHtmlEscaped(out, text.substr(i, j - i));
            i = j;
            continue;
        }

        // ~sub~ (single tilde; ~~del~~ is already parsed by md4c as MD_SPAN_DEL)
        if (opts.enableSub && text[i] == '~' && (i == 0 || text[i - 1] != '/') &&
            (i + 1 < n && text[i + 1] != '~') &&
            !std::isspace(static_cast<unsigned char>(text[i + 1]))) {
            auto end = text.find('~', i + 1);
            if (end != std::string_view::npos && end > i + 1) {
                std::string_view inner = text.substr(i + 1, end - (i + 1));
                if (inner.find(' ') == std::string_view::npos && inner.find('\n') == std::string_view::npos) {
                    out += "<sub>";
                    appendHtmlEscaped(out, inner);
                    out += "</sub>";
                    i = end + 1;
                    continue;
                }
            }
        }

        // :emoji:
        if (opts.enableEmoji && text[i] == ':') {
            std::size_t end = i + 1;
            while (end < n && end - i <= 32) {
                char c = text[end];
                if (c == ':') break;
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-')) {
                    end = n;
                    break;
                }
                ++end;
            }
            if (end < n && text[end] == ':' && end > i + 1) {
                auto key = text.substr(i + 1, end - (i + 1));
                const auto& emap = getEmojiMap();
                if (auto it = emap.find(key); it != emap.end()) {
                    out.append(it->second);
                    i = end + 1;
                    continue;
                }
            }
        }

        // Restore protected literal '~' from URLs
        if (text.substr(i).starts_with(kLiteralTilde)) {
            out.push_back('~');
            i += kLiteralTilde.size();
            continue;
        }

        // Normal char (HTML escaped)
        char c = text[i++];
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out.push_back(c); break;
        }
    }
}

bool isSafeImageUrl(std::string_view url) noexcept {
    auto trimmed = util::trimView(url);
    if (trimmed.empty()) return false;
    for (unsigned char c : trimmed) {
        if (c <= 0x20 || c == 0x7F || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\') {
            return false;
        }
    }
    if (trimmed.starts_with("//")) {
        // Protocol-relative CDN URLs used by official @waline/emojis packs (e.g. //unpkg.com/...)
        if (trimmed.size() < 4) return false;
        if (!std::isalnum(static_cast<unsigned char>(trimmed[2]))) return false;
        auto slash = trimmed.find('/', 2);
        std::string_view authority =
            (slash == std::string_view::npos) ? trimmed.substr(2) : trimmed.substr(2, slash - 2);
        if (authority.empty() || authority.find('@') != std::string_view::npos) return false;
        return true;
    }
    if (trimmed.front() == '/') return true;
    auto colon = trimmed.find(':');
    if (colon == std::string_view::npos) return false;
    std::string_view scheme = trimmed.substr(0, colon);
    return util::iequals(scheme, "http") || util::iequals(scheme, "https");
}

bool trySanitizeEmojiImgTag(std::string_view raw, std::string& out) {
    auto sv = util::trimView(raw);
    if (sv.size() < 6 || sv.front() != '<' || sv.back() != '>') return false;
    if (sv.find('<', 1) != std::string_view::npos || sv.find('>', 1) != sv.size() - 1) return false;
    if (!util::iequals(sv.substr(1, 3), "img")) return false;
    if (!std::isspace(static_cast<unsigned char>(sv[4]))) return false;

    std::size_t end = sv.size() - 1;
    if (end > 4 && sv[end - 1] == '/') --end;

    std::size_t pos = 5;
    std::string srcVal;
    std::string altVal;
    std::string titleVal;
    bool hasEmojiClass = false;

    while (pos < end) {
        while (pos < end && std::isspace(static_cast<unsigned char>(sv[pos]))) ++pos;
        if (pos >= end) break;

        std::size_t nameStart = pos;
        while (pos < end && (std::isalnum(static_cast<unsigned char>(sv[pos])) || sv[pos] == '-' || sv[pos] == '_')) {
            ++pos;
        }
        if (pos == nameStart) return false;
        std::string_view attrName = sv.substr(nameStart, pos - nameStart);

        while (pos < end && std::isspace(static_cast<unsigned char>(sv[pos]))) ++pos;
        std::string_view attrVal;
        if (pos < end && sv[pos] == '=') {
            ++pos;
            while (pos < end && std::isspace(static_cast<unsigned char>(sv[pos]))) ++pos;
            if (pos >= end) return false;
            if (sv[pos] == '"' || sv[pos] == '\'') {
                char quote = sv[pos++];
                std::size_t valStart = pos;
                std::size_t closeQ = sv.find(quote, pos);
                if (closeQ == std::string_view::npos || closeQ >= end) return false;
                attrVal = sv.substr(valStart, closeQ - valStart);
                pos = closeQ + 1;
            } else {
                std::size_t valStart = pos;
                while (pos < end && !std::isspace(static_cast<unsigned char>(sv[pos]))) ++pos;
                attrVal = sv.substr(valStart, pos - valStart);
            }
        }

        // Strict allowlist: reject event handlers (onerror/onload/etc.), style, srcset, etc.
        if (util::iequals(attrName, "src")) {
            srcVal.assign(attrVal);
        } else if (util::iequals(attrName, "alt")) {
            altVal.assign(attrVal);
        } else if (util::iequals(attrName, "title")) {
            titleVal.assign(attrVal);
        } else if (util::iequals(attrName, "class")) {
            std::size_t cp = 0;
            while (cp < attrVal.size()) {
                while (cp < attrVal.size() && std::isspace(static_cast<unsigned char>(attrVal[cp]))) ++cp;
                std::size_t cs = cp;
                while (cp < attrVal.size() && !std::isspace(static_cast<unsigned char>(attrVal[cp]))) ++cp;
                std::string_view tok = attrVal.substr(cs, cp - cs);
                if (tok == "wl-emoji" || tok == "vemoji") hasEmojiClass = true;
            }
        } else if (util::iequals(attrName, "loading") || util::iequals(attrName, "referrerpolicy") ||
                   util::iequals(attrName, "width") || util::iequals(attrName, "height")) {
            // Benign attribute allowed on input; omitted in canonical sanitized output
        } else {
            return false;
        }
    }

    if (!hasEmojiClass || !isSafeImageUrl(srcVal)) return false;

    out += "<img class=\"wl-emoji\" src=\"";
    appendHtmlEscaped(out, util::trimView(srcVal));
    out += "\" alt=\"";
    appendHtmlEscaped(out, altVal);
    if (!titleVal.empty()) {
        out += "\" title=\"";
        appendHtmlEscaped(out, titleVal);
    }
    out += "\" loading=\"lazy\">";
    return true;
}

struct RenderState {
    const MarkdownOptions& opts;
    std::string html;
    int imgDepth = 0;
    int codeDepth = 0;
    int mathDepth = 0;
    std::vector<bool> safeLinkStack;

    static int onEnterBlock(MD_BLOCKTYPE type, void* detail, void* userdata) {
        auto* self = static_cast<RenderState*>(userdata);
        auto& out = self->html;
        switch (type) {
        case MD_BLOCK_DOC: break;
        case MD_BLOCK_QUOTE: out += "<blockquote>"; break;
        case MD_BLOCK_UL: out += "<ul>"; break;
        case MD_BLOCK_OL: {
            auto* d = static_cast<MD_BLOCK_OL_DETAIL*>(detail);
            if (d && d->start != 1) {
                out += "<ol start=\"" + std::to_string(d->start) + "\">";
            } else {
                out += "<ol>";
            }
            break;
        }
        case MD_BLOCK_LI: {
            auto* d = static_cast<MD_BLOCK_LI_DETAIL*>(detail);
            if (d && d->is_task) {
                out += "<li class=\"task-list-item\"><input type=\"checkbox\" disabled";
                if (d->task_mark == 'x' || d->task_mark == 'X') out += " checked";
                out += "> ";
            } else {
                out += "<li>";
            }
            break;
        }
        case MD_BLOCK_HR: out += "<hr>"; break;
        case MD_BLOCK_H: {
            auto* d = static_cast<MD_BLOCK_H_DETAIL*>(detail);
            unsigned lvl = (d && d->level >= 1 && d->level <= 6) ? d->level : 1;
            out += "<h";
            out.push_back(static_cast<char>('0' + lvl));
            out += ">";
            break;
        }
        case MD_BLOCK_CODE: {
            ++self->codeDepth;
            auto* d = static_cast<MD_BLOCK_CODE_DETAIL*>(detail);
            out += "<pre><code";
            if (d && d->lang.text && d->lang.size > 0) {
                std::string_view lang(d->lang.text, d->lang.size);
                // Restrict class name to safe identifier characters
                std::string safeLang;
                for (char c : lang) {
                    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '+' || c == '#') {
                        safeLang.push_back(c);
                    }
                }
                if (!safeLang.empty()) {
                    out += " class=\"language-";
                    out += safeLang;
                    out += "\"";
                }
            }
            out += ">";
            break;
        }
        case MD_BLOCK_HTML:
            // Raw HTML blocks are escaped as text in onText to strictly prevent XSS
            break;
        case MD_BLOCK_P: out += "<p>"; break;
        case MD_BLOCK_TABLE: out += "<table>"; break;
        case MD_BLOCK_THEAD: out += "<thead>"; break;
        case MD_BLOCK_TBODY: out += "<tbody>"; break;
        case MD_BLOCK_TR: out += "<tr>"; break;
        case MD_BLOCK_TH:
        case MD_BLOCK_TD: {
            auto* d = static_cast<MD_BLOCK_TD_DETAIL*>(detail);
            out += (type == MD_BLOCK_TH) ? "<th" : "<td";
            if (d) {
                if (d->align == MD_ALIGN_LEFT) out += " align=\"left\"";
                else if (d->align == MD_ALIGN_CENTER) out += " align=\"center\"";
                else if (d->align == MD_ALIGN_RIGHT) out += " align=\"right\"";
            }
            out += ">";
            break;
        }
        }
        return 0;
    }

    static int onLeaveBlock(MD_BLOCKTYPE type, void* detail, void* userdata) {
        auto* self = static_cast<RenderState*>(userdata);
        auto& out = self->html;
        switch (type) {
        case MD_BLOCK_DOC: break;
        case MD_BLOCK_QUOTE: out += "</blockquote>\n"; break;
        case MD_BLOCK_UL: out += "</ul>\n"; break;
        case MD_BLOCK_OL: out += "</ol>\n"; break;
        case MD_BLOCK_LI: out += "</li>\n"; break;
        case MD_BLOCK_HR: break;
        case MD_BLOCK_H: {
            auto* d = static_cast<MD_BLOCK_H_DETAIL*>(detail);
            unsigned lvl = (d && d->level >= 1 && d->level <= 6) ? d->level : 1;
            out += "</h";
            out.push_back(static_cast<char>('0' + lvl));
            out += ">\n";
            break;
        }
        case MD_BLOCK_CODE:
            if (self->codeDepth > 0) --self->codeDepth;
            out += "</code></pre>\n";
            break;
        case MD_BLOCK_HTML: break;
        case MD_BLOCK_P: out += "</p>\n"; break;
        case MD_BLOCK_TABLE: out += "</table>\n"; break;
        case MD_BLOCK_THEAD: out += "</thead>\n"; break;
        case MD_BLOCK_TBODY: out += "</tbody>\n"; break;
        case MD_BLOCK_TR: out += "</tr>\n"; break;
        case MD_BLOCK_TH: out += "</th>"; break;
        case MD_BLOCK_TD: out += "</td>"; break;
        }
        return 0;
    }

    static int onEnterSpan(MD_SPANTYPE type, void* detail, void* userdata) {
        auto* self = static_cast<RenderState*>(userdata);
        auto& out = self->html;
        if (self->imgDepth > 0) {
            if (type == MD_SPAN_IMG) ++self->imgDepth;
            return 0;
        }
        switch (type) {
        case MD_SPAN_EM: out += "<em>"; break;
        case MD_SPAN_STRONG: out += "<strong>"; break;
        case MD_SPAN_DEL: out += "<del>"; break;
        case MD_SPAN_U: out += "<u>"; break;
        case MD_SPAN_CODE:
            ++self->codeDepth;
            out += "<code>";
            break;
        case MD_SPAN_A: {
            auto* d = static_cast<MD_SPAN_A_DETAIL*>(detail);
            std::string_view href = (d && d->href.text) ? std::string_view(d->href.text, d->href.size) : "";
            bool safe = MarkdownRenderer::isSafeUrl(href);
            self->safeLinkStack.push_back(safe);
            if (safe) {
                auto trimmedHref = util::trimView(href);
                out += "<a href=\"";
                appendHtmlEscaped(out, trimmedHref);
                out += "\"";
                if (d && d->title.text && d->title.size > 0) {
                    out += " title=\"";
                    appendAttrSafe(out, d->title);
                    out += "\"";
                }
                if (!trimmedHref.starts_with('#')) {
                    out += " target=\"_blank\" rel=\"ugc nofollow noreferrer noopener\"";
                }
                out += ">";
            } else {
                out += "<a>";
            }
            break;
        }
        case MD_SPAN_IMG: {
            ++self->imgDepth;
            auto* d = static_cast<MD_SPAN_IMG_DETAIL*>(detail);
            std::string_view src = (d && d->src.text) ? std::string_view(d->src.text, d->src.size) : "";
            out += "<img src=\"";
            if (isSafeImageUrl(src)) {
                appendHtmlEscaped(out, src);
            }
            out += "\" loading=\"lazy\"";
            if (d && d->title.text && d->title.size > 0) {
                out += " title=\"";
                appendAttrSafe(out, d->title);
                out += "\"";
            }
            out += " alt=\"";
            break;
        }
        case MD_SPAN_LATEXMATH:
            ++self->mathDepth;
            out += "<span class=\"wl-tex\">$";
            break;
        case MD_SPAN_LATEXMATH_DISPLAY:
            ++self->mathDepth;
            out += "<span class=\"wl-tex wl-tex-display\">$$";
            break;
        case MD_SPAN_WIKILINK:
            out += "<span>";
            break;
        }
        return 0;
    }

    static int onLeaveSpan(MD_SPANTYPE type, void*, void* userdata) {
        auto* self = static_cast<RenderState*>(userdata);
        auto& out = self->html;
        if (type == MD_SPAN_IMG) {
            if (self->imgDepth > 0) --self->imgDepth;
            if (self->imgDepth == 0) out += "\">";
            return 0;
        }
        if (self->imgDepth > 0) return 0;

        switch (type) {
        case MD_SPAN_EM: out += "</em>"; break;
        case MD_SPAN_STRONG: out += "</strong>"; break;
        case MD_SPAN_DEL: out += "</del>"; break;
        case MD_SPAN_U: out += "</u>"; break;
        case MD_SPAN_CODE:
            if (self->codeDepth > 0) --self->codeDepth;
            out += "</code>";
            break;
        case MD_SPAN_A:
            if (!self->safeLinkStack.empty()) self->safeLinkStack.pop_back();
            out += "</a>";
            break;
        case MD_SPAN_LATEXMATH:
            if (self->mathDepth > 0) --self->mathDepth;
            out += "$</span>";
            break;
        case MD_SPAN_LATEXMATH_DISPLAY:
            if (self->mathDepth > 0) --self->mathDepth;
            out += "$$</span>";
            break;
        case MD_SPAN_WIKILINK:
            out += "</span>";
            break;
        default: break;
        }
        return 0;
    }

    static int onText(MD_TEXTTYPE type, const MD_CHAR* text, MD_SIZE size, void* userdata) {
        auto* self = static_cast<RenderState*>(userdata);
        std::string_view sv(text, size);
        if (self->imgDepth > 0) {
            if (type != MD_TEXT_BR && type != MD_TEXT_SOFTBR) {
                appendHtmlEscaped(self->html, sv);
            }
            return 0;
        }

        switch (type) {
        case MD_TEXT_BR:
        case MD_TEXT_SOFTBR:
            // Waline enables markdown-it { breaks: true }, turning soft breaks into <br>
            self->html += "<br>\n";
            break;
        case MD_TEXT_CODE:
        case MD_TEXT_LATEXMATH:
            appendHtmlEscaped(self->html, sv);
            break;
        case MD_TEXT_HTML:
            // Allow only strictly sanitized Waline emoji <img> tags; escape all other raw HTML
            if (self->codeDepth == 0 && self->mathDepth == 0 &&
                trySanitizeEmojiImgTag(sv, self->html)) {
                break;
            }
            appendHtmlEscaped(self->html, sv);
            break;
        case MD_TEXT_ENTITY:
            // Pass safe named/numeric HTML entities through after escaping < >
            appendHtmlEscaped(self->html, sv);
            break;
        case MD_TEXT_NULLCHAR:
            self->html += "\xEF\xBF\xBD"; // U+FFFD
            break;
        default:
            if (self->codeDepth > 0 || self->mathDepth > 0) {
                appendHtmlEscaped(self->html, sv);
            } else {
                appendTextWithInlineExtensions(self->html, sv, self->opts);
            }
            break;
        }
        return 0;
    }
};

} // namespace

bool MarkdownRenderer::isSafeUrl(std::string_view url) noexcept {
    auto trimmed = util::trimView(url);
    if (trimmed.empty()) return false;
    // Block control characters / embedded whitespace tricks
    for (unsigned char c : trimmed) {
        if (c < 0x20 || c == 0x7F) return false;
    }
    // Allow fragment links (#123) and root-relative paths (/img/a.png), disallow protocol-relative (//evil)
    if (trimmed.front() == '#') return true;
    if (trimmed.front() == '/') return trimmed.size() == 1 || trimmed[1] != '/';

    // Check scheme case-insensitively
    auto colon = trimmed.find(':');
    if (colon == std::string_view::npos) return false;
    std::string_view scheme = trimmed.substr(0, colon);
    return util::iequals(scheme, "http") ||
           util::iequals(scheme, "https") ||
           util::iequals(scheme, "mailto");
}

std::string MarkdownRenderer::renderUncached(std::string_view markdown) const {
    if (markdown.empty()) return {};

    std::string preprocessed;
    std::string_view input = markdown;
    if (mOpts.enableSub) {
        preprocessed = protectSubscriptTokens(markdown);
        if (!preprocessed.empty()) input = preprocessed;
    }

    RenderState state{mOpts, {}, 0, 0, 0, {}};
    state.html.reserve(input.size() + 64);

    MD_PARSER parser{};
    parser.abi_version = 0;
    parser.flags = MD_FLAG_TABLES |
                   MD_FLAG_STRIKETHROUGH |
                   MD_FLAG_PERMISSIVEAUTOLINKS |
                   MD_FLAG_TASKLISTS |
                   MD_FLAG_LATEXMATHSPANS;
    parser.enter_block = &RenderState::onEnterBlock;
    parser.leave_block = &RenderState::onLeaveBlock;
    parser.enter_span = &RenderState::onEnterSpan;
    parser.leave_span = &RenderState::onLeaveSpan;
    parser.text = &RenderState::onText;

    md_parse(input.data(), static_cast<MD_SIZE>(input.size()), &parser, &state);
    return state.html;
}

std::string MarkdownRenderer::render(std::string_view markdown) const {
    if (markdown.empty()) return {};
    // Only cache reasonably sized comments to keep RAM strictly bounded
    if (mOpts.cacheCapacity == 0 || markdown.size() > 8192) {
        return renderUncached(markdown);
    }

    {
        std::shared_lock lock(mCacheMutex);
        if (auto it = mCacheMap.find(markdown); it != mCacheMap.end()) {
            return it->second;
        }
    }

    std::string rendered = renderUncached(markdown);
    {
        std::unique_lock lock(mCacheMutex);
        if (auto it = mCacheMap.find(markdown); it != mCacheMap.end()) {
            return it->second;
        }
        while (mCacheMap.size() >= mOpts.cacheCapacity && !mEvictQueue.empty()) {
            mCacheMap.erase(mEvictQueue.front());
            mEvictQueue.pop_front();
        }
        std::string key(markdown);
        mEvictQueue.push_back(key);
        mCacheMap.emplace(std::move(key), rendered);
    }
    return rendered;
}

} // namespace xaline
