#include "MarkdownRenderer.h"

int xaline::MarkdownRenderer::enterBlock(MD_BLOCKTYPE type, void *detail) {
    switch (type) {
    default: break;
    case MD_BLOCKTYPE::MD_BLOCK_DOC: break;
    case MD_BLOCKTYPE::MD_BLOCK_QUOTE: mHtml += "<blockquote>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_UL: mHtml += "<ul>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_OL: mHtml += "<ol>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_LI: mHtml += "<li>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_HR: mHtml += "<hr>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_H:
        switch (static_cast<MD_BLOCK_H_DETAIL *>(detail)->level) {
        default:
        case 1: mHtml += "<h1>"; break;
        case 2: mHtml += "<h2>"; break;
        case 3: mHtml += "<h3>"; break;
        case 4: mHtml += "<h4>"; break;
        case 5: mHtml += "<h5>"; break;
        case 6: mHtml += "<h6>"; break;
        }
        break;
    case MD_BLOCKTYPE::MD_BLOCK_CODE: mHtml += "<pre><code>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_HTML: mInRawHtml = true; break;
    case MD_BLOCKTYPE::MD_BLOCK_P: mHtml += "<p>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TABLE: mHtml += "<table>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_THEAD: mHtml += "<thead>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TBODY: mHtml += "<tbody>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TR: mHtml += "<tr>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TH: mHtml += "<th>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TD: mHtml += "<td>"; break;
    }
    return 0;
}

int xaline::MarkdownRenderer::leaveBlock(MD_BLOCKTYPE type, void *detail) {
    switch (type) {
    default: break;
    case MD_BLOCKTYPE::MD_BLOCK_DOC: break;
    case MD_BLOCKTYPE::MD_BLOCK_QUOTE: mHtml += "</blockquote>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_UL: mHtml += "</ul>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_OL: mHtml += "</ol>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_LI: mHtml += "</li>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_HR: break;
    case MD_BLOCKTYPE::MD_BLOCK_H:
        switch (static_cast<MD_BLOCK_H_DETAIL *>(detail)->level) {
        default:
        case 1: mHtml += "</h1>"; break;
        case 2: mHtml += "</h2>"; break;
        case 3: mHtml += "</h3>"; break;
        case 4: mHtml += "</h4>"; break;
        case 5: mHtml += "</h5>"; break;
        case 6: mHtml += "</h6>"; break;
        }
        break;
    case MD_BLOCKTYPE::MD_BLOCK_CODE: mHtml += "</code></pre>"; break; // TODO: lang, info
    case MD_BLOCKTYPE::MD_BLOCK_HTML: mInRawHtml = false; break;
    case MD_BLOCKTYPE::MD_BLOCK_P: mHtml += "</p>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TABLE: mHtml += "</table>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_THEAD: mHtml += "</thead>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TBODY: mHtml += "</tbody>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TR: mHtml += "</tr>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TH: mHtml += "</th>"; break;
    case MD_BLOCKTYPE::MD_BLOCK_TD: mHtml += "</td>"; break;
    }
    return 0;
}

int xaline::MarkdownRenderer::enterSpan(MD_SPANTYPE type, void *detail) {
    switch (type) {
    default: break;
    case MD_SPAN_EM: mHtml += "<em>"; break;
    case MD_SPAN_STRONG: mHtml += "<strong>"; break;
    case MD_SPAN_A: {
        auto            *aDetail = static_cast<MD_SPAN_A_DETAIL *>(detail);
        std::string_view url(aDetail->href.text, aDetail->href.size);
        if (isSafeUrl(aDetail->href)) {
            mHtml += "<a href=\"";
            appendEscapedText({aDetail->href.text, aDetail->href.size});
            mHtml += "\" target=\"_blank\" rel=\"nofollow noopener noreferrer\">";
        } else {
            // 如果是恶意协议，将其废除，指向 #
            mHtml += "<a href=\"#\" class=\"unsafe-link\">";
        }
        break;
    }
    case MD_SPAN_IMG: {
        auto            *imgDetail = static_cast<MD_SPAN_IMG_DETAIL *>(detail);
        std::string_view src(imgDetail->src.text, imgDetail->src.size);

        if (isSafeUrl(imgDetail->src)) {
            mHtml += "<img src=\"";
            appendEscapedText({imgDetail->src.text, imgDetail->src.size});
            mHtml += "\" loading=\"lazy\" alt=\"";
        } else {
            // 恶意图片
            mHtml += "<img src=\"\" loading=\"lazy\" alt=\"";
        }
        // alt 文本会在后续的 text 回调中填充
        break;
    }
    case MD_SPAN_CODE: mHtml += "<code>"; break;
    case MD_SPAN_DEL: mHtml += "<del>"; break;
    case MD_SPAN_LATEXMATH: mHtml += "<code>$"; break;          // TODO
    case MD_SPAN_LATEXMATH_DISPLAY: mHtml += "<code>$$"; break; // TODO
    case MD_SPAN_WIKILINK: mHtml += "<code>"; break;            // TODO
    case MD_SPAN_U: break;                                      // TODO
    }
    return 0;
}

int xaline::MarkdownRenderer::leaveSpan(MD_SPANTYPE type, [[maybe_unused]] void *detail) {
    switch (type) {
    default: break;
    case MD_SPAN_EM: mHtml += "</em>"; break;
    case MD_SPAN_STRONG: mHtml += "</strong>"; break;
    case MD_SPAN_A: mHtml += "</a>"; break;
    case MD_SPAN_IMG: mHtml += "\" />"; break;
    case MD_SPAN_CODE: mHtml += "</code>"; break;
    case MD_SPAN_DEL: mHtml += "</del>"; break;
    case MD_SPAN_LATEXMATH: mHtml += "$</code>"; break;          // TODO
    case MD_SPAN_LATEXMATH_DISPLAY: mHtml += "$$</code>"; break; // TODO
    case MD_SPAN_WIKILINK: mHtml += "</code>"; break;            // TODO
    case MD_SPAN_U: break;                                       // TODO
    }
    return 0;
}

int xaline::MarkdownRenderer::text(MD_TEXTTYPE type, std::string_view text) {
    if (type == MD_TEXTTYPE::MD_TEXT_BR || type == MD_TEXTTYPE::MD_TEXT_SOFTBR) {
        mHtml += "<br>";
    } else {
        appendEscapedText(text);
    }
    return 0;
}