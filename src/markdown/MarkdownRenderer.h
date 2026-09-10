#pragma once

#include <string>
#include "MarkdownASTVisitor.h"

namespace xaline {

    class MarkdownRenderer : public MarkdownASTVisitor<MarkdownRenderer> {
        bool        mInRawHtml = false;
        std::string mHtml;

    public:
        std::string render(std::string_view markdownText) {
            visit(markdownText);
            return std::move(mHtml);
        }

        int enterBlock(MD_BLOCKTYPE type, void *detail);
        int leaveBlock(MD_BLOCKTYPE type, void *detail);
        int enterSpan(MD_SPANTYPE type, void *detail);
        int leaveSpan(MD_SPANTYPE type, void *detail);
        int text(MD_TEXTTYPE type, std::string_view text);

        void appendEscapedText(std::string_view text) {
            for (char c : text) {
                switch (c) {
                case '&': mHtml += "&amp;"; break;
                case '<': mHtml += "&lt;"; break;
                case '>': mHtml += "&gt;"; break;
                case '"': mHtml += "&quot;"; break;
                default: mHtml += c; break;
                }
            }
        }

        static bool isSafeUrl(const MD_ATTRIBUTE &attr) {
            std::string_view url{attr.text, attr.size};
            // 只允许 http, https, mailto 开头，封杀 javascript: 和 data:
            return url.starts_with("http://") || url.starts_with("https://") || url.starts_with("mailto:");
        }
    };

} // namespace xaline