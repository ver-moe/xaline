#pragma once

#include <string_view>
#include "md4c.h"

namespace xaline {

    template <typename Derived>
    class MarkdownASTVisitor {
        MD_PARSER mParser = {
            0,
            MD_FLAG_COLLAPSEWHITESPACE | MD_FLAG_STRIKETHROUGH,
            &_enterBlock,
            &_leaveBlock,
            &_enterSpan,
            &_leaveSpan,
            &_text,
            nullptr,
            nullptr
        };

    public:
        int visit(std::string_view markdownText) {
            return md_parse(markdownText.data(), static_cast<MD_SIZE>(markdownText.size()), &mParser, this);
        }

        // int enterBlock(MD_BLOCKTYPE type, void *detail) { return 0; }
        // int leaveBlock(MD_BLOCKTYPE type, void *detail) { return 0; }
        // int enterSpan(MD_SPANTYPE type, void *detail) { return 0; }
        // int leaveSpan(MD_SPANTYPE type, void *detail) { return 0; }
        // int text(MD_TEXTTYPE type, std::string_view text) { return 0; }

    private:
        static Derived *derived(void *s) { return static_cast<Derived *>(s); }

        static int _enterBlock(MD_BLOCKTYPE type, void *detail, void *userdata) {
            return derived(userdata)->enterBlock(type, detail);
        }
        static int _leaveBlock(MD_BLOCKTYPE type, void *detail, void *userdata) {
            return derived(userdata)->leaveBlock(type, detail);
        }
        static int _enterSpan(MD_SPANTYPE type, void *detail, void *userdata) {
            return derived(userdata)->enterSpan(type, detail);
        }
        static int _leaveSpan(MD_SPANTYPE type, void *detail, void *userdata) {
            return derived(userdata)->leaveSpan(type, detail);
        }
        static int _text(MD_TEXTTYPE type, const MD_CHAR *text, MD_SIZE size, void *userdata) {
            return derived(userdata)->text(type, std::string_view{text, size});
        }
    };

} // namespace xaline
