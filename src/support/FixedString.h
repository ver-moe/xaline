#pragma once

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace xaline {

    namespace detail {
        void ERROR_fixedStringSizeMismatch();
    }

    template <std::size_t N>
    struct FixedString {
        char buf[N]{};

        consteval FixedString(const char (&arg)[N]) { std::copy_n(arg, N, buf); }

        consteval FixedString(std::string_view sv) {
            if (sv.size() != N - 1) { detail::ERROR_fixedStringSizeMismatch(); }
            std::copy_n(sv.data(), N - 1, buf);
        }

        constexpr std::string_view view() const noexcept { return {buf, N - 1}; }

        constexpr const char *data() const noexcept { return buf; }
        constexpr const char *c_str() const noexcept { return buf; }

        constexpr std::size_t size() const noexcept { return N - 1; }
        constexpr std::size_t length() const noexcept { return size(); }
    };

} // namespace xaline