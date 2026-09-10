#pragma once

#include <array>
#include <iterator>
#include <limits>
#include <optional>
#include <stdexcept>

#include "FixedString.h"

namespace xaline {

    [[noreturn]] inline void throwEnumStringError(const char *what) {
#ifdef __cpp_exceptions
        throw std::runtime_error{what};
#else
        std::abort(), (void)(what);
#endif
    }

    template <typename UnderlyingType, FixedString... StringVals>
    class EnumString {
        static_assert(
            sizeof...(StringVals) <= std::numeric_limits<UnderlyingType>::max(),
            "Underlying type is too small for the number of enum strings."
        );

        static constexpr std::array<std::string_view, sizeof...(StringVals)> values = {StringVals.view()...};

        UnderlyingType mValue;

        static consteval UnderlyingType parse(std::string_view s) noexcept {
            auto iter = std::ranges::find(values, s);
            if (iter == values.end()) throwEnumStringError("invalid EnumString Literal");
            return static_cast<UnderlyingType>(std::ranges::distance(values.begin(), iter));
        }

    public:
        constexpr EnumString() = default;
        constexpr EnumString(UnderlyingType value) noexcept : mValue(value) {}
        consteval EnumString(std::string_view sv) noexcept : mValue(parse(sv)) {}

        constexpr std::string_view toString() const noexcept { return values[static_cast<size_t>(mValue)]; }
        constexpr UnderlyingType   toUnderlying() const noexcept { return mValue; }

        constexpr bool operator==(const EnumString &other) const = default;
        constexpr bool operator==(std::string_view sv) const noexcept { return toString() == sv; }

        constexpr operator UnderlyingType() const noexcept { return toUnderlying(); }
        constexpr operator std::string_view() const noexcept { return toString(); }

        static constexpr std::optional<EnumString> fromString(std::string_view sv) {
            auto iter = std::ranges::find(values, sv);
            if (iter == values.end()) return std::nullopt;
            return EnumString{static_cast<UnderlyingType>(std::ranges::distance(values.begin(), iter))};
        }
    };

    template <typename UnderlyingType, FixedString... StringVals>
    class EnumStringBitField {
    public:
        static_assert(
            sizeof...(StringVals) <= sizeof(UnderlyingType) * 8,
            "Underlying type is too small for the number of enum strings."
        );

    private:
        static constexpr std::array<std::string_view, sizeof...(StringVals)> values = {StringVals.view()...};

        UnderlyingType mValue;

        static consteval UnderlyingType parse(std::string_view s) noexcept {
            auto iter = std::ranges::find(values, s);
            if (iter == values.end()) throwEnumStringError("invalid EnumString Literal");
            return static_cast<UnderlyingType>(1 << std::ranges::distance(values.begin(), iter));
        }

    public:
        constexpr EnumStringBitField() = default;
        constexpr EnumStringBitField(UnderlyingType value) noexcept : mValue(value) {}
        consteval EnumStringBitField(std::string_view sv) noexcept : mValue(parse(sv)) {}

        constexpr std::string_view toString() const noexcept { return values[static_cast<size_t>(mValue)]; }
        constexpr UnderlyingType   toUnderlying() const noexcept { return mValue; }

        constexpr bool operator==(const EnumStringBitField &other) const = default;
        constexpr bool operator==(std::string_view sv) const noexcept { return toString() == sv; }

        constexpr operator UnderlyingType() const noexcept { return toUnderlying(); }
        constexpr operator std::string_view() const noexcept { return toString(); }

        static constexpr std::optional<EnumStringBitField> fromString(std::string_view sv) {
            auto iter = std::ranges::find(values, sv);
            if (iter == values.end()) return std::nullopt;
            return EnumStringBitField{static_cast<UnderlyingType>(1 << std::ranges::distance(values.begin(), iter))};
        }
    };

    template <typename T>
    constexpr bool isEnumString = false;

    template <typename UnderlyingType, FixedString... StringVals>
    constexpr bool isEnumString<EnumString<UnderlyingType, StringVals...>> = true;

    template <typename T>
    constexpr bool isEnumStringBitField = false;

    template <typename UnderlyingType, FixedString... StringVals>
    constexpr bool isEnumStringBitField<EnumStringBitField<UnderlyingType, StringVals...>> = true;

    template <typename T>
    constexpr bool isDerivedFromEnumString = requires {
        typename T::EnumString;
        requires isEnumString<typename T::EnumString>;
    };

    template <typename T>
    constexpr bool isDerivedFromEnumStringBitField = requires {
        typename T::EnumStringBitField;
        requires isEnumString<typename T::EnumStringBitField>;
    };

} // namespace xaline