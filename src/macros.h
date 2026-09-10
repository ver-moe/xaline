#pragma once

#define XALINE_COUNTER __COUNTER__

#define XALINE_CONCAT_IMPL(x, y) x##y
#define XALINE_MACRO_CONCAT(x, y) XALINE_CONCAT_IMPL(x, y)

#define CO_CHECK_IMPL(cnt, ...)                                                                                        \
    do {                                                                                                               \
        auto XALINE_MACRO_CONCAT(_expectedRes_, cnt) = __VA_ARGS__;                                                    \
        if (XALINE_MACRO_CONCAT(_expectedRes_, cnt).hasError())                                                        \
            co_return xaline::Unexpected{std::move(XALINE_MACRO_CONCAT(_expectedRes_, cnt).error())};                  \
    } while (0);

#define CO_CHECK(...) CO_CHECK_IMPL(XALINE_COUNTER, __VA_ARGS__)

#define CO_ASSIGN_OP_IMPL(lhs, op, cnt, ...)                                                                           \
    auto XALINE_MACRO_CONCAT(_expectedRes_, cnt) = __VA_ARGS__;                                                        \
    if (XALINE_MACRO_CONCAT(_expectedRes_, cnt).hasError())                                                            \
        co_return xaline::Unexpected{std::move(XALINE_MACRO_CONCAT(_expectedRes_, cnt).error())};                      \
    lhs op std::move(XALINE_MACRO_CONCAT(_expectedRes_, cnt).value());

#define CO_ASSIGN_OP(lhs, op, ...) CO_ASSIGN_OP_IMPL(lhs, op, XALINE_COUNTER, __VA_ARGS__)
#define CO_ASSIGN(var, ...) CO_ASSIGN_OP(var, =, __VA_ARGS__)

#define CO_TRY  switch (auto _xaline_co_try_block = [&]()
#define CO_CATCH(e)                                                                                                    \
    ; 0) case 0: if (auto e = co_await _xaline_co_try_block(); e.hasError())

#define CO_CATCH_IF(e, ...)                                                                                            \
    ; 0) case 0: if (auto e = co_await _xaline_co_try_block(); e.hasError() && __VA_ARGS__)

#define XL_CHECK_IMPL(cnt, ...)                                                                                        \
    do {                                                                                                               \
        auto XALINE_MACRO_CONCAT(_expectedRes_, cnt) = __VA_ARGS__;                                                    \
        if (XALINE_MACRO_CONCAT(_expectedRes_, cnt).hasError())                                                        \
            return xaline::Unexpected{std::move(XALINE_MACRO_CONCAT(_expectedRes_, cnt).error())};                     \
    } while (0);

#define XL_CHECK(...) XL_CHECK_IMPL(XALINE_COUNTER, __VA_ARGS__)

#define XL_ASSIGN_OP_IMPL(lhs, op, cnt, ...)                                                                           \
    auto XALINE_MACRO_CONCAT(_expectedRes_, cnt) = __VA_ARGS__;                                                        \
    if (XALINE_MACRO_CONCAT(_expectedRes_, cnt).hasError())                                                            \
        return xaline::Unexpected{std::move(XALINE_MACRO_CONCAT(_expectedRes_, cnt).error())};                         \
    lhs op std::move(XALINE_MACRO_CONCAT(_expectedRes_, cnt).value());

#define XL_ASSIGN_OP(lhs, op, ...) XL_ASSIGN_OP_IMPL(lhs, op, XALINE_COUNTER, __VA_ARGS__)
#define XL_ASSIGN(var, ...) XL_ASSIGN_OP(var, =, __VA_ARGS__)
