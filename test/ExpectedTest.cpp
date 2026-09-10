#include <type_traits>
#include <cassert>
#include <string>

#include "support/Expected.h"

using xaline::Expected;
using xaline::Unexpected;
using xaline::unexpected;

// 检查平凡性传播
static_assert(
    std::is_trivially_destructible_v<Expected<int, int>>,
    "Failed: Expected<trivial, trivial> must be trivially destructible"
);
static_assert(
    std::is_trivially_copy_constructible_v<Expected<int, int>>,
    "Failed: Expected<trivial, trivial> must be trivially copy constructible"
);
static_assert(
    std::is_trivially_move_constructible_v<Expected<int, int>>,
    "Failed: Expected<trivial, trivial> must be trivially move constructible"
);
static_assert(
    std::is_trivially_copyable_v<Expected<int, int>>,
    "Failed: Expected<trivial, trivial> must be trivially copyable for register passing"
);

// 检查内存对齐与尺寸最小化（Tagged Union 的紧凑性）
struct Tiny {
    char c;
};
static_assert(sizeof(Expected<Tiny, Tiny>) <= 2, "Failed: Expected<char, char> should be packed into <= 2 bytes");

struct alignas(16) OverAligned {
    char data[16];
};
static_assert(alignof(Expected<OverAligned, int>) == 16, "Failed: Expected must respect member alignment");

constexpr bool test_constexpr_lifecycle() {
    // 1. 基础值构造与修改
    Expected<int, int> ex1(42);
    if (!ex1.hasValue() || ex1.value() != 42) return false;

    // 2. 跨状态重新赋值 (Val -> Err)
    ex1 = Unexpected{500};
    if (ex1.hasValue() || ex1.error() != 500) return false;

    // 3. 跨状态重新赋值 (Err -> Val)
    ex1 = 100;
    if (!ex1.hasValue() || ex1.value() != 100) return false;

    // 4. In-place 构造
    Expected<int, int> ex2(xaline::inPlace, 77);
    if (*ex2 != 77) return false;

    return true;
}
static_assert(test_constexpr_lifecycle(), "Failed: Constexpr support is broken");

// 场景 A: T 和 E 为同一种类型
void test_same_type_ambiguity() {
    Expected<int, int> val(10);
    assert(val.hasValue() && val.value() == 10);

    Expected<int, int> err(unexpected, 10); // 或采用 Unexpected(10)
    assert(!err.hasValue() && err.error() == 10);
}

// 场景 B: 极易产生歧义的 bool 与指针类型
void test_bool_conversion() {
    struct Dummy {};
    Dummy d;
    // 不应将指针错误隐式转换为 bool 构造
    static_assert(
        !std::is_constructible_v<Expected<bool, int>, Dummy *>,
        "Failed: Universal constructor eagerly converted pointer to bool"
    );
}

// 场景 C: 万能引用构造不能劫持拷贝/移动
struct ExplicitCopy {
    ExplicitCopy() = default;
    ExplicitCopy(const ExplicitCopy &) = default;
    ExplicitCopy(ExplicitCopy &&) = default;
    template <typename U>
    ExplicitCopy(U &&) { /* 故意设计的陷阱模板 */ }
};
void test_copy_move_hijack() {
    Expected<ExplicitCopy, int> a;
    Expected<ExplicitCopy, int> b(a); // 必须调用 Expected 的拷贝构造，而非将 a 转发给 U&&
    assert(b.hasValue());
}

struct InstanceTracker {
    inline static int default_con = 0;
    inline static int copy_con = 0;
    inline static int move_con = 0;
    inline static int destruct = 0;

    static void reset() { default_con = copy_con = move_con = destruct = 0; }

    InstanceTracker() { default_con++; }
    InstanceTracker(const InstanceTracker &) { copy_con++; }
    InstanceTracker(InstanceTracker &&) noexcept { move_con++; }
    ~InstanceTracker() { destruct++; }
};

void test_zero_redundant_operations() {
    InstanceTracker::reset();
    {
        Expected<InstanceTracker, int> ex(std::in_place);
        assert(InstanceTracker::default_con == 1);
        assert(InstanceTracker::copy_con == 0);
        assert(InstanceTracker::move_con == 0);

        // 移动构造
        Expected<InstanceTracker, int> ex2(std::move(ex));
        assert(InstanceTracker::move_con == 1);
        assert(InstanceTracker::copy_con == 0); // 绝对不能产生拷贝
    }
    // 析构数必须完全等于构造总数（防内存泄漏或多次析构）
    assert(InstanceTracker::destruct == 2);
}

struct ThrowOnCopy {
    int                id{0};
    inline static bool should_throw = false;

    ThrowOnCopy() = default;
    explicit ThrowOnCopy(int i) : id(i) {}

    // 拷贝构造函数：由开关精确控制是否抛出
    ThrowOnCopy(const ThrowOnCopy &other) : id(other.id) {
        if (should_throw) { throw std::runtime_error("Copy constructor threw"); }
    }

    // 显式定义拷贝赋值，避免被移动构造抑制隐式生成
    ThrowOnCopy &operator=(const ThrowOnCopy &other) {
        if (should_throw) { throw std::runtime_error("Copy assignment threw"); }
        id = other.id;
        return *this;
    }

    // 移动操作保持 noexcept
    ThrowOnCopy(ThrowOnCopy &&) noexcept = default;
    ThrowOnCopy &operator=(ThrowOnCopy &&) noexcept = default;
    ~ThrowOnCopy() = default;
};

void test_exception_safety_value_to_error() {
    using Exp = Expected<std::string, ThrowOnCopy>;
    Exp ex("initial valid string");

    // 1. 准备目标错误对象（此时 should_throw 为 false，构造不抛出）
    ThrowOnCopy::should_throw = false;
    Unexpected<ThrowOnCopy> target_err(ThrowOnCopy(42));

    // 2. 开启抛出开关
    ThrowOnCopy::should_throw = true;

    try {
        // 跨状态赋值：ex 必须在内部尝试拷贝 target_err.error()
        ex = target_err;
        assert(false && "Assignment must throw");
    } catch (const std::runtime_error &e) {
        // 异常捕获成功
    }

    // 恢复开关，保证后续析构安全
    ThrowOnCopy::should_throw = false;

    // 3. 校验强异常保证：如果库实现了标准语义，原有的值应依然保持完好
    assert(ex.hasValue());
    assert(ex.value() == "initial valid string");
}

void test_exception_safety_error_to_error() {
    using Exp = Expected<std::string, ThrowOnCopy>;

    // 初始化为持有错误状态
    ThrowOnCopy::should_throw = false;
    Exp ex(unexpected, ThrowOnCopy(100));

    Unexpected<ThrowOnCopy> new_err(ThrowOnCopy(200));

    // 触发赋值过程抛出
    ThrowOnCopy::should_throw = true;
    try {
        ex = new_err;
        assert(false && "Assignment must throw");
    } catch (const std::runtime_error &) {
        // 捕获异常
    }

    ThrowOnCopy::should_throw = false;

    // 原错误状态及其内部数据未损坏
    assert(!ex.hasValue());
    assert(ex.error().id == 100);
}

void test_monadic_and_move_only() {
    // using PtrExp = Expected<std::unique_ptr<int>, std::string>;

    // PtrExp ex(std::make_unique<int>(100));

    // // 链式管道中只移动对象的流转
    // auto result = std::move(ex)
    //                   .and_then([](std::unique_ptr<int> ptr) -> Expected<int, std::string> {
    //                       if (*ptr > 50) { return *ptr * 2; }
    //                       return Unexpected(std::string("Value too small"));
    //                   })
    //                   .transform([](int val) { return std::to_string(val); });

    // assert(result.hasValue());
    // assert(result.value() == "200");

    // // 错误链式拦截 or_else
    // Expected<int, int> err_ex(unexpected, 404);
    // auto               recovered = err_ex.or_else([](int err) -> Expected<int, std::string> {
    //     return 200; // 成功自恢复
    // });
    // assert(recovered.hasValue() && *recovered == 200);
}

void test_void_specialization() {
    Expected<void, int> ev;
    assert(ev.hasValue());

    Expected<void, int> err(unexpected, 500);
    assert(!err.hasValue());
    assert(err.error() == 500);

    // void 版本的 transform 验证
    // auto mapped = ev.transform([]() { return 42; });
    // assert(mapped.hasValue() && *mapped == 42);
}

int main() {
    test_same_type_ambiguity();
    test_copy_move_hijack();
    test_zero_redundant_operations();
    test_exception_safety_value_to_error();
    test_exception_safety_error_to_error();
    test_void_specialization();
}