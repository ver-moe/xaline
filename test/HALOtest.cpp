#include "coroutine/AsyncScope.h"
#include "coroutine/IoContext.h"
#include "coroutine/SyncWait.h"
#include "coroutine/Task.h"
#include "macros.h"
#include "net/NetResult.h"
#include "net/Socket.h"
#include <exception>
#include <iostream>
#include <numeric>

using namespace xaline;

template <typename Result>
struct ImmediateTask {
    struct promise_type {
        std::coroutine_handle<> mContinuation = nullptr;
        std::optional<Result>   mResult;

        auto get_return_object() noexcept { return std::coroutine_handle<promise_type>::from_promise(*this); }
        constexpr std::suspend_never                     initial_suspend() const noexcept { return {}; }
        constexpr xaline::coro::detail::TaskFinalAwaiter final_suspend() const noexcept { return {}; }
        template <typename U>
            requires std::is_constructible_v<Result, U>
        constexpr void return_value(U &&value) noexcept {
            mResult.emplace(std::forward<U>(value));
        }
        constexpr void    return_value(Result &&value) noexcept { mResult.emplace(std::move(value)); }
        [[noreturn]] void unhandled_exception() const noexcept { std::terminate(); }
    };
    using CoroHandle = std::coroutine_handle<promise_type>;

    constexpr ImmediateTask(CoroHandle handle) noexcept : mCoroHandle(handle) {}

    constexpr auto operator co_await() const & noexcept {
        struct Awaiter {
            CoroHandle mThisHandle;
            constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
            bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
            auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                mThisHandle.promise().mContinuation = callerHandle;
                return mThisHandle;
            }
            auto &await_resume() { return mThisHandle.promise().mResult.value(); }
        };

        return Awaiter{mCoroHandle};
    }

    constexpr auto operator co_await() const && noexcept {
        struct Awaiter {
            CoroHandle mThisHandle;
            constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
            bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
            auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                mThisHandle.promise().mContinuation = callerHandle;
                return mThisHandle;
            }
            auto &&await_resume() { return std::move(mThisHandle.promise().mResult.value()); }
        };

        return Awaiter{mCoroHandle};
    }

    CoroHandle mCoroHandle;
};

coro::Task<void> server(coro::IoContext &ctx) {
    coro::AsyncScope aScope;

    auto _xaline_co_try_block = [&]() -> ImmediateTask<net::NetResult<void>> {
        CO_ASSIGN(net::NetResult<net::Socket> listenSocket, net::Socket::createTCPv4(ctx));
        CO_CHECK(listenSocket->bind(*net::IPv4Endpoint::fromString("0.0.0.0:8080")));
        CO_CHECK(listenSocket->listen());

        for (;;) {
            CO_ASSIGN(net::NetResult<net::Socket> socket, net::Socket::createTCPv4(ctx));
            CO_CHECK(co_await listenSocket->accept(*socket));
        }
        co_return {};
    };
    auto _xaline_co_try_block_task = _xaline_co_try_block();
    if (auto &result = co_await _xaline_co_try_block_task; result.hasError() && result.error().isOpAborted())
        [[unlikely]] {
        std::cout << std::format("Server Info: Server is shutting down...\n");
    } else if (result.hasError()) { // NOLINT
        std::cout << std::format("Server Error: {}\n", result.error().message());
    }

    co_await aScope.join();
    co_return;
}

template <typename T>
struct generator {
    struct promise_type {
        T                   current_value;
        std::suspend_always yield_value(T value) {
            this->current_value = value;
            return {};
        }
        std::suspend_always initial_suspend() { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        generator           get_return_object() { return generator{this}; };
        void                unhandled_exception() { std::terminate(); }
        void                return_void() {}
    };

    struct iterator {
        std::coroutine_handle<promise_type> _Coro;
        bool                                _Done;

        iterator(std::coroutine_handle<promise_type> Coro, bool Done) : _Coro(Coro), _Done(Done) {}

        iterator &operator++() {
            _Coro.resume();
            _Done = _Coro.done();
            return *this;
        }

        bool operator==(iterator const &_Right) const { return _Done == _Right._Done; }

        bool     operator!=(iterator const &_Right) const { return !(*this == _Right); }
        T const &operator*() const { return _Coro.promise().current_value; }
        T const *operator->() const { return &(operator*()); }
    };

    iterator begin() {
        p.resume();
        return {p, p.done()};
    }

    iterator end() { return {p, true}; }

    generator(generator const &) = delete;
    generator(generator &&rhs) : p(rhs.p) { rhs.p = nullptr; }

    ~generator() {
        if (p) p.destroy();
    }

private:
    explicit generator(promise_type *p) : p(std::coroutine_handle<promise_type>::from_promise(*p)) {}

    std::coroutine_handle<promise_type> p;
};

template <typename T>
generator<T> seq() noexcept {
    for (T i = {};; ++i) co_yield i;
}

template <typename T>
generator<T> take_until(generator<T> &g, T limit) noexcept {
    for (auto &&v : g)
        if (v < limit)
            co_yield v;
        else
            break;
}

template <typename T>
generator<T> multiply(generator<T> &g, T factor) {
    for (auto &&v : g) co_yield v *factor;
}

template <typename T>
generator<T> add(generator<T> &g, T adder) {
    for (auto &&v : g) co_yield v + adder;
}

int main() {
    auto ctx = coro::IoContext::create();
    if (!ctx) {
        std::cout << std::format("Error: create IoContext\n");
        return 1;
    }
    coro::syncWait(server(*ctx));

    // auto s = seq<int>();
    // auto t = take_until(s, 10);
    // auto m = multiply(t, 2);
    // auto a = add(m, 110);
    // return std::accumulate(a.begin(), a.end(), 0);
}