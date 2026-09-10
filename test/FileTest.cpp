#include "coroutine/File.h"
#include "coroutine/SyncWait.h"
#include "coroutine/WhenAll.h"
#include "macros.h"
#include <iostream>
#include <array>

using namespace xaline;
namespace fs = std::filesystem;

coro::Task<void> writeTest(coro::IoContext &ctx) {
    CO_TRY->coro::Task<Expected<void, std::error_code>> {
        CO_ASSIGN(
            auto file,
            coro::WriteOnlyFile::open(
                ctx, fs::temp_directory_path() / "xaline" / "test.txt", coro::FileCreationDisposition::CreateAlways
            )
        );

        std::string buffer{"Hello, world!\n"};
        size_t      bytesWritten = 0;
        while (bytesWritten < buffer.size()) { CO_ASSIGN_OP(bytesWritten, +=, co_await file.append(buffer)); }
        co_return {};
    }
    CO_CATCH(result) { std::cout << std::format("Error readTest: {}\n", result.error().message()); }
}

coro::Task<void> readTest(coro::IoContext &ctx) {
    CO_TRY->coro::Task<Expected<void, std::error_code>> {
        using namespace std::chrono_literals;
        co_await ctx.scheduleAfter(3s);

        CO_ASSIGN(auto file, coro::ReadOnlyFile::open(ctx, fs::temp_directory_path() / "xaline" / "test.txt"));

        std::array<char, 64> buffer{};
        CO_ASSIGN(auto bytesRead, co_await file.read(0, buffer));
        std::cout << std::string_view{buffer.data(), bytesRead};
        co_return {};
    }
    CO_CATCH(result) { std::cout << std::format("Error readTest: {}\n", result.error().message()); }
    ctx.stop();
    co_return;
}

int main() {
    auto ctx = coro::IoContext::create();
    if (!ctx) {
        std::cout << std::format("Error: create IoContext\n");
        return 1;
    }

    std::stop_source stopSource;
    coro::syncWait(coro::whenAll(writeTest(*ctx), readTest(*ctx), [](coro::IoContext &ctx) -> coro::Task<void> {
        ctx.run();
        co_return;
    }(*ctx)));
}