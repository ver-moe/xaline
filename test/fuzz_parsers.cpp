// Optional LibFuzzer parser harness (build with Clang + -DXALINE_BUILD_FUZZER=ON)
// Exercises MarkdownRenderer, Gzip decompression, tar extraction, and HTTP URL / query parsers.

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "markdown/MarkdownRenderer.h"
#include "util/Gzip.h"
#include "util/SelfManage.h"
#include "util/StringUtil.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (!data || size == 0 || size > 65536) return 0;
    std::string_view input(reinterpret_cast<const char*>(data), size);

    static const xaline::MarkdownRenderer md(xaline::MarkdownOptions{true, true, true, true, 0});
    (void)md.render(input);

    (void)xaline::util::parseHttpUrl(input);
    (void)xaline::util::parseQueryString(input);
    (void)xaline::util::parseTimestampMs(input);
    (void)xaline::util::isValidEmail(input);
    (void)xaline::util::isSafeAvatarUrl(input);
    (void)xaline::util::isSafeExternalUrl(input);

    (void)xaline::util::gzipDecompress(input, 256 * 1024);
    (void)xaline::util::extractSingleFileFromTar(input, "xaline", 256 * 1024);
    return 0;
}
