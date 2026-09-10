#include <iostream>
#include <cassert>
#include <stdexcept>
#include "coroutine/SyncWait.h"
#include "coroutine/WhenAll.h"
#include "net/DNS.h"
#include "support/ByteStream.h"

using namespace xaline;

void testEncodeDecodeDnsName() {
    std::cout << "Running test: " << __func__ << std::endl;

    // Test case 1: Simple domain name
    {
        ByteWriter  writer;
        std::string domain = "google.com";
        auto        result = net::detail::encodeDnsName(writer, domain);
        assert(result.hasValue());

        auto buffer = writer.extract();
        // Expected: 6 'g' 'o' 'o' 'g' 'l' 'e' 3 'c' 'o' 'm' 0
        std::vector<uint8_t> expected = {0x06, 'g', 'o', 'o', 'g', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00};
        assert(buffer == expected);

        ByteReader reader({buffer.data(), buffer.size()});
        auto       decodedResult = net::detail::decodeDnsName(reader);
        assert(decodedResult.hasValue());
        assert(decodedResult.value() == domain);
        assert(reader.offset() == buffer.size());
    }

    // Test case 2: More complex domain name
    {
        ByteWriter  writer;
        std::string domain = "www.example.com";
        auto        result = net::detail::encodeDnsName(writer, domain);
        assert(result.hasValue());

        auto                 buffer = writer.extract();
        std::vector<uint8_t> expected = {
            0x03, 'w', 'w', 'w', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00
        };
        assert(buffer == expected);

        ByteReader reader({buffer.data(), buffer.size()});
        auto       decodedResult = net::detail::decodeDnsName(reader);
        assert(decodedResult.hasValue());
        assert(decodedResult.value() == domain);
    }

    // Test case 3: Empty domain name (root)
    {
        ByteWriter  writer;
        std::string domain = "";
        auto        result = net::detail::encodeDnsName(writer, domain);
        assert(result.hasValue());

        auto                 buffer = writer.extract();
        std::vector<uint8_t> expected = {0x00};
        assert(buffer == expected);

        ByteReader reader({buffer.data(), buffer.size()});
        auto       decodedResult = net::detail::decodeDnsName(reader);
        assert(decodedResult.hasValue());
        assert(decodedResult.value().empty());
    }

    std::cout << "Test passed: " << __func__ << std::endl;
}

void testDnsNameCompression() {
    std::cout << "Running test: " << __func__ << std::endl;
    // Simulating a packet with two names, where the second uses compression
    // 1. "google.com" at offset 0
    // 2. "www.google.com" where "google.com" is a pointer to offset 0
    std::vector<uint8_t> packet_data = {
        // First name: "google.com"
        0x06,
        'g',
        'o',
        'o',
        'g',
        'l',
        'e',
        0x03,
        'c',
        'o',
        'm',
        0x00,
        // Second name: "www.google.com" using compression
        0x03,
        'w',
        'w',
        'w',
        0xc0,
        0x00 // Pointer to offset 0
    };

    ByteReader reader(packet_data);

    // Decode first name
    auto res1 = net::detail::decodeDnsName(reader);
    assert(res1.hasValue());
    assert(res1.value() == "google.com");
    assert(reader.offset() == 12);

    // Decode second name
    auto res2 = net::detail::decodeDnsName(reader);
    assert(res2.hasValue());
    assert(res2.value() == "www.google.com");
    // The reader's offset should be after the full "www.google.com" name,
    // which consists of the "www" label (4 bytes) and the pointer (2 bytes).
    assert(reader.offset() == 12 + 4 + 2);

    std::cout << "Test passed: " << __func__ << std::endl;
}

void testDnsQuestionEncodeDecode() {
    std::cout << "Running test: " << __func__ << std::endl;

    net::DnsQuestion q_orig{
        .mName = "test.xaline.dev",
        .mType = 1, // A
        .mClass = 1 // IN
    };

    ByteWriter writer;
    auto       encodeResult = q_orig.encode(writer);
    assert(encodeResult.hasValue());

    auto       buffer = writer.extract();
    ByteReader reader(buffer);
    auto       decodeResult = net::DnsQuestion::decode(reader);
    assert(decodeResult.hasValue());

    const auto &q_decoded = decodeResult.value();
    assert(q_decoded.mName == q_orig.mName);
    assert(q_decoded.mType == q_orig.mType);
    assert(q_decoded.mClass == q_orig.mClass);

    std::cout << "Test passed: " << __func__ << std::endl;
}

void testBuildDnsQuery() {
    std::cout << "Running test: " << __func__ << std::endl;

    uint16_t         transaction_id = 0xABCD;
    net::DnsQuestion question{
        .mName = "google.com",
        .mType = 1, // A
        .mClass = 1 // IN
    };

    ByteWriter writer;
    auto       result = net::buildDnsQuery(writer, transaction_id, question);
    assert(result.hasValue());

    auto buffer = writer.extract();

    std::vector<uint8_t> expected_query = {
        // Header
        0xAB,
        0xCD, // ID
        0x01,
        0x00, // Flags (Standard Query, Recursion Desired)
        0x00,
        0x01, // QDCOUNT
        0x00,
        0x00, // ANCOUNT
        0x00,
        0x00, // NSCOUNT
        0x00,
        0x00, // ARCOUNT
        // Question
        0x06,
        'g',
        'o',
        'o',
        'g',
        'l',
        'e',
        0x03,
        'c',
        'o',
        'm',
        0x00,
        0x00,
        0x01, // QTYPE (A)
        0x00,
        0x01 // QCLASS (IN)
    };

    assert(buffer == expected_query);

    std::cout << "Test passed: " << __func__ << std::endl;
}

void testDnsPacketParse() {
    std::cout << "Running test: " << __func__ << std::endl;

    // A simple DNS response for google.com -> 142.250.184.78
    std::vector<uint8_t> response_packet = {
        // Header
        0xAB,
        0xCD, // ID
        0x81,
        0x80, // Flags: Response, No error
        0x00,
        0x01, // Questions: 1
        0x00,
        0x01, // Answer RRs: 1
        0x00,
        0x00, // Authority RRs: 0
        0x00,
        0x00, // Additional RRs: 0
        // Question
        0x06,
        'g',
        'o',
        'o',
        'g',
        'l',
        'e',
        0x03,
        'c',
        'o',
        'm',
        0x00,
        0x00,
        0x01, // Type: A
        0x00,
        0x01, // Class: IN
        // Answer
        0xc0,
        0x0c, // Name: pointer to "google.com" at offset 12
        0x00,
        0x01, // Type: A
        0x00,
        0x01, // Class: IN
        0x00,
        0x00,
        0x01,
        0x2c, // TTL: 300 seconds
        0x00,
        0x04, // RDLENGTH: 4
        142,
        250,
        184,
        78 // RDATA: 142.250.184.78
    };

    auto result = net::DnsPacket::parse(response_packet);
    assert(result.hasValue());

    const auto &packet = result.value();
    assert(packet.mHeader.id == 0xABCD);
    assert(packet.mHeader.ancount == 1);
    assert(packet.mQuestions.size() == 1);
    assert(packet.mAnswers.size() == 1);

    assert(packet.mQuestions[0].mName == "google.com");

    const auto &answer = packet.mAnswers[0];
    assert(answer.mName == "google.com");
    assert(answer.mType == 1);  // A record
    assert(answer.mClass == 1); // IN
    assert(answer.mRDLength == 4);
    assert(answer.mRData.size() == 4);
    assert(answer.mRData[0] == 142);
    assert(answer.mRData[1] == 250);
    assert(answer.mRData[2] == 184);
    assert(answer.mRData[3] == 78);

    std::cout << "Test passed: " << __func__ << std::endl;
}

void testResolve() {
    std::cout << "Running test: " << __func__ << std::endl;

    auto ctx = coro::IoContext::create();
    if (!ctx) throw std::runtime_error{"Error: create IoContext\n"};
    coro::syncWait(
        coro::whenAll(
            [](coro::IoContext &ctx) -> coro::Task<void> {
                CO_TRY->coro::Task<net::NetResult<void>> {
                    CO_ASSIGN(auto ips, co_await net::resolve(ctx, "bilibili.com"));
                    std::cout << "Resolved IPs: \n";
                    for (auto &&ip : ips) { std::cout << "  " << ip.toString() << '\n'; }
                    co_return net::NetResult<void>{};
                }
                CO_CATCH(result) {
                    std::cerr << "testResolve failed with exception: " << result.error().message() << "("
                              << result.error().getCode() << ")" << std::endl;
                }
                ctx.stop();
                co_return;
            }(*ctx),
            [](coro::IoContext &ctx) -> coro::Task<void> {
                ctx.run();
                co_return;
            }(*ctx)
        )
    );

    std::cout << "Test passed: " << __func__ << std::endl;
}

int main() {
    try {
        testEncodeDecodeDnsName();
        testDnsNameCompression();
        testDnsQuestionEncodeDecode();
        testBuildDnsQuery();
        testDnsPacketParse();
        testResolve();
    } catch (const std::exception &e) {
        std::cerr << "A test failed with exception: " << e.what() << std::endl;
        return 1;
    }

    std::cout << "\nAll DNS tests passed!" << std::endl;
    return 0;
}