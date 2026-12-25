#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include "config/Config.h"
#include "http/HttpServer.h"
#include "runtime/HttpClient.h"
#include "runtime/IoContext.h"
#include "runtime/TcpSocket.h"
#include "runtime/ThreadPool.h"
#include "util/Crypto.h"
#include "util/Json.h"
#include "util/Log.h"
#include "util/StringUtil.h"
#include "waline/WalineService.h"

#define CHECK(cond)                                                                              \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n";       \
            std::exit(1);                                                                        \
        }                                                                                        \
    } while (0)

static std::string rawTcpExchange(uint16_t port, std::string_view wire) {
    xaline::runtime::WinsockGuard::ensureInit();
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET);
#else
    int s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s >= 0);
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    CHECK(::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
#ifdef _WIN32
    DWORD tv = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    CHECK(::send(s, wire.data(), static_cast<int>(wire.size()), 0) == static_cast<int>(wire.size()));
#else
    timeval tv{5, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    CHECK(::send(s, wire.data(), wire.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(wire.size()));
#endif
    std::string out;
    char buf[4096];
    while (true) {
        int n = 0;
#ifdef _WIN32
        n = ::recv(s, buf, sizeof(buf), 0);
#else
        do {
            n = static_cast<int>(::recv(s, buf, sizeof(buf), 0));
        } while (n < 0 && errno == EINTR);
#endif
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
#ifdef _WIN32
    closesocket(s);
#else
    ::close(s);
#endif
    return out;
}

int main() {
    using namespace xaline;
    log::setLevel(log::Level::Warn);

    std::string dbPath = (std::filesystem::temp_directory_path() /
        ("xaline_e2e_" + crypto::randomHex(6) + ".sqlite")).string();

    Config cfg;
    cfg.host = "127.0.0.1";
    cfg.port = 0; // ephemeral
    cfg.sqlitePath = dbPath;
    cfg.jwtSecret = "test-jwt-secret-key";
    cfg.powSecret = "test-pow-secret-key";
    cfg.powMax = 32;
    cfg.powTtl = 120;
    cfg.ipQps = 0; // allow rapid test posts
    cfg.levels = std::vector<int>{0, 2, 5};
    cfg.forbiddenWords = {"badword"};
    cfg.disableOAuthDiscovery = true;
    cfg.siteName = "XalineTestSite";
    cfg.siteUrl = "https://blog.example.com";

    runtime::IoContext io;
    CHECK(io.valid());
    runtime::ThreadPool pool(2);
    waline::WalineService service(cfg, pool, io);

    http::ServerOptions srvOpts;
    srvOpts.bindHost = "127.0.0.1";
    srvOpts.port = 0;
    http::HttpServer server(io, srvOpts, [&](const http::Request& req) {
        return service.handleRequest(req);
    });
    CHECK(server.start() == 0);
    uint16_t port = server.boundPort();
    CHECK(port > 0);

    std::thread ioThread([&] { io.run(); });
    std::string base = "http://127.0.0.1:" + std::to_string(port);

    auto solvePowJson = [&]() -> std::string {
        auto r = runtime::HttpClient::get(base + "/api/pow");
        CHECK(r.status == 200);
        auto doc = json::ReadDoc::parse(r.body);
        CHECK(*json::asInt(yyjson_obj_get(doc.root(), "errno")) == 0);
        yyjson_val* d = yyjson_obj_get(doc.root(), "data");
        std::string salt(*json::asString(yyjson_obj_get(d, "salt")));
        std::string challenge(*json::asString(yyjson_obj_get(d, "challenge")));
        int64_t maxVal = *json::asInt(yyjson_obj_get(d, "max"));
        int64_t expires = *json::asInt(yyjson_obj_get(d, "expires"));
        std::string sig(*json::asString(yyjson_obj_get(d, "signature")));
        int ans = -1;
        for (int i = 0; i < maxVal; ++i) {
            auto h = crypto::sha256Raw(salt + ":" + std::to_string(i));
            if (crypto::base64UrlEncode(h.data(), h.size()) == challenge) { ans = i; break; }
        }
        CHECK(ans >= 0);
        return "{\"salt\":" + json::quoteString(salt) + ",\"answer\":" + std::to_string(ans) +
               ",\"expires\":" + std::to_string(expires) + ",\"signature\":" + json::quoteString(sig) + "}";
    };

    // 1. Demo page & Dashboard UI & CORS
    {
        auto rHome = runtime::HttpClient::get(base + "/");
        CHECK(rHome.status == 200 && rHome.body.find("@waline/client") != std::string::npos);

        auto rUiRedir = runtime::HttpClient::get(base + "/ui");
        CHECK(rUiRedir.status == 302);

        auto rUi = runtime::HttpClient::get(base + "/ui/");
        CHECK(rUi.status == 200 && rUi.body.find("window.serverURL") != std::string::npos);

        runtime::ClientRequest optReq;
        optReq.method = "OPTIONS";
        optReq.url = base + "/api/comment";
        optReq.headers = {{"Origin", "https://blog.example.com"}};
        auto rOpt = runtime::HttpClient::send(optReq);
        CHECK(rOpt.status == 204);
    }

    // 2. Register admin (first user) & guest (second user) + login + 2FA
    std::string adminToken;
    std::string guestToken;
    std::string guestId;
    {
        auto r1 = runtime::HttpClient::postJson(
            base + "/api/user",
            R"({"email":"admin@test.com","password":"AdminPassword123","display_name":"SiteAdmin","url":"https://admin.dev"})"
        );
        CHECK(r1.status == 200);
        auto d1 = json::ReadDoc::parse(r1.body);
        CHECK(*json::asInt(yyjson_obj_get(d1.root(), "errno")) == 0);

        // Duplicate registration returns localized zh-CN error
        auto rDup = runtime::HttpClient::postJson(
            base + "/api/user?lang=zh-CN",
            R"({"email":"admin@test.com","password":"x"})"
        );
        auto dDup = json::ReadDoc::parse(rDup.body);
        CHECK(*json::asInt(yyjson_obj_get(dDup.root(), "errno")) == 1001);
        CHECK(*json::asString(yyjson_obj_get(dDup.root(), "errmsg")) == "用户已存在");

        // Second user = guest
        auto r2 = runtime::HttpClient::postJson(
            base + "/api/user",
            R"({"email":"guest@test.com","password":"GuestPassword123","display_name":"GuestUser"})"
        );
        CHECK(r2.status == 200);

        // Login admin
        auto rLogin = runtime::HttpClient::postJson(
            base + "/api/token",
            R"({"email":"admin@test.com","password":"AdminPassword123"})"
        );
        CHECK(rLogin.status == 200);
        auto dl = json::ReadDoc::parse(rLogin.body);
        CHECK(*json::asInt(yyjson_obj_get(dl.root(), "errno")) == 0);
        yyjson_val* u = yyjson_obj_get(dl.root(), "data");
        CHECK(*json::asString(yyjson_obj_get(u, "type")) == "administrator");
        CHECK(yyjson_is_null(yyjson_obj_get(u, "password")));
        adminToken = std::string(*json::asString(yyjson_obj_get(u, "token")));

        // Verify GET /api/token returns storage: "sqlite" for admin
        auto rMe = runtime::HttpClient::get(base + "/api/token", {{"Authorization", "Bearer " + adminToken}});
        auto dMe = json::ReadDoc::parse(rMe.body);
        CHECK(*json::asString(yyjson_obj_get(yyjson_obj_get(dMe.root(), "data"), "storage")) == "sqlite");

        // Login guest
        auto rGLogin = runtime::HttpClient::postJson(
            base + "/api/token",
            R"({"email":"guest@test.com","password":"GuestPassword123"})"
        );
        auto dgl = json::ReadDoc::parse(rGLogin.body);
        yyjson_val* gu = yyjson_obj_get(dgl.root(), "data");
        CHECK(*json::asString(yyjson_obj_get(gu, "type")) == "guest");
        guestToken = std::string(*json::asString(yyjson_obj_get(gu, "token")));
        guestId = std::string(*json::asString(yyjson_obj_get(gu, "objectId")));

        // 2FA setup & login with TOTP on guest
        auto r2faGen = runtime::HttpClient::get(base + "/api/token/2fa", {{"Authorization", "Bearer " + guestToken}});
        auto d2fa = json::ReadDoc::parse(r2faGen.body);
        std::string secret2fa(*json::asString(yyjson_obj_get(yyjson_obj_get(d2fa.root(), "data"), "secret")));
        CHECK(secret2fa.size() == 32);
        std::string totpCode = crypto::computeTotp(secret2fa, util::nowEpochSec() / 30);

        auto r2faEn = runtime::HttpClient::postJson(
            base + "/api/token/2fa",
            "{\"secret\":\"" + secret2fa + "\",\"code\":\"" + totpCode + "\"}",
            {{"Authorization", "Bearer " + guestToken}}
        );
        auto d2faEn = json::ReadDoc::parse(r2faEn.body);
        CHECK(*json::asInt(yyjson_obj_get(d2faEn.root(), "errno")) == 0);

        // Login without 2FA code fails; with code succeeds
        auto rFail2fa = runtime::HttpClient::postJson(
            base + "/api/token",
            R"({"email":"guest@test.com","password":"GuestPassword123"})"
        );
        CHECK(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rFail2fa.body).root(), "errno")) == 1001);

        auto rOk2fa = runtime::HttpClient::postJson(
            base + "/api/token",
            "{\"email\":\"guest@test.com\",\"password\":\"GuestPassword123\",\"code\":\"" + totpCode + "\"}"
        );
        CHECK(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rOk2fa.body).root(), "errno")) == 0);
    }

    // 3. Comments + PoW + Selection Anchors + Threading + Likes + Forbidden words + RSS + Deprecated API
    std::string root1Id;
    std::string reply1Id;
    {
        // Anonymous comment WITHOUT PoW fails with 403
        auto rNoPow = runtime::HttpClient::postJson(
            base + "/api/comment",
            R"({"comment":"Hello","url":"/post/1","nick":"Anon","mail":"anon@example.com"})"
        );
        CHECK(rNoPow.status == 403);

        // Anonymous comment WITH solved PoW + selection anchor succeeds!
        std::string powJson = solvePowJson();
        auto rPowOk = runtime::HttpClient::postJson(
            base + "/api/comment",
            R"({"comment":"Hello **Waline** <script>bad()</script>","url":"/post/1","nick":"Anon","mail":"anon@example.com","anchor":{"version":1,"quote":{"exact":"hi🚀","prefix":"a","suffix":"b"},"position":{"start":0,"end":4}},"pow":)" + powJson + "}"
        );
        CHECK(rPowOk.status == 200);
        auto dp = json::ReadDoc::parse(rPowOk.body);
        CHECK(*json::asInt(yyjson_obj_get(dp.root(), "errno")) == 0);
        yyjson_val* cData = yyjson_obj_get(dp.root(), "data");
        root1Id = std::string(*json::asString(yyjson_obj_get(cData, "objectId")));
        std::string rendered(*json::asString(yyjson_obj_get(cData, "comment")));
        CHECK(rendered.find("<strong>Waline</strong>") != std::string::npos);
        CHECK(rendered.find("<script>") == std::string::npos);

        // Reply by logged-in guest (no PoW needed)
        auto rReply = runtime::HttpClient::postJson(
            base + "/api/comment",
            "{\"comment\":\"Nice post!\",\"url\":\"/post/1\",\"pid\":\"" + root1Id + "\",\"rid\":\"" + root1Id + "\"}",
            {{"Authorization", "Bearer " + guestToken}}
        );
        CHECK(rReply.status == 200);
        auto dr = json::ReadDoc::parse(rReply.body);
        reply1Id = std::string(*json::asString(yyjson_obj_get(yyjson_obj_get(dr.root(), "data"), "objectId")));

        // Comment containing forbidden word -> marked spam
        std::string pow2 = solvePowJson();
        auto rSpam = runtime::HttpClient::postJson(
            base + "/api/comment",
            R"({"comment":"This contains badword here","url":"/post/1","nick":"Spammer","mail":"s@x.com","pow":)" + pow2 + "}"
        );
        auto dSpam = json::ReadDoc::parse(rSpam.body);
        CHECK(*json::asString(yyjson_obj_get(yyjson_obj_get(dSpam.root(), "data"), "status")) == "spam");

        // GET /api/comment?path=/post/1 returns root + nested children + reply_user + anchor!
        auto rList = runtime::HttpClient::get(base + "/api/comment?path=%2Fpost%2F1&page=1&pageSize=10");
        CHECK(rList.status == 200);
        auto dl = json::ReadDoc::parse(rList.body);
        yyjson_val* listData = yyjson_obj_get(dl.root(), "data");
        CHECK(*json::asInt(yyjson_obj_get(listData, "count")) == 2); // excludes spam
        yyjson_val* roots = yyjson_obj_get(listData, "data");
        CHECK(yyjson_arr_size(roots) == 1);
        yyjson_val* r0 = yyjson_arr_get_first(roots);
        CHECK(yyjson_obj_get(r0, "anchor") != nullptr);
        yyjson_val* kids = yyjson_obj_get(r0, "children");
        CHECK(yyjson_arr_size(kids) == 1);
        yyjson_val* k0 = yyjson_arr_get_first(kids);
        CHECK(*json::asString(yyjson_obj_get(yyjson_obj_get(k0, "reply_user"), "nick")) == "Anon");

        // GET /api/comment?type=anchors&path=/post/1
        auto rAnchors = runtime::HttpClient::get(base + "/api/comment?type=anchors&path=%2Fpost%2F1");
        auto da = json::ReadDoc::parse(rAnchors.body);
        yyjson_val* aArr = yyjson_obj_get(yyjson_obj_get(da.root(), "data"), "anchors");
        CHECK(yyjson_arr_size(aArr) == 1);
        CHECK(*json::asInt(yyjson_obj_get(yyjson_arr_get_first(aArr), "replyCount")) == 1);

        // GET /api/comment?type=count&url=/post/1,/empty
        auto rCnt = runtime::HttpClient::get(base + "/api/comment?type=count&url=%2Fpost%2F1,%2Fempty");
        auto dc = json::ReadDoc::parse(rCnt.body);
        yyjson_val* cArr = yyjson_obj_get(dc.root(), "data");
        CHECK(yyjson_arr_size(cArr) == 2);
        CHECK(*json::asInt(yyjson_arr_get(cArr, 0)) == 2);
        CHECK(*json::asInt(yyjson_arr_get(cArr, 1)) == 0);

        // Like via PUT /api/comment/:id
        runtime::ClientRequest putLike;
        putLike.method = "PUT";
        putLike.url = base + "/api/comment/" + root1Id;
        putLike.headers = {{"Content-Type", "application/json"}};
        putLike.body = R"({"like":true})";
        auto rLike = runtime::HttpClient::send(putLike);
        CHECK(rLike.status == 200);
        CHECK(*json::asInt(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rLike.body).root(), "data"), "like")) == 1);

        // Method override: POST /api/comment/:id?method=PUT
        auto rOverride = runtime::HttpClient::postJson(
            base + "/api/comment/" + root1Id + "?method=PUT",
            R"({"like":false})"
        );
        CHECK(rOverride.status == 200);
        CHECK(*json::asInt(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rOverride.body).root(), "data"), "like")) == 0);

        // Admin comment list shows spamCount == 1
        auto rAdminList = runtime::HttpClient::get(
            base + "/api/comment?type=list&page=1",
            {{"Authorization", "Bearer " + adminToken}}
        );
        auto dal = json::ReadDoc::parse(rAdminList.body);
        CHECK(*json::asInt(yyjson_obj_get(yyjson_obj_get(dal.root(), "data"), "spamCount")) == 1);

        // RSS XML feed
        auto rRss = runtime::HttpClient::get(base + "/api/comment/rss?path=%2Fpost%2F1");
        CHECK(rRss.status == 200);
        CHECK(rRss.body.find("<rss version=\"2.0\">") != std::string::npos);
        CHECK(rRss.body.find("Anon commented on /post/1") != std::string::npos);

        // Deprecated GET /comment?type=count&url=/post/1 returns raw scalar "2"
        auto rDep = runtime::HttpClient::get(base + "/comment?type=count&url=%2Fpost%2F1");
        CHECK(rDep.status == 200 && rDep.body == "2");
    }

    // 4. Article Counter (modern + deprecated)
    {
        auto rInc = runtime::HttpClient::postJson(base + "/api/article", R"({"path":"/post/1","type":"time","action":"inc"})");
        CHECK(rInc.status == 200);
        auto di = json::ReadDoc::parse(rInc.body);
        CHECK(*json::asInt(yyjson_obj_get(yyjson_arr_get_first(yyjson_obj_get(di.root(), "data")), "time")) == 1);

        auto rGet = runtime::HttpClient::get(base + "/api/article?path=%2Fpost%2F1&type=time,reaction0");
        auto dg = json::ReadDoc::parse(rGet.body);
        yyjson_val* first = yyjson_arr_get_first(yyjson_obj_get(dg.root(), "data"));
        CHECK(*json::asInt(yyjson_obj_get(first, "time")) == 1);
        CHECK(*json::asInt(yyjson_obj_get(first, "reaction0")) == 0);

        // Deprecated POST /article returns raw integer
        auto rDepArt = runtime::HttpClient::postJson(base + "/article", R"({"path":"/post/1","type":"time","action":"inc"})");
        CHECK(rDepArt.status == 200 && rDepArt.body == "2");
    }

    // 5. DB Admin export + User list + Ban user
    {
        auto rDb = runtime::HttpClient::get(base + "/api/db", {{"Authorization", "Bearer " + adminToken}});
        CHECK(rDb.status == 200);
        auto ddb = json::ReadDoc::parse(rDb.body);
        CHECK(*json::asString(yyjson_obj_get(yyjson_obj_get(ddb.root(), "data"), "type")) == "waline");

        // Non-admin forbidden from /api/db
        auto rDbForbid = runtime::HttpClient::get(base + "/api/db", {{"Authorization", "Bearer " + guestToken}});
        CHECK(rDbForbid.status == 403);

        // Public top commenters leaderboard
        auto rTop = runtime::HttpClient::get(base + "/api/user?pageSize=10");
        CHECK(rTop.status == 200);
        auto dt = json::ReadDoc::parse(rTop.body);
        CHECK(yyjson_arr_size(yyjson_obj_get(dt.root(), "data")) >= 1);
    }

    // 6. HTTP/1.1 Keep-Alive pipelined requests + Chunked Transfer-Encoding on a single raw TCP socket
    {
        std::string req1 =
            "GET /api/article?path=%2Fpost%2F1&type=time HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Connection: keep-alive\r\n\r\n";
        std::string chunkBody = R"({"path":"/chunked","type":"time","action":"inc"})";
        char hexLen[32];
        std::snprintf(hexLen, sizeof(hexLen), "%zx", chunkBody.size());
        std::string req2 =
            "POST /api/article HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n" +
            std::string(hexLen) + "\r\n" + chunkBody + "\r\n0\r\n\r\n";

        std::string rawResp = rawTcpExchange(port, req1 + req2);
        auto firstOk = rawResp.find("HTTP/1.1 200 OK");
        CHECK(firstOk != std::string::npos);
        auto secondOk = rawResp.find("HTTP/1.1 200 OK", firstOk + 1);
        CHECK(secondOk != std::string::npos);
        CHECK(rawResp.find(R"({"time":1})") != std::string::npos);
    }

    // Clean shutdown
    server.stop();
    io.stop();
    ioThread.join();
    pool.waitIdle();
    pool.shutdown();

    std::error_code ec;
    std::filesystem::remove(dbPath, ec);
    std::filesystem::remove(dbPath + "-wal", ec);
    std::filesystem::remove(dbPath + "-shm", ec);

    std::cout << "test_http_e2e: ALL PASSED\n";
    return 0;
}
