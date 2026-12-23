#include <cstdlib>
#include <iostream>
#include <string>

#include "db/SqliteStore.h"
#include "util/Json.h"

#define CHECK(cond)                                                                              \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n";       \
            std::exit(1);                                                                        \
        }                                                                                        \
    } while (0)

int main() {
    using namespace xaline;

    db::SqliteStore store(":memory:", "wl_", 1, 2048);

    // 1. Atomic first-admin account creation & pending verify replacement
    {
        db::UserRow u1;
        u1.email = "admin@example.com";
        u1.displayName = "Admin";
        u1.password = "hash1";
        u1.type = "guest"; // first user MUST become administrator
        auto created1 = store.createUserAccount(u1, true);
        CHECK(created1.has_value());
        CHECK(created1->type == "administrator");

        db::UserRow u2;
        u2.email = "guest@example.com";
        u2.displayName = "Guest";
        u2.password = "hash2";
        u2.type = "verify:1234:9999999999999";
        auto created2 = store.createUserAccount(u2, true);
        CHECK(created2.has_value() && created2->type.starts_with("verify:"));

        // Duplicate of verified admin fails
        CHECK(!store.createUserAccount(u1, true).has_value());

        // Re-registering pending verify user succeeds and replaces
        u2.displayName = "GuestUpdated";
        auto replaced = store.createUserAccount(u2, true);
        CHECK(replaced.has_value() && replaced->displayName == "GuestUpdated");
    }

    // 2. Comments, popularity sorting, sticky, ids order, anchors, atomic likes, cascade delete
    {
        db::CommentRow c1;
        c1.url = "/p1";
        c1.nick = "A";
        c1.mail = "a@x.com";
        c1.comment = "Root 1 (low like, 2 popular replies)";
        c1.like = 1;
        c1.anchor = R"({"version":1,"quote":{"exact":"hello","prefix":"","suffix":""},"position":{"start":0,"end":5}})";
        auto s1 = store.addComment(c1);

        db::CommentRow c2;
        c2.url = "/p1";
        c2.nick = "B";
        c2.mail = "b@x.com";
        c2.comment = "Root 2 (high direct like)";
        c2.like = 3;
        auto s2 = store.addComment(c2);

        // Two replies under s1 with total reply weight (1+2) + (1+0) = 4 -> total popularity of s1 = 1+4 = 5 > s2(3)
        db::CommentRow r1;
        r1.url = "/p1"; r1.nick = "R1"; r1.comment = "Reply 1"; r1.pid = s1.objectId; r1.rid = s1.objectId; r1.like = 2;
        store.addComment(r1);
        db::CommentRow r2;
        r2.url = "/p1"; r2.nick = "R2"; r2.comment = "Reply 2"; r2.pid = s1.objectId; r2.rid = s1.objectId; r2.like = 0;
        store.addComment(r2);
        // Spam reply must NOT count toward popularity
        db::CommentRow rSpam;
        rSpam.url = "/p1"; rSpam.nick = "Spam"; rSpam.comment = "Spam"; rSpam.pid = s2.objectId; rSpam.rid = s2.objectId;
        rSpam.status = "spam"; rSpam.like = 99;
        store.addComment(rSpam);

        auto popPage = store.listRootComments("/p1", "", false, db::CommentSort::PopularityDesc, 1, 10);
        CHECK(popPage.rootCount == 2);
        CHECK(popPage.totalCount == 4); // s1, s2, r1, r2 (excludes rSpam)
        CHECK(popPage.roots.size() == 2);
        CHECK(popPage.roots[0].objectId == s1.objectId);
        CHECK(popPage.roots[1].objectId == s2.objectId);

        // Sticky puts s2 first regardless of popularity
        db::CommentPatch stickyPatch;
        stickyPatch.sticky = true;
        store.updateComment(s2.objectId, stickyPatch);
        auto stickyPage = store.listRootComments("/p1", "", false, db::CommentSort::PopularityDesc, 1, 10);
        CHECK(stickyPage.roots[0].objectId == s2.objectId);

        // Batch by ids preserves input order
        auto byIds = store.listRootCommentsByIds("/p1", {s2.objectId, s1.objectId}, "", false);
        CHECK(byIds.size() == 2);
        CHECK(byIds[0].objectId == s2.objectId);
        CHECK(byIds[1].objectId == s1.objectId);

        // Anchors
        auto anchors = store.listAnchors("/p1", "", false, 1, 100);
        CHECK(anchors.total == 1);
        CHECK(anchors.anchors.size() == 1);
        CHECK(anchors.anchors[0].objectId == s1.objectId);
        CHECK(anchors.anchors[0].replyCount == 2);

        // Atomic like + floor at 0
        auto liked = store.adjustCommentLike(s1.objectId, 5);
        CHECK(liked.has_value() && liked->like == 6);
        auto unliked = store.adjustCommentLike(s1.objectId, -100);
        CHECK(unliked.has_value() && unliked->like == 0);

        // Cascade delete removes root + replies
        store.deleteCommentCascade(s1.objectId);
        CHECK(!store.getCommentById(s1.objectId).has_value());
        CHECK(store.listRepliesForRoots("/p1", {s1.objectId}, "", true).empty());
    }

    // 3. Atomic Counter inc/desc + dynamic column
    {
        CHECK(store.changeCounter("/a", "time", false, "") == std::nullopt); // desc non-existent
        CHECK(store.changeCounter("/a", "time", true, "") == 1);
        CHECK(store.changeCounter("/a", "time", true, "") == 2);
        CHECK(store.changeCounter("/a", "time", false, "") == 1);
        CHECK(store.changeCounter("/a", "reaction9", true, "") == 1); // dynamically creates reaction9 column!

        auto got = store.getCounters({"/a", "/missing"}, {"time", "reaction9", "reaction0"});
        CHECK(got["/a"]["time"] == 1);
        CHECK(got["/a"]["reaction9"] == 1);
        CHECK(got["/a"]["reaction0"] == 0);
    }

    // 4. Export / Clear / Import / Update
    {
        std::string exported = store.exportAllTablesJson(1234567890);
        auto doc = json::ReadDoc::parse(exported);
        CHECK(doc && yyjson_is_obj(doc.root()));
        CHECK(*json::asString(yyjson_obj_get(doc.root(), "type")) == "waline");

        store.clearTable("Counter");
        auto afterClear = store.getCounters({"/a"}, {"time"});
        CHECK(afterClear.empty());

        auto rowDoc = json::ReadDoc::parse(R"({"url":"/imported","time":42})");
        std::string ins = store.importRowJson("Counter", rowDoc.root());
        auto insDoc = json::ReadDoc::parse(ins);
        auto objId = json::asString(yyjson_obj_get(insDoc.root(), "objectId"));
        CHECK(objId.has_value());

        auto updDoc = json::ReadDoc::parse(R"({"time":99})");
        store.updateRowJson("Counter", *objId, updDoc.root());
        auto afterUpd = store.getCounters({"/imported"}, {"time"});
        CHECK(afterUpd["/imported"]["time"] == 99);
    }

    std::cout << "test_sqlite: ALL PASSED\n";
    return 0;
}
