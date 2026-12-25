#include "waline/Pages.h"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

#include "util/Json.h"
#include "util/StringUtil.h"

namespace xaline::waline {

std::string renderDemoHtml(const Config& cfg) {
    json::WriteDoc doc;
    auto* root = doc.obj();
    if (!cfg.recaptchaV3Key.empty()) doc.addStr(root, "recaptchaV3Key", cfg.recaptchaV3Key);
    doc.addBool(root, "pow", !cfg.powSecret.empty());
    if (!cfg.turnstileKey.empty()) doc.addStr(root, "turnstileKey", cfg.turnstileKey);
    doc.setRoot(root);
    std::string optsJson = util::escapeInlineScriptJson(doc.dump());

    return
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "  <meta charset=\"UTF-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        "  <title>Xaline (Waline C++20 Server)</title>\n"
        "  <link href=\"https://unpkg.com/@waline/client@v3/dist/waline.css\" rel=\"stylesheet\" />\n"
        "</head>\n"
        "<body>\n"
        "  <div id=\"waline\" style=\"max-width: 800px; margin: 0 auto;\"></div>\n"
        "  <script type=\"module\">\n"
        "    import { init } from 'https://unpkg.com/@waline/client@v3/dist/waline.js';\n"
        "    const params = new URLSearchParams(location.search.slice(1));\n"
        "    init({\n"
        "      el: '#waline',\n"
        "      path: params.get('path') || '/',\n"
        "      lang: params.get('lng') || undefined,\n"
        "      serverURL: location.protocol + '//' + location.host + location.pathname.replace(/\\/+$/, ''),\n"
        "      ..." + optsJson + ",\n"
        "    });\n"
        "  </script>\n"
        "</body>\n"
        "</html>\n";
}

std::string renderDashboardHtml(
    const Config& cfg,
    const std::vector<OAuthServiceInfo>& oauthServices,
    std::string_view requestServerOrigin
) {
    auto jsonOrNull = [](const std::string& s) -> std::string {
        return s.empty() ? "null" : util::escapeInlineScriptJson(json::quoteString(s));
    };

    std::string secDomainsJson = "null";
    if (!cfg.secureDomains.empty()) {
        json::WriteDoc d;
        auto* arr = d.arr();
        for (const auto& dom : cfg.secureDomains) d.appendStr(arr, dom);
        d.setRoot(arr);
        secDomainsJson = util::escapeInlineScriptJson(d.dump());
    }

    std::string oauthJson = "[]";
    {
        json::WriteDoc d;
        auto* arr = d.arr();
        for (const auto& svc : oauthServices) {
            auto* o = d.obj();
            d.addStr(o, "name", svc.name);
            if (!svc.origin.empty()) d.addStr(o, "origin", svc.origin);
            d.appendVal(arr, o);
        }
        d.setRoot(arr);
        oauthJson = util::escapeInlineScriptJson(d.dump());
    }

    std::string baseUrl = !cfg.serverUrl.empty() ? cfg.serverUrl : std::string(requestServerOrigin);
    while (!baseUrl.empty() && baseUrl.back() == '/') baseUrl.pop_back();
    std::string apiUrl = baseUrl.empty() ? "/api/" : (baseUrl + "/api/");

    return
        "<!doctype html>\n"
        "<html>\n"
        "  <head>\n"
        "    <meta charset=\"utf-8\">\n"
        "    <title>Waline Management System</title>\n"
        "    <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "  </head>\n"
        "  <body>\n"
        "    <script>\n"
        "    window.SECURE_DOMAINS = " + secDomainsJson + ";\n"
        "    window.SITE_URL = " + jsonOrNull(cfg.siteUrl) + ";\n"
        "    window.SITE_NAME = " + jsonOrNull(cfg.siteName) + ";\n"
        "    window.recaptchaV3Key = " + jsonOrNull(cfg.recaptchaV3Key) + ";\n"
        "    window.turnstileKey = " + jsonOrNull(cfg.turnstileKey) + ";\n"
        "    window.oauthServices = " + oauthJson + ";\n"
        "    window.serverURL = " + util::escapeInlineScriptJson(json::quoteString(apiUrl)) + ";\n"
        "    (function(){\n"
        "      var useBulk=false,activeBtn=null;\n"
        "      document.addEventListener('click',function(ev){\n"
        "        var t=ev.target&&ev.target.closest?ev.target.closest('button'):null;\n"
        "        if(!t)return;\n"
        "        if(t.closest('.dropdown-menu')){useBulk=false;activeBtn=null;return;}\n"
        "        if(t.classList.contains('error')&&!t.classList.contains('dropdown-toggle')){useBulk=true;activeBtn=t;}\n"
        "      },true);\n"
        "      document.addEventListener('change',function(ev){\n"
        "        if(!useBulk||location.pathname.indexOf('/ui/migration')===-1)return;\n"
        "        var inp=ev.target;\n"
        "        if(!inp||inp.tagName!=='INPUT'||inp.type!=='file')return;\n"
        "        useBulk=false;\n"
        "        var file=inp.files&&inp.files[0];\n"
        "        if(!file)return;\n"
        "        ev.stopImmediatePropagation();\n"
        "        ev.preventDefault();\n"
        "        var btn=activeBtn,origTxt=btn?btn.textContent:'',isZh=(navigator.language||'').toLowerCase().indexOf('zh')===0;\n"
        "        var setBtn=function(s){if(btn){btn.disabled=true;btn.textContent=s;}};\n"
        "        (async function(){\n"
        "          var backupName='';\n"
        "          try{\n"
        "            var text=(await file.text()).replace(/^\uFEFF/,'');\n"
        "            var parsed=null;try{parsed=JSON.parse(text);}catch(_){}\n"
        "            if(!parsed||parsed.type!=='waline'||!Array.isArray(parsed.tables)||!parsed.data||typeof parsed.data!=='object'){\n"
        "              alert('import data format not support!');return;\n"
        "            }\n"
        "            var tok=window.TOKEN||sessionStorage.getItem('TOKEN')||localStorage.getItem('TOKEN')||'';\n"
        "            var base=window.serverURL||'/api/';\n"
        "            var hdr=tok?{'Authorization':'Bearer '+tok}:{};\n"
        "            setBtn(isZh?'备份中...':'Backing up...');\n"
        "            var bkResp=await fetch(base+'db',{headers:hdr});\n"
        "            if(bkResp.status===401){location.href=location.pathname.replace(/\\/ui(?:\\/.*)?$/,'')+'/ui/login';return;}\n"
        "            if(!bkResp.ok)throw new Error(bkResp.status+': '+bkResp.statusText);\n"
        "            var bkJson=await bkResp.json();\n"
        "            if(bkJson.errno!==0)throw new Error(bkJson.errmsg||'Backup failed');\n"
        "            backupName='waline-backup-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';\n"
        "            var blob=new Blob([JSON.stringify(bkJson.data,null,'\\t')],{type:'application/json'});\n"
        "            var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=backupName;\n"
        "            document.body.appendChild(a);a.click();document.body.removeChild(a);\n"
        "            setTimeout(function(){URL.revokeObjectURL(a.href);},1000);\n"
        "            setBtn(isZh?'批量导入中...':'Bulk importing...');\n"
        "            var impHdr={'Content-Type':'application/json'};\n"
        "            if(tok)impHdr['Authorization']='Bearer '+tok;\n"
        "            var t0=performance.now();\n"
        "            var impResp=await fetch(base+'db?mode=bulk',{method:'POST',headers:impHdr,body:text});\n"
        "            var impJson=null;try{impJson=await impResp.json();}catch(_){}\n"
        "            if(impResp.status===401||(impJson&&impJson.errno===401)){location.href=location.pathname.replace(/\\/ui(?:\\/.*)?$/,'')+'/ui/login';return;}\n"
        "            if(!impResp.ok||!impJson||impJson.errno!==0){\n"
        "              throw new Error((impResp.ok?'':impResp.status+': ')+((impJson&&impJson.errmsg)||impResp.statusText||'Import failed'));\n"
        "            }\n"
        "            var d=impJson.data||{};\n"
        "            var ms=Math.max(1,Math.round(performance.now()-t0));\n"
        "            alert(isZh?('导入成功（共 '+(d.total||0)+' 条，耗时 '+ms+' ms）'):('Import success ('+(d.total||0)+' rows in '+ms+' ms)'));\n"
        "            location.reload();\n"
        "          }catch(err){\n"
        "            console.error(err);\n"
        "            alert((backupName?(isZh?'导入失败，已自动备份到 '+backupName+'\\n':'Import failed, backup saved to '+backupName+'\\n'):'')+(err&&err.message?err.message:err));\n"
        "          }finally{\n"
        "            if(btn){btn.disabled=false;btn.textContent=origTxt;}\n"
        "            inp.value='';\n"
        "          }\n"
        "        })();\n"
        "      },true);\n"
        "    })();\n"
        "    </script>\n"
        "    <script src=\"" + util::escapeHtml(cfg.adminAssetUrl) + "\"></script>\n"
        "  </body>\n"
        "</html>\n";
}

std::string renderRssXml(
    const Config& cfg,
    db::SqliteStore& store,
    const MarkdownRenderer& md,
    std::string_view path,
    std::string_view email,
    std::string_view userId,
    int limit,
    std::string_view requestServerOrigin
) {
    int safeLimit = std::clamp(limit, 1, 50);
    std::string siteUrl = !cfg.siteUrl.empty()
        ? cfg.siteUrl
        : (!cfg.serverUrl.empty() ? cfg.serverUrl : std::string(requestServerOrigin));
    while (!siteUrl.empty() && siteUrl.back() == '/') siteUrl.pop_back();

    auto comments = store.listRssComments(path, email, userId, safeLimit);

    std::unordered_set<std::string> uidSet;
    for (const auto& c : comments) {
        if (!c.userId.empty()) uidSet.insert(c.userId);
    }
    std::vector<std::string> uids(uidSet.begin(), uidSet.end());
    auto users = store.getUsersByIds(uids);
    std::unordered_map<std::string, std::string> displayNames;
    for (const auto& u : users) displayNames[u.objectId] = u.displayName;

    bool isReplies = path.empty() && (!email.empty() || !userId.empty());
    std::string title = !path.empty()
        ? (cfg.siteName + " Comments for " + std::string(path))
        : (cfg.siteName + (isReplies ? " Reply Comments" : " Recent Comments"));
    std::string desc = !path.empty()
        ? ("Recent comments for " + std::string(path) + ".")
        : (isReplies ? "Recent reply comments." : "Recent comments.");

    auto buildItemLink = [&](std::string_view cUrl, std::string_view id) -> std::string {
        if (cUrl.empty()) return siteUrl.empty() ? "" : (siteUrl + "#" + std::string(id));
        if (cUrl.starts_with("http://") || cUrl.starts_with("https://")) {
            return std::string(cUrl) + "#" + std::string(id);
        }
        std::string p(cUrl);
        while (p.starts_with("//")) p.erase(p.begin());
        if (!p.empty() && p.front() != '/') p.insert(p.begin(), '/');
        return siteUrl + p + "#" + std::string(id);
    };

    std::string xml;
    xml.reserve(1024 + comments.size() * 512);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    xml += "<rss version=\"2.0\">\n  <channel>\n";
    xml += "    <title>" + util::escapeXml(title) + "</title>\n";
    xml += "    <link>" + util::escapeXml(siteUrl) + "</link>\n";
    xml += "    <description>" + util::escapeXml(desc) + "</description>\n";
    xml += "    <pubDate>" + util::formatRfc1123Utc(util::nowEpochMs()) + "</pubDate>\n";

    for (const auto& c : comments) {
        std::string author = c.nick;
        if (auto it = displayNames.find(c.userId); it != displayNames.end() && !it->second.empty()) {
            author = it->second;
        }
        if (author.empty()) author = "Anonymous";

        std::string itemTitle = author + " commented" + (c.url.empty() ? "" : (" on " + c.url));
        std::string itemLink = buildItemLink(c.url, c.objectId);
        std::string rendered = md.render(c.comment);
        int64_t tsMs = util::parseTimestampMs(c.insertedAt);
        if (tsMs <= 0) tsMs = util::nowEpochMs();

        xml += "    <item>\n";
        xml += "      <guid isPermaLink=\"false\">" + util::escapeXml(c.objectId) + "</guid>\n";
        xml += "      <title>" + util::escapeXml(itemTitle) + "</title>\n";
        xml += "      <description>" + util::escapeXml(rendered) + "</description>\n";
        xml += "      <link>" + util::escapeXml(itemLink) + "</link>\n";
        xml += "      <pubDate>" + util::formatRfc1123Utc(tsMs) + "</pubDate>\n";
        xml += "    </item>\n";
    }

    xml += "  </channel>\n</rss>\n";
    return xml;
}

} // namespace xaline::waline
