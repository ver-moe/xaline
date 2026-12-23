#include "util/Locale.h"

#include <unordered_map>

#include "util/StringUtil.h"

namespace xaline::util {

namespace {

using LocaleTable = std::unordered_map<std::string_view, std::string_view>;

const std::unordered_map<std::string_view, LocaleTable>& getLocaleTables() {
    static const std::unordered_map<std::string_view, LocaleTable> kTables = [] {
        std::unordered_map<std::string_view, LocaleTable> t;

        LocaleTable en = {
            {"import data format not support!", "import data format not support!"},
            {"USER_EXIST", "USER_EXIST"},
            {"USER_NOT_EXIST", "USER_NOT_EXIST"},
            {"USER_REGISTERED", "USER_REGISTERED"},
            {"TOKEN_EXPIRED", "TOKEN_EXPIRED"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "TWO_FACTOR_AUTH_ERROR_DETAIL"},
            {"Duplicate Content", "Duplicate Content"},
            {"Comment too fast!", "Comment too fast!"},
            {"Comment too fast", "Comment too fast"},
            {"[{{name | safe}}] Registration Confirm Mail", "[{{name | safe}}] Registration Confirm Mail"},
            {"Please click <a href=\"{{url}}\">{{url}}<a/> to confirm registration, the link is valid for 1 hour. If you are not registering, please ignore this email.",
             "Please click <a href=\"{{url}}\">{{url}}</a> to confirm registration, the link is valid for 1 hour. If you are not registering, please ignore this email."},
            {"[{{name | safe}}] Reset Password", "[{{name | safe}}] Reset Password"},
            {"Please click <a href=\"{{url}}\">{{url}}</a> to login and change your password as soon as possible!",
             "Please click <a href=\"{{url}}\">{{url}}</a> to login and change your password as soon as possible!"},
            {"MAIL_SUBJECT", "Your comment on {{site.name | safe}} received a reply"},
            {"MAIL_TEMPLATE",
             "<div style='border-top:2px solid #12ADDB;box-shadow:0 1px 3px #AAAAAA;line-height:180%;padding:0 15px 12px;margin:50px auto;font-size:12px;'>"
             "<h2 style='border-bottom:1px solid #DDD;font-size:14px;font-weight:normal;padding:13px 0 10px 8px;'>"
             "Your comment on <a style='text-decoration:none;color: #12ADDB;' href='{{site.url}}' target='_blank'>{{site.name}}</a> received a reply</h2>"
             "{{parent.nick}}, you wrote:<div style='padding:0 12px 0 12px;margin-top:18px'>"
             "<div style='background-color: #f5f5f5;padding: 10px 15px;margin:18px 0;word-wrap:break-word;'>{{parent.comment | safe}}</div>"
             "<p><strong>{{self.nick}}</strong> replied:</p>"
             "<div style='background-color: #f5f5f5;padding: 10px 15px;margin:18px 0;word-wrap:break-word;'>{{self.comment | safe}}</div>"
             "<p><a style='text-decoration:none; color:#12addb' href='{{site.postUrl}}' target='_blank'>View full reply</a> or visit "
             "<a style='text-decoration:none; color:#12addb' href='{{site.url}}' target='_blank'>{{site.name}}</a>.</p><br/></div></div>"},
            {"MAIL_SUBJECT_ADMIN", "New comment on {{site.name | safe}}"},
            {"MAIL_TEMPLATE_ADMIN",
             "<div style='border-top:2px solid #12ADDB;box-shadow:0 1px 3px #AAAAAA;line-height:180%;padding:0 15px 12px;margin:50px auto;font-size:12px;'>"
             "<h2 style='border-bottom:1px solid #DDD;font-size:14px;font-weight:normal;padding:13px 0 10px 8px;'>"
             "New comment on <a style='text-decoration:none;color: #12ADDB;' href='{{site.url}}' target='_blank'>{{site.name}}</a></h2>"
             "<p><strong>{{self.nick}}</strong> wrote:</p>"
             "<div style='background-color: #f5f5f5;padding: 10px 15px;margin:18px 0;word-wrap:break-word;'>{{self.comment | safe}}</div>"
             "<p><a style='text-decoration:none; color:#12addb' href='{{site.postUrl}}' target='_blank'>View page</a></p><br/></div>"},
        };

        LocaleTable zhCN = {
            {"import data format not support!", "文件格式不支持"},
            {"USER_EXIST", "用户已存在"},
            {"USER_NOT_EXIST", "用户不存在"},
            {"USER_REGISTERED", "用户已注册"},
            {"TOKEN_EXPIRED", "密钥已过期"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "二步验证失败"},
            {"Duplicate Content", "发送的内容之前已经发过"},
            {"Comment too fast!", "评论太快啦，请慢点！"},
            {"Comment too fast", "评论太快啦，请慢点！"},
            {"[{{name | safe}}] Registration Confirm Mail", "【{{name | safe}}】注册确认邮件"},
            {"Please click <a href=\"{{url}}\">{{url}}<a/> to confirm registration, the link is valid for 1 hour. If you are not registering, please ignore this email.",
             "请点击 <a href=\"{{url}}\">{{url}}</a> 确认注册，链接有效时间为 1 个小时。如果不是你在注册，请忽略这封邮件。"},
            {"[{{name | safe}}] Reset Password", "【{{name | safe}}】重置密码"},
            {"Please click <a href=\"{{url}}\">{{url}}</a> to login and change your password as soon as possible!",
             "请尽快点击链接 <a href=\"{{url}}\">{{url}}</a> 登录并修改你的密码！"},
            {"MAIL_SUBJECT", "{{parent.nick | safe}}，『{{site.name | safe}}』上的评论收到了回复"},
            {"MAIL_TEMPLATE",
             "<div style='border-top:2px solid #12ADDB;box-shadow:0 1px 3px #AAAAAA;line-height:180%;padding:0 15px 12px;margin:50px auto;font-size:12px;'>"
             "<h2 style='border-bottom:1px solid #DDD;font-size:14px;font-weight:normal;padding:13px 0 10px 8px;'>"
             "您在<a style='text-decoration:none;color: #12ADDB;' href='{{site.url}}' target='_blank'>{{site.name}}</a>上的评论有了新的回复</h2>"
             "{{parent.nick}}同学，您曾发表评论：<div style='padding:0 12px 0 12px;margin-top:18px'>"
             "<div style='background-color: #f5f5f5;padding: 10px 15px;margin:18px 0;word-wrap:break-word;'>{{parent.comment | safe}}</div>"
             "<p><strong>{{self.nick}}</strong>回复说：</p>"
             "<div style='background-color: #f5f5f5;padding: 10px 15px;margin:18px 0;word-wrap:break-word;'>{{self.comment | safe}}</div>"
             "<p>您可以点击<a style='text-decoration:none; color:#12addb' href='{{site.postUrl}}' target='_blank'>查看回复的完整內容</a>，欢迎再次光临"
             "<a style='text-decoration:none; color:#12addb' href='{{site.url}}' target='_blank'>{{site.name}}</a>。</p><br/></div></div>"},
            {"MAIL_SUBJECT_ADMIN", "{{site.name | safe}} 上有新评论了"},
            {"MAIL_TEMPLATE_ADMIN",
             "<div style='border-top:2px solid #12ADDB;box-shadow:0 1px 3px #AAAAAA;line-height:180%;padding:0 15px 12px;margin:50px auto;font-size:12px;'>"
             "<h2 style='border-bottom:1px solid #DDD;font-size:14px;font-weight:normal;padding:13px 0 10px 8px;'>"
             "您在<a style='text-decoration:none;color: #12ADDB;' href='{{site.url}}' target='_blank'>{{site.name}}</a>上的文章有了新的评论</h2>"
             "<p><strong>{{self.nick}}</strong>回复说：</p>"
             "<div style='background-color: #f5f5f5;padding: 10px 15px;margin:18px 0;word-wrap:break-word;'>{{self.comment | safe}}</div>"
             "<p>您可以点击<a style='text-decoration:none; color:#12addb' href='{{site.postUrl}}' target='_blank'>查看回复的完整內容</a></p><br/></div>"},
        };

        LocaleTable zhTW = {
            {"import data format not support!", "文件格式不支持"},
            {"USER_EXIST", "用戶已存在"},
            {"USER_NOT_EXIST", "用戶不存在"},
            {"USER_REGISTERED", "用戶已註冊"},
            {"TOKEN_EXPIRED", "密鑰已過期"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "二步驗證失敗"},
            {"Duplicate Content", "發送的內容之前已經發過"},
            {"Comment too fast!", "評論太快啦，請慢點！"},
            {"Comment too fast", "評論太快啦，請慢點！"},
        };

        LocaleTable ja = {
            {"USER_EXIST", "ユーザーは既に存在します"},
            {"USER_NOT_EXIST", "ユーザーが存在しません"},
            {"USER_REGISTERED", "ユーザーは既に登録されています"},
            {"TOKEN_EXPIRED", "トークンの有効期限が切れました"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "二段階認証に失敗しました"},
            {"Duplicate Content", "重複した内容です"},
            {"Comment too fast!", "コメントの投稿が速すぎます！"},
            {"Comment too fast", "コメントの投稿が速すぎます！"},
        };

        LocaleTable ko = {
            {"USER_EXIST", "사용자가 이미 존재합니다"},
            {"USER_NOT_EXIST", "사용자가 존재하지 않습니다"},
            {"USER_REGISTERED", "이미 등록된 사용자입니다"},
            {"TOKEN_EXPIRED", "토큰이 만료되었습니다"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "2단계 인증 실패"},
            {"Duplicate Content", "중복된 내용입니다"},
            {"Comment too fast!", "댓글을 너무 빠르게 작성하고 있습니다!"},
            {"Comment too fast", "댓글을 너무 빠르게 작성하고 있습니다!"},
        };

        LocaleTable de = {
            {"USER_EXIST", "Benutzer existiert bereits"},
            {"USER_NOT_EXIST", "Benutzer existiert nicht"},
            {"USER_REGISTERED", "Benutzer bereits registriert"},
            {"TOKEN_EXPIRED", "Token ist abgelaufen"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "Fehler bei der Zwei-Faktor-Authentifizierung"},
            {"Duplicate Content", "Doppelter Inhalt"},
            {"Comment too fast!", "Kommentar zu schnell!"},
            {"Comment too fast", "Kommentar zu schnell"},
        };

        LocaleTable fr = {
            {"USER_EXIST", "L'utilisateur existe déjà"},
            {"USER_NOT_EXIST", "L'utilisateur n'existe pas"},
            {"USER_REGISTERED", "Utilisateur déjà enregistré"},
            {"TOKEN_EXPIRED", "Le jeton a expiré"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "Échec de la double authentification"},
            {"Duplicate Content", "Contenu en double"},
            {"Comment too fast!", "Commentaire trop rapide !"},
            {"Comment too fast", "Commentaire trop rapide"},
        };

        LocaleTable es = {
            {"USER_EXIST", "El usuario ya existe"},
            {"USER_NOT_EXIST", "El usuario no existe"},
            {"USER_REGISTERED", "Usuario ya registrado"},
            {"TOKEN_EXPIRED", "El token ha expirado"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "Error de autenticación de dos factores"},
            {"Duplicate Content", "Contenido duplicado"},
            {"Comment too fast!", "¡Comentario demasiado rápido!"},
            {"Comment too fast", "Comentario demasiado rápido"},
        };

        LocaleTable ru = {
            {"USER_EXIST", "Пользователь уже существует"},
            {"USER_NOT_EXIST", "Пользователь не существует"},
            {"USER_REGISTERED", "Пользователь уже зарегистрирован"},
            {"TOKEN_EXPIRED", "Срок действия токена истёк"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "Ошибка двухфакторной аутентификации"},
            {"Duplicate Content", "Повторяющееся сообщение"},
            {"Comment too fast!", "Слишком частые комментарии!"},
            {"Comment too fast", "Слишком частые комментарии"},
        };

        LocaleTable ptBR = {
            {"USER_EXIST", "Usuário já existe"},
            {"USER_NOT_EXIST", "Usuário não existe"},
            {"USER_REGISTERED", "Usuário já registrado"},
            {"TOKEN_EXPIRED", "Token expirado"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "Falha na autenticação de dois fatores"},
            {"Duplicate Content", "Conteúdo duplicado"},
            {"Comment too fast!", "Comentário muito rápido!"},
            {"Comment too fast", "Comentário muito rápido"},
        };

        LocaleTable ar = {
            {"USER_EXIST", "المستخدم موجود بالفعل"},
            {"USER_NOT_EXIST", "المستخدم غير موجود"},
            {"USER_REGISTERED", "المستخدم مسجَّل بالفعل"},
            {"TOKEN_EXPIRED", "انتهت صلاحية رمز الدخول"},
            {"TWO_FACTOR_AUTH_ERROR_DETAIL", "فشل التحقق بخطوتين"},
            {"Duplicate Content", "محتوى مكرر"},
            {"Comment too fast!", "تعليقاتك متتالية بسرعة كبيرة"},
            {"Comment too fast", "تعليقاتك متتالية بسرعة كبيرة"},
        };

        LocaleTable id = {
            {"USER_EXIST", "Pengguna sudah ada"},
            {"USER_NOT_EXIST", "Pengguna tidak ada"},
            {"USER_REGISTERED", "Pengguna sudah terdaftar"},
            {"TOKEN_EXPIRED", "Token kedaluwarsa"},
            {"Duplicate Content", "Konten duplikat"},
            {"Comment too fast!", "Komentar terlalu cepat!"},
            {"Comment too fast", "Komentar terlalu cepat"},
        };

        LocaleTable it = {
            {"USER_EXIST", "L'utente esiste già"},
            {"USER_NOT_EXIST", "L'utente non esiste"},
            {"USER_REGISTERED", "Utente già registrato"},
            {"TOKEN_EXPIRED", "Token scaduto"},
            {"Duplicate Content", "Contenuto duplicato"},
            {"Comment too fast!", "Commento troppo veloce!"},
            {"Comment too fast", "Commento troppo veloce"},
        };

        LocaleTable vi = {
            {"USER_EXIST", "Người dùng đã tồn tại"},
            {"USER_NOT_EXIST", "Người dùng không tồn tại"},
            {"USER_REGISTERED", "Người dùng đã đăng ký"},
            {"TOKEN_EXPIRED", "Mã đã hết hạn"},
            {"Duplicate Content", "Nội dung trùng lặp"},
            {"Comment too fast!", "Bình luận quá nhanh!"},
            {"Comment too fast", "Bình luận quá nhanh"},
        };

        t["en"] = en;
        t["en-us"] = en;
        t["zh"] = zhCN;
        t["zh-cn"] = zhCN;
        t["zh-tw"] = zhTW;
        t["zh-hk"] = zhTW;
        t["ja"] = ja;
        t["ja-jp"] = ja;
        t["jp"] = ja;
        t["jp-jp"] = ja;
        t["ko"] = ko;
        t["ko-kr"] = ko;
        t["de"] = de;
        t["de-de"] = de;
        t["fr"] = fr;
        t["fr-fr"] = fr;
        t["es"] = es;
        t["es-mx"] = es;
        t["es-es"] = es;
        t["ru"] = ru;
        t["ru-ru"] = ru;
        t["pt"] = ptBR;
        t["pt-br"] = ptBR;
        t["ar"] = ar;
        t["ar-eg"] = ar;
        t["id"] = id;
        t["id-id"] = id;
        t["it"] = it;
        t["it-it"] = it;
        t["vi"] = vi;
        t["vi-vn"] = vi;
        return t;
    }();
    return kTables;
}

} // namespace

std::string localize(std::string_view key, std::string_view lang) {
    const auto& tables = getLocaleTables();
    std::string normLang = toLower(lang.empty() ? "en-us" : lang);

    if (auto lit = tables.find(normLang); lit != tables.end()) {
        if (auto mit = lit->second.find(key); mit != lit->second.end()) {
            return std::string(mit->second);
        }
    }
    if (auto enIt = tables.find("en-us"); enIt != tables.end()) {
        if (auto mit = enIt->second.find(key); mit != enIt->second.end()) {
            return std::string(mit->second);
        }
    }
    return std::string(key);
}

std::string localizeAndRender(
    std::string_view key,
    std::string_view lang,
    const std::unordered_map<std::string, std::string>& vars,
    bool escapeHtml
) {
    std::string tpl = localize(key, lang);
    return renderTemplate(tpl, vars, escapeHtml);
}

} // namespace xaline::util
