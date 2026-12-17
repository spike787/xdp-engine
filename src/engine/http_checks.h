// SPDX-License-Identifier: MIT
#ifndef HTTP_CHECKS_H
#define HTTP_CHECKS_H

// The checks for the attack types beyond the first eight (http_classifier.h
// runs them). Each takes one decoded value and returns why it looks like
// that attack, or "", and sets `score`: httpscore::kStrong (10, blocks on
// its own) or kWeak (5, needs a second sign within the minute).
//
//   ssti           server-side template and expression injection: Jinja2,
//                  Twig, Freemarker, Velocity, ERB, Smarty, Spring SpEL,
//                  Struts OGNL, Java EL; and Java classes from CRS 944130
//   xxe            XML external entities and XInclude
//   nosqli         MongoDB query operators where a value should be:
//                  "user[$ne]=", {"$where": ...}
//   php            PHP code: "<?php", calls of functions that run commands
//                  or code, CRS 933150's function names, uploads of .php
//   deserialization  serialized objects: Java, .NET, PHP, Python pickle,
//                  YAML tags, Ruby Marshal, Fastjson/Json.NET type hints;
//                  strong when a known gadget class is inside
//   redirect       open redirects: a redirect parameter sending the
//                  browser to another site with a parser trick
//   crlf           CR or LF followed by a header or a request line:
//                  response splitting and request smuggling through a value
//
// Plain text that merely mentions these things ("how to use eval()") is
// what search boxes hold; the classifier scores findings in free-text
// arguments low.

#include <re2/re2.h>

#include <cctype>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "web_data.h"

namespace httpscore {
constexpr int kStrong = 10;  // blocks on its own
constexpr int kWeak = 5;     // needs another sign within the minute
constexpr int kFreeText = 3; // any finding in a free-text argument
}  // namespace httpscore

namespace httpcheck {

inline std::string lower(std::string_view s) {
    std::string out(s);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// RE2s compiled once. Case-insensitive.
struct Patterns {
    RE2::Options opt;
    std::unique_ptr<RE2> ssti_probe, ssti_strong, twig_filter, erb, xxe_entity, xxe_xinclude, php_tag, php_complex,
        php_serial, crlf, nosql_name, nosql_value, redirect_trick, java_magic_hex, xss_tag_event, xss_js_call,
        sql_extra;
    Patterns() {
        opt.set_case_sensitive(false);
        opt.set_log_errors(false);
        auto c = [&](const char* p) { return std::make_unique<RE2>(p, opt); };
        // {{7*7}} ${7*7} #{7*7} <%= 7*7 %> ${{7*7}} *{7*7} @(7*7) {{=7*7}}
        ssti_probe = c(R"((?:\{\{=?|\$\{\{?|#\{|\*\{|@\(|<%=)\s*\d+\s*[*+]\s*['"]?\d+['"]?\s*(?:\}\}?|\)|%>)|)"
                       // the template's own objects, asked for by name
                       R"(\{\{\s*(?:self|request|config|app|_self|settings|g|session)\s*\}\}|\{\$smarty\.version\}|)"
                       R"(\{%\s*(?:for|set|import|include|extends|macro|debug)\b[^%]*%\})");
        ssti_strong = c(
            R"(__(?:class|mro|subclasses|globals|builtins|import|init|base|bases)__|)"
            R"((?:\$|#|%)\{\s*(?:T\s*\(|\(#|@|new\s+java)|T\s*\(\s*java\.lang\.|)"
            R"(@java\.lang\.\w+@|#_memberaccess|#context\[|ognlcontext|\.getclass\(\)\.forname|)"
            R"(getruntime\(\)\.exec|new\s+java\.lang\.processbuilder|)"
            R"(freemarker\.template\.utility\.(?:execute|objectconstructor|jythonruntime)|<#assign|)"
            R"(#set\s*\(\s*\$\w+\s*=.*(?:getclass|forname|runtime)|\$class\.inspect|)"
            R"(\{(?:php|/php)\}|\{(?:system|exec|passthru|shell_exec)\s*\(|_self\.env\.|)"
            R"(registerundefinedfiltercallback|\{\{\s*(?:lipsum|cycler|joiner|namespace|config|request|self)\b[.\[|]|)"
            // Python reached through a template: Jinja's attribute form,
            // Mako's self.module, os.system(), config.items()
            R"(\.(?:mro|subclasses|base)\s*\(\s*\)|\.class\.(?:mro|base|bases|forname)\b|)"
            R"(\$\{\s*self\.(?:module|template|context|attr)\b|\bos\.(?:system|popen|exec\w*|spawn\w*)\s*\(|)"
            R"(\bconfig\.(?:items|iteritems)\s*\(|\bdump\s*\(\s*app\s*\)|\bapp\.request\.(?:server|query|headers)\b)");
        // Twig and Jinja filters that run commands: ['id']|filter('system')
        twig_filter = c(R"(\|\s*(?:filter|map|sort|reduce)\s*\(\s*['"]?(?:system|exec|passthru|shell_exec|popen)\b)");
        erb = c(R"(<%=?\s*(?:system|exec|`|%x|IO\.popen|Open3|File\.(?:open|read)|eval|Kernel\.))");
        xxe_entity = c(R"(<!ENTITY\s+(?:%\s*)?[\w.-]+\s+(?:SYSTEM|PUBLIC)\b|<!ENTITY\s+%)");
        xxe_xinclude = c(R"(<\w*:?include\s[^>]*xmlns(?::\w+)?\s*=\s*['"]http://www\.w3\.org/2001/XInclude|<xi:include\b)");
        php_tag = c(R"(<\?(?:php\b|=))");
        // ${@print(md5(1))} ${${eval(...)}}
        php_complex = c(R"(\$\{\s*@?\s*(?:\$\{|[a-z_]+\s*\())");
        // O:8:"stdClass":1:{ C:11:"ArrayObject":
        php_serial = c(R"((?:^|[;{(\s])[OC]:\+?\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{)");
        // A header a response or request could carry, or a request or
        // status line, right after a line break. (Not any "Word:": text
        // people type has those.)
        crlf = c(R"([\r\n][ \t]*(?:(?:set-cookie|location|content-(?:type|length|security-policy|disposition)|)"
                 R"(transfer-encoding|host|refresh|connection|cache-control|cookie|x-[a-z0-9-]+|)"
                 R"(access-control-[a-z-]+)[ \t]*:|(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH)\s+\S+\s+HTTP/|)"
                 R"(HTTP/1\.[01]\s+\d{3}))");
        // user[$ne]=, password[$gt]=, [$regex], [$where]
        nosql_name = c(R"(\[\s*\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|elemmatch|or|and|not|nor|all|size|type|mod|text|function|accumulator)\s*\])");
        // a value that is itself a Mongo operator object or a $where body
        nosql_value = c(R"(\{\s*['"]?\$(?:ne|gt|gte|lt|regex|where|nin|exists|expr|function)['"]?\s*:|)"
                        R"((?:^|[\s,'"])\$(?:where|or|and|nor|regex|function|expr)\s*:\s*['"\[{]|)"
                        R"(['"]\s*;\s*(?:return|sleep\s*\(|while\s*\()|\breturn\s*\(\s*true\s*\)|)"
                        R"(\|\|\s*['"]?1['"]?\s*==\s*['"]?1|this\.\w+\.match\s*\(|)"
                        R"(\bdb\.\w+\.(?:insert|find|update|remove|drop|mapreduce|aggregate)\w*\s*\()");
        // //evil.com with a backslash, a tab, or extra slashes in front; or
        // https://good@evil
        redirect_trick = c(R"(^\s*(?:/[\\\t]|\\[\\/]|/{3,}|/%09/|/\t/|https?:[\\/]?\\|https?:/(?:[^/]|$)|https?://[^/@?#]*@)|^\s*//[^/]+@|)"
                           // https:evil (no slashes: browsers still go there); a
                           // leading "/" in front of a URL or a script, to pass a
                           // "starts with /" test
                           R"(^\s*https?:[^/\\\s]|^\s*/+\s*(?:https?:|javascript:|data:)|)"
                           // a host written as one number or in hex: hides where it goes
                           R"(^\s*(?:https?:)?//(?:[^/@?#]*@)?(?:0x[0-9a-f]+|\d{8,10}|(?:0x[0-9a-f]{1,2}\.){3}0x[0-9a-f]{1,2})(?:[/:?#]|$))");
        java_magic_hex = c(R"(^\s*aced0005)");
        // A tag with any on...= attribute (browsers ignore unknown events,
        // the probe is still XSS); script calls after a quote breaks out of
        // a JavaScript string: '-alert(1)//
        xss_tag_event = c(R"(<[a-z][\w:-]*[\s/][^>]*?\bon[a-z]{3,}\s*=)");
        xss_js_call = c(R"((?:^|['"`;])\s*[-+*/%|&,;)]*\s*(?:alert|prompt|confirm|print)\s*(?:\(\s*(?:\d|document|window|origin|['"`)])|`)|)"
                        R"(\[\s*['"`](?:alert|prompt|confirm|eval)['"`]\s*\]\s*\()");
        // SQL that no ordinary value has: time delays after SQL syntax,
        // MSSQL and MySQL commands that reach files and the shell
        sql_extra = c(R"((?:\b(?:and|or|select|union|where|having|if|then)\b|[;'"()=,|&])\s*\(*\s*)"
                      R"((?:benchmark|sleep|pg_sleep|dbms_lock\.sleep|dbms_pipe\.receive_message|randomblob)\s*\(|)"
                      R"(\bwaitfor\s+(?:delay|time)\s+['"]|\bxp_cmdshell\b|\bexec(?:ute)?\s+master\.|)"
                      R"(\bbackup\s+database\b|\bbulk\s+insert\b|\bopenrowset\s*\(|\bsp_oacreate\b|)"
                      R"(\binto\s+(?:out|dump)file\b|\bload_file\s*\(|\bfrom\s+information_schema\.|\bsysobjects\b)");
    }
};
inline const Patterns& patterns() {
    static const Patterns p;
    return p;
}

// Base64 (standard or URL alphabet, padding optional) -> bytes; stops at
// the first character outside the alphabet. At most `limit` bytes out.
inline std::string base64_decode(std::string_view s, std::size_t limit = 64 * 1024) {
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };
    std::string out;
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : s) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = val(c);
        if (v < 0 || out.size() >= limit) break;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>((acc >> bits) & 0xff);
        }
    }
    return out;
}

inline std::string hex_decode(std::string_view s, std::size_t limit = 64 * 1024) {
    std::string out;
    for (std::size_t i = 0; i + 1 < s.size() && out.size() < limit; i += 2) {
        int h = httpnorm::hexval(s[i]), l = httpnorm::hexval(s[i + 1]);
        if (h < 0 || l < 0) break;
        out += static_cast<char>(h * 16 + l);
    }
    return out;
}

// JavaScript string escapes undone: \u0065 \x65 \145 -> e. What a
// browser's script engine sees in a string an attacker wrote.
inline std::string js_unescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); i++) {
        if (s[i] != '\\' || i + 1 >= s.size()) {
            out += s[i];
            continue;
        }
        const char n = s[i + 1];
        if (n == 'u' && i + 5 < s.size()) {
            uint32_t cp = 0;
            bool ok = true;
            for (int k = 2; k < 6; k++) {
                const int h = httpnorm::hexval(s[i + k]);
                ok = ok && h >= 0;
                cp = cp * 16 + static_cast<uint32_t>(h < 0 ? 0 : h);
            }
            if (ok) {
                httpnorm::append_utf8(out, cp);
                i += 5;
                continue;
            }
        } else if (n == 'x' && i + 3 < s.size() && httpnorm::hexval(s[i + 2]) >= 0 && httpnorm::hexval(s[i + 3]) >= 0) {
            out += static_cast<char>(httpnorm::hexval(s[i + 2]) * 16 + httpnorm::hexval(s[i + 3]));
            i += 3;
            continue;
        } else if (n >= '0' && n <= '7' && i + 3 < s.size() && s[i + 2] >= '0' && s[i + 2] <= '7' && s[i + 3] >= '0' &&
                   s[i + 3] <= '7') {
            out += static_cast<char>((n - '0') * 64 + (s[i + 2] - '0') * 8 + (s[i + 3] - '0'));
            i += 3;
            continue;
        }
        out += s[i];
    }
    return out;
}

// Cross-site scripting libinjection doesn't flag: a tag with any event
// attribute, a script call after a quote breaks out of a JavaScript string,
// and either after JavaScript escapes are undone.
inline std::string xss_extra(const std::string& v) {
    if (v.size() < 6) return "";
    const auto& p = patterns();
    auto check = [&](const std::string& s) -> std::string {
        if (s.find('<') != std::string::npos && RE2::PartialMatch(s, *p.xss_tag_event)) return "tag with an event attribute";
        if (RE2::PartialMatch(s, *p.xss_js_call)) return "script call after a quote";
        return "";
    };
    if (auto why = check(v); !why.empty()) return why;
    if (v.find('\\') != std::string::npos) {
        if (auto why = check(js_unescape(v)); !why.empty()) return why + " (JavaScript escapes)";
    }
    return "";
}

// SQL injection libinjection misses: time delays after SQL syntax, and
// commands that reach files and the shell.
inline std::string sql_extra(const std::string& v) {
    if (v.size() < 8) return "";
    if (RE2::PartialMatch(v, *patterns().sql_extra)) return "SQL delay or command";
    return "";
}

// ---------------------------------------------------------------- SSTI

inline std::string ssti(const std::string& v, int& score, const WebData* data = nullptr) {
    score = httpscore::kStrong;
    if (v.size() < 4) return "";
    const auto& p = patterns();
    // Every pattern below needs one of these characters or words; most
    // values ("dark", "price", a session id) have none.
    bool may = v.find_first_of("{(<_|@$[#") != std::string::npos;
    if (!may) {
        const std::string l = lower(v);
        may = l.find("ognl") != std::string::npos || l.find("freemarker") != std::string::npos ||
              l.find("registerundefined") != std::string::npos;
    }
    if (may && RE2::PartialMatch(v, *p.ssti_strong)) return "template or expression code";
    if (may && RE2::PartialMatch(v, *p.twig_filter)) return "template filter running a command";
    if (may && RE2::PartialMatch(v, *p.erb)) return "ERB code";
    // Every Core Rule Set Java entry has one of these words
    // (tests/test_web_depth.cpp checks); most values have none, and skip
    // the list.
    std::string lv;
    if (data && !data->java_classes.empty()) {
        lv = lower(v);
        if (lv.find("java") == std::string::npos && lv.find("com.") == std::string::npos &&
            lv.find("freemarker") == std::string::npos && lv.find("classloader") == std::string::npos &&
            lv.find("declaredclass") == std::string::npos && lv.find("org.") == std::string::npos &&
            lv.find("ognl") == std::string::npos && lv.find("propertyutils") == std::string::npos &&
            lv.find("sun.") == std::string::npos) {
            lv.clear();
        }
    }
    if (!lv.empty()) {
        for (const auto& cls : data->java_classes) {
            if (lv.find(cls) == std::string::npos) continue;
            // Classes that run things or reach other objects: strong.
            for (const char* strong : {"runtime", "processbuilder", "java.lang.reflect", "classloader", "initialcontext",
                                       "javax.script", "xwork2", "freemarker.template", "objectinputstream",
                                       "java.lang.process", "java.lang.system", "java.lang.class"}) {
                if (cls.find(strong) != std::string::npos) return "Java class " + cls;
            }
            score = httpscore::kWeak;
            return "Java class " + cls;
        }
    }
    if (may && RE2::PartialMatch(v, *p.ssti_probe)) {
        score = httpscore::kWeak;  // a probe: harmless itself, the first step of every SSTI scan
        return "template arithmetic probe";
    }
    return "";
}

// ----------------------------------------------------------------- XXE

inline std::string xxe(const std::string& v, int& score) {
    score = httpscore::kStrong;
    if (v.size() < 10 || v.find('<') == std::string::npos) return "";
    const auto& p = patterns();
    if (RE2::PartialMatch(v, *p.xxe_entity)) return "external XML entity";
    if (RE2::PartialMatch(v, *p.xxe_xinclude)) return "XInclude";
    // Entities defined in terms of each other (the "billion laughs"):
    // weak, as some documents define a few entities of their own.
    int n = 0;
    for (std::size_t i = v.find("<!ENTITY"); i != std::string::npos; i = v.find("<!ENTITY", i + 8)) n++;
    if (n >= 3) {
        score = httpscore::kWeak;
        return std::to_string(n) + " XML entities";
    }
    return "";
}

// --------------------------------------------------------------- NoSQL

// `name`: an argument name ("user[$ne]"); `value`: its value.
inline std::string nosqli_name(const std::string& name) {
    if (name.find('$') == std::string::npos) return "";
    if (RE2::PartialMatch(name, *patterns().nosql_name)) return "Mongo operator in " + name;
    return "";
}
inline std::string nosqli_value(const std::string& v) {
    if (v.size() < 4) return "";
    if (RE2::PartialMatch(v, *patterns().nosql_value)) return "Mongo operator or $where code";
    return "";
}
// A JSON body key that is a Mongo operator. "$where" and "$function" run
// JavaScript: strong. The others are weak: some APIs take Mongo queries
// from their clients on purpose.
inline std::string nosqli_key(const std::string& key, int& score) {
    if (key.size() < 3 || key[0] != '$') return "";
    static const char* const kStrongOps[] = {"$where", "$function", "$accumulator"};
    static const char* const kOps[] = {"$ne", "$gt", "$gte", "$lt", "$lte", "$nin", "$in", "$regex",
                                       "$exists", "$expr", "$or", "$and", "$not", "$nor", "$eq"};
    const std::string k = lower(key);
    for (const char* o : kStrongOps) {
        if (k == o) {
            score = httpscore::kStrong;
            return "JSON key " + k;
        }
    }
    for (const char* o : kOps) {
        if (k == o) {
            score = httpscore::kWeak;
            return "JSON key " + k;
        }
    }
    return "";
}

// ----------------------------------------------------------------- PHP

// Functions that run commands or code, or write files: a call of one in
// a request value is code injection.
inline bool php_exec_function(const std::string& f) {
    static const char* const kFns[] = {
        "system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec", "eval", "assert",
        "create_function", "call_user_func", "call_user_func_array", "preg_replace", "phpinfo",
        "file_put_contents", "fwrite", "fputs", "file_get_contents", "readfile", "highlight_file", "show_source",
        "base64_decode", "gzinflate", "gzuncompress", "str_rot13", "unserialize", "include", "require",
        "include_once", "require_once", "move_uploaded_file", "putenv", "ini_set", "dl", "symlink",
        "curl_exec", "fsockopen", "pfsockopen", "array_map", "usort", "uasort", "array_filter", "ob_start",
    };
    for (const char* x : kFns) {
        if (f == x) return true;
    }
    return false;
}

inline std::string php(const std::string& v, int& score, const WebData* data = nullptr) {
    score = httpscore::kStrong;
    if (v.size() < 4) return "";
    const auto& p = patterns();
    if (RE2::PartialMatch(v, *p.php_tag)) return "<?php";
    if (RE2::PartialMatch(v, *p.php_complex)) return "${ } code";
    // NAME( or NAME /**/ ( after something that isn't part of a word
    const std::string lv = lower(v);
    std::string weak;
    for (std::size_t i = 0; i < lv.size(); i++) {
        if (!(std::isalpha(static_cast<unsigned char>(lv[i])) || lv[i] == '_')) continue;
        if (i > 0 && (std::isalnum(static_cast<unsigned char>(lv[i - 1])) || lv[i - 1] == '_' || lv[i - 1] == '$' ||
                      lv[i - 1] == '.' || lv[i - 1] == '-')) {
            continue;
        }
        std::size_t j = i;
        while (j < lv.size() && (std::isalnum(static_cast<unsigned char>(lv[j])) || lv[j] == '_')) j++;
        const std::string word = lv.substr(i, j - i);
        std::size_t k = j;
        while (k < lv.size()) {
            if (lv[k] == ' ' || lv[k] == '\t') k++;
            else if (lv.compare(k, 2, "/*") == 0) {
                auto e = lv.find("*/", k + 2);
                k = e == std::string::npos ? lv.size() : e + 2;
            } else break;
        }
        i = j;
        if (k >= lv.size() || lv[k] != '(') continue;
        if (php_exec_function(word)) return word + "()";
        if (weak.empty() && data && data->php_functions.count(word)) weak = word + "()";
    }
    if (!weak.empty()) {
        score = httpscore::kWeak;
        return weak;
    }
    return "";
}

// An uploaded file whose name makes the server run it as PHP.
inline std::string php_upload(const std::string& filename) {
    const std::string f = lower(filename);
    static const char* const kExt[] = {".php", ".phtml", ".pht", ".phar", ".php3", ".php4", ".php5", ".php7",
                                       ".php8", ".phps", ".pgif", ".shtml", ".htaccess", ".user.ini"};
    for (const char* x : kExt) {
        const std::size_t n = std::strlen(x);
        // "shell.php", also "shell.php.jpg" (Apache runs it as PHP)
        for (std::size_t p = f.find(x); p != std::string::npos; p = f.find(x, p + 1)) {
            if (p + n == f.size() || f[p + n] == '.') return "upload of " + filename;
        }
    }
    return "";
}

// ------------------------------------------------------ deserialization

// Classes that turn deserializing into running code (ysoserial,
// ysoserial.net, marshalsec, and the usual Python and Ruby ones).
inline const char* gadget_in(std::string_view bytes) {
    static const char* const kGadgets[] = {
        "InvokerTransformer", "ChainedTransformer", "InstantiateTransformer", "InstantiateFactory",
        "TemplatesImpl", "AnnotationInvocationHandler", "BadAttributeValueExpException", "BeanComparator",
        "LazyMap", "TiedMapEntry", "JdbcRowSetImpl", "ProcessBuilder", "java.lang.Runtime", "ysoserial",
        "MethodClosure", "ConvertedClosure", "NativeJavaObject", "com.mchange.v2.c3p0", "URLClassLoader",
        "ScriptEngineManager", "ObjectFactory", "JNDIConnectionPool", "ObjectDataProvider", "TypeConfuseDelegate",
        "TextFormattingRunProperties", "WindowsIdentity", "System.Diagnostics.Process", "PSObject",
        "ActivitySurrogateSelector", "SessionSecurityToken", "RolePrincipal", "DataSet",
        "Gem::Requirement", "Gem::Installer", "Gem::RequestSet", "Gem::StubSpecification", "Net::WriteAdapter",
        "Net::BufferedIO", "ActiveSupport::Deprecation::DeprecatedInstanceVariableProxy",
    };
    for (const char* g : kGadgets) {
        if (bytes.find(g) != std::string_view::npos) return g;
    }
    return nullptr;
}

inline std::string deserialization(const std::string& v, int& score) {
    score = httpscore::kStrong;
    if (v.size() < 6) return "";
    const auto& p = patterns();
    auto with_gadget = [&](const std::string& what, std::string_view bytes) -> std::string {
        if (const char* g = gadget_in(bytes)) return what + " with " + g;
        score = httpscore::kWeak;
        return what;
    };
    const auto start = v.find_first_not_of(" \t\"");
    if (start == std::string::npos) return "";
    std::string_view s(v);
    s.remove_prefix(start);
    // Java: AC ED 00 05, as bytes, Base64 ("rO0AB") or hex.
    if (s.size() >= 4 && static_cast<unsigned char>(s[0]) == 0xac && static_cast<unsigned char>(s[1]) == 0xed &&
        s[2] == 0 && s[3] == 5) {
        return with_gadget("Java serialized object", s);
    }
    if (s.rfind("rO0AB", 0) == 0) return with_gadget("Java serialized object", base64_decode(s));
    if (RE2::PartialMatch(re2::StringPiece(s.data(), s.size()), *p.java_magic_hex)) return with_gadget("Java serialized object", hex_decode(s));
    // .NET BinaryFormatter (Base64 of 00 01 00 00 00 FF FF FF FF)
    if (s.rfind("AAEAAAD/////", 0) == 0) return with_gadget(".NET serialized object", base64_decode(s));
    // Python pickle: protocol 2-5 begins 80 02..05 ("gAJ" .. "gAW" in
    // Base64); protocol 0 with a GLOBAL opcode ("cos\nsystem"). Pickles
    // are only dangerous with a callable that runs things in them.
    auto pickle_runs = [](std::string_view b) {
        const bool module = b.find("posix") != std::string_view::npos || b.find("nt\n") != std::string_view::npos ||
                            b.find("os\n") != std::string_view::npos || b.find("\x02os") != std::string_view::npos ||
                            b.find("subprocess") != std::string_view::npos || b.find("builtins") != std::string_view::npos ||
                            b.find("__builtin__") != std::string_view::npos;
        const bool call = b.find("system") != std::string_view::npos || b.find("popen") != std::string_view::npos ||
                          b.find("check_output") != std::string_view::npos || b.find("eval") != std::string_view::npos ||
                          b.find("exec") != std::string_view::npos || b.find("Popen") != std::string_view::npos;
        return module && call;
    };
    if (s.size() >= 4 && static_cast<unsigned char>(s[0]) == 0x80 && s[1] >= 2 && s[1] <= 5 && pickle_runs(s)) {
        return "Python pickle running a command";
    }
    if (s.rfind("gA", 0) == 0 && s.size() >= 3 && std::strchr("JNRSTUVW", s[2])) {
        if (pickle_runs(base64_decode(s))) return "Python pickle running a command";
    }
    if ((s.rfind("cos\n", 0) == 0 || s.rfind("cposix\n", 0) == 0 || s.rfind("csubprocess\n", 0) == 0 ||
         s.rfind("c__builtin__\n", 0) == 0) &&
        pickle_runs(s)) {
        return "Python pickle running a command";
    }
    // Ruby Marshal 04 08 ("BAh" in Base64): Rails sessions look like this
    // too, so only with a gadget inside.
    if (s.rfind("BAh", 0) == 0) {
        const std::string b = base64_decode(s);
        if (const char* g = gadget_in(b)) return std::string("Ruby Marshal with ") + g;
    }
    // PHP: O:8:"stdClass":1:{...}. An object (not an array or string) in
    // a request is the first step of PHP object injection.
    if (RE2::PartialMatch(v, *p.php_serial)) return "PHP serialized object";
    const std::string lv = lower(v);
    // YAML tags that build objects (PyYAML, SnakeYAML)
    for (const char* tag : {"!!python/object", "!!python/name", "!!python/module", "!!javax.script",
                            "!!java.net.url", "!!com.sun.rowset", "!!org.springframework", "!ruby/object"}) {
        if (lv.find(tag) != std::string::npos) return std::string("YAML tag ") + tag;
    }
    // Fastjson "@type" and Json.NET "$type" naming a class that runs code.
    for (const char* key : {"\"@type\"", "\"$type\""}) {
        if (lv.find(key) == std::string::npos) continue;
        if (const char* g = gadget_in(v)) return std::string(key) + " " + g;
        for (const char* pkg : {"com.sun.", "java.", "javax.", "org.apache.", "com.mchange", "system.windows",
                                "system.diagnostics", "system.management"}) {
            if (lv.find(pkg) != std::string::npos) return std::string(key) + " naming " + pkg;
        }
    }
    return "";
}

// ------------------------------------------------------------- redirect

inline bool is_redirect_param(const std::string& name) {
    static const char* const kNames[] = {
        "redirect", "redirect_url", "redirecturl", "redirect_to", "redirectto", "redir", "return", "return_to",
        "returnto", "returnurl", "return_url", "returnpath", "next", "nexturl", "next_url", "url", "dest",
        "destination", "continue", "goto", "target", "forward", "forward_url", "out", "to", "link", "go", "r",
        "u", "callback", "callback_url", "success_url", "failure_url", "checkout_url", "rurl", "ref", "jump",
        "back", "backurl", "back_url", "location", "page", "view", "login_url", "logout_url", "service",
    };
    const std::string n = lower(name);
    for (const char* k : kNames) {
        if (n == k) return true;
    }
    return false;
}

// `host`: the request's own Host ("" when not known). Only tricks score:
// a plain URL to another site in a redirect parameter is how many sites
// work (login services, share links), so it isn't counted.
inline std::string open_redirect(const std::string& name, const std::string& v, const std::string& host, int& score) {
    if (v.size() < 3 || !is_redirect_param(name)) return "";
    score = httpscore::kStrong;
    if (RE2::PartialMatch(v, *patterns().redirect_trick)) {
        // https://own.host@... sends the browser elsewhere only if the part
        // after @ is another host; the trick itself has no honest use.
        return "redirect with a URL-parser trick";
    }
    // //other.host: protocol-relative, to another site
    const auto s = v.find_first_not_of(" \t");
    if (s != std::string::npos && v.compare(s, 2, "//") == 0) {
        std::string h = lower(v.substr(s + 2, v.find_first_of("/?#:\\", s + 2) - (s + 2)));
        if (!h.empty() && h != host) {
            score = httpscore::kWeak;
            return "protocol-relative redirect to " + h;
        }
    }
    return "";
}

// ------------------------------------------------------------------ CRLF

inline std::string crlf(const std::string& v) {
    if (v.find('\r') == std::string::npos && v.find('\n') == std::string::npos) return "";
    if (RE2::PartialMatch(v, *patterns().crlf)) return "CR/LF then a header or request line";
    return "";
}

}  // namespace httpcheck

#endif  // HTTP_CHECKS_H
