#include "system_proxy.h"
#include <cstdlib>   // std::getenv

#if defined(_WIN32)

#include <windows.h>
#include <winhttp.h>
#include <vector>
#if defined(_MSC_VER)
#  pragma comment(lib, "winhttp")
#endif

namespace {

std::string narrow(const wchar_t* w) {
    if (!w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

std::string url_host(const std::string& url) {
    auto s = url.find("://");
    s = (s == std::string::npos) ? 0 : s + 3;
    auto e = url.find_first_of("/:", s);
    return url.substr(s, (e == std::string::npos ? url.size() : e) - s);
}

// A WinINET/WinHTTP proxy list is either a bare "host:port" (all protocols) or a
// per-scheme list "http=h:p;https=h:p;socks=h:p". Pick the entry best suited to an
// https target and return it as a curl proxy URL (with a scheme curl understands).
std::string pick_https_proxy(const std::string& list) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : list) {
        if (c == ';' || c == ' ' || c == '\t') { if (!cur.empty()) { parts.push_back(cur); cur.clear(); } }
        else cur.push_back(c);
    }
    if (!cur.empty()) parts.push_back(cur);

    std::string httpsEntry, socksEntry, bareEntry;
    for (auto& p : parts) {
        auto eq = p.find('=');
        if (eq == std::string::npos) { if (bareEntry.empty()) bareEntry = p; continue; }
        std::string scheme = p.substr(0, eq), val = p.substr(eq + 1);
        if      (scheme == "https") httpsEntry = val;
        else if (scheme == "socks") socksEntry = val;
    }

    std::string chosen;
    if      (!httpsEntry.empty()) chosen = httpsEntry;                 // https= wins for https targets
    else if (!bareEntry.empty())  chosen = bareEntry;                  // scheme-less applies to all
    else if (!socksEntry.empty()) chosen = "socks5://" + socksEntry;   // only a SOCKS proxy offered
    if (chosen.empty()) return {};

    if (chosen.find("://") == std::string::npos)  // bare host:port → HTTP CONNECT proxy
        chosen = "http://" + chosen;
    return chosen;
}

// Does `host` match an entry in a WinINET bypass list (';'/space separated,
// "<local>" = dotless/intranet names, leading-'*' wildcard suffixes)?
bool host_in_bypass(const std::string& host, const std::string& bypass) {
    size_t i = 0;
    while (i < bypass.size()) {
        size_t j = bypass.find_first_of("; ", i);
        std::string e = bypass.substr(i, j == std::string::npos ? std::string::npos : j - i);
        i = (j == std::string::npos) ? bypass.size() : j + 1;
        if (e.empty()) continue;
        if (e == "<local>") { if (host.find('.') == std::string::npos) return true; continue; }
        if (e.size() > 1 && e[0] == '*') {                 // "*.corp" → suffix match
            const std::string suf = e.substr(1);
            if (host.size() >= suf.size() &&
                host.compare(host.size() - suf.size(), suf.size(), suf) == 0)
                return true;
        } else if (host == e) {
            return true;
        }
    }
    return false;
}

} // namespace

std::string system_proxy_for_url(const std::string& url) {
    // An explicit env proxy wins (e.g. the GUI wrapper already exported it).
    for (const char* v : { "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy" })
        if (const char* e = std::getenv(v); e && *e) return {};

    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie{};
    if (!WinHttpGetIEProxyConfigForCurrentUser(&ie)) return {};
    struct Guard {
        WINHTTP_CURRENT_USER_IE_PROXY_CONFIG* p;
        ~Guard() {
            if (p->lpszProxy)         GlobalFree(p->lpszProxy);
            if (p->lpszProxyBypass)   GlobalFree(p->lpszProxyBypass);
            if (p->lpszAutoConfigUrl) GlobalFree(p->lpszAutoConfigUrl);
        }
    } guard{ &ie };

    const std::string host = url_host(url);
    if (ie.lpszProxyBypass && host_in_bypass(host, narrow(ie.lpszProxyBypass)))
        return {};

    // 1) A manual proxy server takes precedence, as in WinINET.
    if (ie.lpszProxy) {
        std::string p = pick_https_proxy(narrow(ie.lpszProxy));
        if (!p.empty()) return p;
    }

    // 2) WPAD auto-detect / explicit PAC URL — resolve for this specific URL.
    if (ie.fAutoDetect || ie.lpszAutoConfigUrl) {
        HINTERNET h = WinHttpOpen(L"ipatool", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (h) {
            WINHTTP_AUTOPROXY_OPTIONS opt{};
            std::wstring pac;
            if (ie.lpszAutoConfigUrl) {
                pac = ie.lpszAutoConfigUrl;
                opt.dwFlags           = WINHTTP_AUTOPROXY_CONFIG_URL;
                opt.lpszAutoConfigUrl = pac.c_str();
            } else {
                opt.dwFlags           = WINHTTP_AUTOPROXY_AUTO_DETECT;
                opt.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            }
            opt.fAutoLogonIfChallenged = TRUE;

            WINHTTP_PROXY_INFO info{};
            std::wstring urlW = widen(url);
            std::string result;
            if (WinHttpGetProxyForUrl(h, urlW.c_str(), &opt, &info)) {
                if (info.lpszProxy)       result = pick_https_proxy(narrow(info.lpszProxy));
                if (info.lpszProxy)       GlobalFree(info.lpszProxy);
                if (info.lpszProxyBypass) GlobalFree(info.lpszProxyBypass);
            }
            WinHttpCloseHandle(h);
            if (!result.empty()) return result;
        }
    }

    return {};  // direct
}

#elif defined(__APPLE__)

// macOS: read the system proxy from SystemConfiguration (the same store the
// Network pane and SCDynamicStoreCopyProxies expose). Covers a manually set
// HTTPS/SOCKS proxy and its exceptions list — which is what a debugging proxy
// (Charles/Proxyman) configures. PAC/auto-config URLs are not evaluated here.
#include <SystemConfiguration/SystemConfiguration.h>
#include <CoreFoundation/CoreFoundation.h>
#include <cstring>
#include <string>

namespace {

std::string cf_to_string(CFStringRef s) {
    if (!s || CFGetTypeID(s) != CFStringGetTypeID()) return {};
    CFIndex len = CFStringGetLength(s);
    CFIndex max = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    std::string out(static_cast<size_t>(max), '\0');
    if (!CFStringGetCString(s, out.data(), max, kCFStringEncodingUTF8)) return {};
    out.resize(std::strlen(out.c_str()));
    return out;
}

long cf_to_long(CFNumberRef n) {
    long v = 0;
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberLongType, &v);
    return v;
}

std::string url_host(const std::string& url) {
    auto s = url.find("://");
    s = (s == std::string::npos) ? 0 : s + 3;
    auto e = url.find_first_of("/:", s);
    return url.substr(s, (e == std::string::npos ? url.size() : e) - s);
}

// A macOS ExceptionsList entry is a shell-style glob; support exact match and a
// leading-'*' suffix wildcard ("*.corp.com"), plus a dotless-name rule.
bool host_in_exceptions(const std::string& host, CFArrayRef ex) {
    if (!ex || CFGetTypeID(ex) != CFArrayGetTypeID()) return false;
    CFIndex n = CFArrayGetCount(ex);
    for (CFIndex i = 0; i < n; ++i) {
        std::string pat = cf_to_string(static_cast<CFStringRef>(CFArrayGetValueAtIndex(ex, i)));
        if (pat.empty()) continue;
        if (pat == "*") return true;
        if (pat == "<local>") { if (host.find('.') == std::string::npos) return true; continue; }
        if (pat.size() > 1 && pat[0] == '*') {
            const std::string suf = pat.substr(1);
            if (host.size() >= suf.size() &&
                host.compare(host.size() - suf.size(), suf.size(), suf) == 0) return true;
        } else if (host == pat) {
            return true;
        }
    }
    return false;
}

} // namespace

std::string system_proxy_for_url(const std::string& url) {
    // An explicit env proxy wins (libcurl will use it).
    for (const char* v : { "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy" })
        if (const char* e = std::getenv(v); e && *e) return {};

    CFDictionaryRef proxies = SCDynamicStoreCopyProxies(nullptr);
    if (!proxies) return {};
    struct Guard { CFDictionaryRef p; ~Guard() { if (p) CFRelease(p); } } guard{ proxies };

    const std::string host = url_host(url);

    if (auto ex = static_cast<CFArrayRef>(
            CFDictionaryGetValue(proxies, kSCPropNetProxiesExceptionsList)))
        if (host_in_exceptions(host, ex)) return {};

    auto enabled = [&](const void* key) {
        return cf_to_long(static_cast<CFNumberRef>(CFDictionaryGetValue(proxies, key))) != 0;
    };
    auto str = [&](const void* key) {
        return cf_to_string(static_cast<CFStringRef>(CFDictionaryGetValue(proxies, key)));
    };
    auto num = [&](const void* key) {
        return cf_to_long(static_cast<CFNumberRef>(CFDictionaryGetValue(proxies, key)));
    };

    // Prefer an HTTPS proxy for our https targets (it is an HTTP CONNECT proxy,
    // so curl wants the http:// scheme), then fall back to SOCKS.
    if (enabled(kSCPropNetProxiesHTTPSEnable)) {
        std::string h = str(kSCPropNetProxiesHTTPSProxy);
        long        p = num(kSCPropNetProxiesHTTPSPort);
        if (!h.empty()) return "http://" + h + (p ? ":" + std::to_string(p) : "");
    }
    if (enabled(kSCPropNetProxiesSOCKSEnable)) {
        std::string h = str(kSCPropNetProxiesSOCKSProxy);
        long        p = num(kSCPropNetProxiesSOCKSPort);
        if (!h.empty()) return "socks5://" + h + (p ? ":" + std::to_string(p) : "");
    }
    return {};  // direct (PAC/auto-config not resolved here)
}

#elif defined(__linux__)

// Linux: two stages. Stage 1 — the *_PROXY env vars — is handled by libcurl
// itself (and short-circuited below), so here we add stage 2: libproxy, which
// consults env, GNOME (GSettings), KDE and NetworkManager and evaluates
// PAC/WPAD, returning a ready proxy URL for the target. libproxy is loaded with
// dlopen at runtime, so there is NO build-time dependency: if libproxy.so.1 is
// absent we simply fall back to a direct connection (env was already checked).
#include <dlfcn.h>
#include <cstdlib>
#include <string>

namespace {

// libproxy 0.4.x C API, resolved at runtime.
struct LibProxy {
    void*  handle       = nullptr;
    void*  (*fnew)()                         = nullptr;  // px_proxy_factory_new
    char** (*get)(void*, const char*)        = nullptr;  // px_proxy_factory_get_proxies
    void   (*freep)(char**)                  = nullptr;  // px_proxy_factory_free_proxies (0.4.16+)
    void   (*ffree)(void*)                   = nullptr;  // px_proxy_factory_free

    LibProxy() {
        handle = dlopen("libproxy.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (!handle) return;
        fnew  = reinterpret_cast<void*  (*)()>(dlsym(handle, "px_proxy_factory_new"));
        get   = reinterpret_cast<char** (*)(void*, const char*)>(
                    dlsym(handle, "px_proxy_factory_get_proxies"));
        freep = reinterpret_cast<void   (*)(char**)>(
                    dlsym(handle, "px_proxy_factory_free_proxies"));
        ffree = reinterpret_cast<void   (*)(void*)>(dlsym(handle, "px_proxy_factory_free"));
        if (!fnew || !get || !ffree) { dlclose(handle); handle = nullptr; }  // unusable
    }
    ~LibProxy() { if (handle) dlclose(handle); }
    explicit operator bool() const { return handle != nullptr; }
};

// Map a libproxy result to a curl-understood proxy URL ("direct://" → "").
std::string normalize(const char* raw) {
    std::string p = raw ? raw : "";
    if (p.empty() || p.rfind("direct", 0) == 0) return {};
    if (p.rfind("socks://", 0) == 0) return "socks5h://" + p.substr(8);  // curl needs a version
    return p;  // http://, socks5://, socks5h://, socks4:// pass through unchanged
}

} // namespace

std::string system_proxy_for_url(const std::string& url) {
    // Stage 1: an explicit env proxy wins (libcurl honors it natively).
    for (const char* v : { "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy" })
        if (const char* e = std::getenv(v); e && *e) return {};

    // Stage 2: libproxy (GNOME/KDE/NetworkManager/PAC), if installed.
    static LibProxy lp;          // loaded once
    if (!lp) return {};          // no libproxy → direct

    void* f = lp.fnew();
    if (!f) return {};
    std::string chosen;
    if (char** list = lp.get(f, url.c_str())) {
        for (char** p = list; *p; ++p) {
            if (std::string n = normalize(*p); !n.empty()) { chosen = std::move(n); break; }
            if (std::string(*p).rfind("direct", 0) == 0) break;  // explicit direct → stop
        }
        if (lp.freep) lp.freep(list);
        else { for (char** p = list; *p; ++p) std::free(*p); std::free(list); }  // older ABI
    }
    lp.ffree(f);
    return chosen;
}

#else  // other platforms: libcurl's built-in *_PROXY env handling covers it.

std::string system_proxy_for_url(const std::string&) { return {}; }

#endif
