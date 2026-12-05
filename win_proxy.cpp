#include "win_proxy.h"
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

#else  // non-Windows: libcurl's built-in *_PROXY env handling covers it.

std::string system_proxy_for_url(const std::string&) { return {}; }

#endif
