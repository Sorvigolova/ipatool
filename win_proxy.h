#pragma once
#include <string>

// Resolve the OS proxy configuration for `url` into a libcurl proxy string
// (e.g. "http://proxy:8080" or "socks5://host:1080"), or "" for a direct
// connection.
//
// Windows: reads the per-user WinINET/Edge proxy settings — a manual proxy
// server, or WPAD auto-detect / an explicit PAC URL resolved for this URL —
// honoring the bypass list. This lets a standalone ipatool.exe pick up the
// system proxy without the GUI wrapper exporting *_PROXY env vars.
//
// Returns "" when a *_PROXY env var is already set (so an explicitly exported
// proxy, e.g. from the GUI wrapper, wins and we don't fight libcurl's own env
// handling), and always "" on non-Windows platforms (libcurl's built-in env
// handling covers them).
std::string system_proxy_for_url(const std::string& url);
