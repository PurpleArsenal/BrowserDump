"""BrowserDump — Credential Intelligence analysis."""

import logging
import re
import ipaddress
import collections

log = logging.getLogger("browserdump.analysis")

# Top-100 weak passwords (subset — most common globally)
_WEAK_PASSWORDS: frozenset[str] = frozenset({
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "dragon",
    "123123", "baseball", "abc123", "football", "monkey",
    "letmein", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "1234567890", "michael", "654321",
    "superman", "1qaz2wsx", "7777777", "121212", "000000",
    "qazwsx", "123qwe", "killer", "trustno1", "jordan",
    "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
    "soccer", "harley", "batman", "andrew", "tigger",
    "sunshine", "iloveyou", "2000", "charlie", "robert",
    "thomas", "hockey", "ranger", "daniel", "starwars",
    "klaster", "112233", "george", "computer", "michelle",
    "jessica", "pepper", "1111", "zxcvbn", "555555",
    "11111111", "131313", "freedom", "777777", "pass",
    "maggie", "159753", "aaaaaa", "ginger", "princess",
    "joshua", "cheese", "amanda", "summer", "love",
    "ashley", "nicole", "chelsea", "biteme", "matthew",
    "access", "yankees", "987654321", "dallas", "austin",
    "thunder", "taylor", "matrix", "admin", "changeme",
    "welcome", "password1", "password123", "guest", "default",
    "root", "toor", "test", "p@ssw0rd", "passw0rd",
})

_SEASON_YEAR_RE = re.compile(
    r"^(?:spring|summer|autumn|fall|winter|january|february|march|april|may"
    r"|june|july|august|september|october|november|december)"
    r"[!@#$%^&*]?\d{2,4}[!@#$%^&*]?$",
    re.IGNORECASE,
)

_COMPANY_YEAR_RE = re.compile(
    r"^[A-Z][a-z]+[!@#$%^&*]?\d{4}[!@#$%^&*]?$",
)

_ADMIN_PATTERNS: tuple[str, ...] = (
    "/admin", "/wp-admin", "/wp-login", "/phpmyadmin", "/cpanel",
    "/webmail", "/owa", "/adfs", "/login", "/manage", "/console",
    "/dashboard", "/grafana", "/jenkins", "/gitlab", "/jira",
    "/confluence", "/kibana", "/portainer", ":8443", ":8080", ":3389",
)

_INTERNAL_DOMAINS: tuple[str, ...] = (
    ".local", ".internal", ".corp", ".lan", ".home", ".intranet",
)

_LATERAL_PATTERNS: dict[str, tuple[str, ...]] = {
    "vpn": ("vpn", "anyconnect", "globalprotect", "forticlient"),
    "rdp": ("rdp", "remote", "citrix", "remotegate"),
    "ssh": ("ssh", "linux", "ubuntu", "centos", "putty"),
    "windows_admin": ("exchange", "sharepoint", "teams", "o365", "azure", "ad."),
    "cloud": ("aws.", "console.aws", "portal.azure", "console.cloud.google"),
}


def detect_password_reuse(results: list[dict]) -> list[dict]:
    """Group identical non-empty passwords used on 2+ different URLs.

    Returns a list sorted by reuse count descending. Each entry contains
    the password, how many times it appears, and the associated URLs and
    usernames.
    """
    pw_map: dict[str, dict] = {}
    for entry in results:
        pw = entry.get("password", "")
        if not pw:
            continue
        if pw not in pw_map:
            pw_map[pw] = {"urls": set(), "usernames": set()}
        pw_map[pw]["urls"].add(entry.get("url", ""))
        pw_map[pw]["usernames"].add(entry.get("username", ""))

    reused = []
    for pw, info in pw_map.items():
        if len(info["urls"]) >= 2:
            reused.append({
                "password": pw,
                "count": len(info["urls"]),
                "urls": sorted(info["urls"]),
                "usernames": sorted(info["usernames"]),
            })
    reused.sort(key=lambda x: x["count"], reverse=True)
    return reused


def detect_weak_passwords(results: list[dict]) -> list[dict]:
    """Detect weak passwords based on common lists and patterns.

    Checks against an embedded top-100 list and structural patterns such
    as all-digit strings, very short lowercase strings, and season/year
    or company/year combos.
    """
    weak: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for entry in results:
        pw = entry.get("password", "")
        if not pw:
            continue
        url = entry.get("url", "")
        username = entry.get("username", "")
        key = (url, username)
        if key in seen:
            continue

        reason = _classify_weak(pw)
        if reason:
            seen.add(key)
            weak.append({
                "url": url,
                "username": username,
                "password": pw,
                "reason": reason,
            })
    return weak


def _classify_weak(password: str) -> str | None:
    """Return weakness reason or ``None`` if password is not weak."""
    if password.lower() in _WEAK_PASSWORDS:
        return "common_password"
    if password.isdigit():
        return "all_digits"
    if password.isalpha() and password.islower() and len(password) < 6:
        return "too_short"
    if len(password) < 6:
        return "too_short"
    if _SEASON_YEAR_RE.match(password):
        return "pattern_match"
    if _COMPANY_YEAR_RE.match(password):
        return "pattern_match"
    return None


def detect_admin_panels(results: list[dict]) -> list[dict]:
    """Return credentials whose URL matches known admin-panel paths/ports."""
    panels: list[dict] = []
    for entry in results:
        url_lower = entry.get("url", "").lower()
        if any(pat in url_lower for pat in _ADMIN_PATTERNS):
            panels.append({
                "url": entry.get("url", ""),
                "username": entry.get("username", ""),
                "password": entry.get("password", ""),
            })
    return panels


def detect_internal_resources(results: list[dict]) -> list[dict]:
    """Identify credentials for internal/private network resources."""
    internal: list[dict] = []
    for entry in results:
        url = entry.get("url", "")
        reason = _classify_internal(url)
        if reason:
            internal.append({
                "url": url,
                "username": entry.get("username", ""),
                "password": entry.get("password", ""),
                "reason": reason,
            })
    return internal


def _extract_hostname(url: str) -> str:
    """Extract hostname from a URL string without urllib."""
    # Strip scheme
    host = url
    if "://" in host:
        host = host.split("://", 1)[1]
    # Strip path, query, port
    host = host.split("/", 1)[0]
    host = host.split("?", 1)[0]
    host = host.split(":", 1)[0]
    return host.lower()


def _classify_internal(url: str) -> str | None:
    """Return the reason a URL is internal, or ``None``."""
    hostname = _extract_hostname(url)
    if not hostname:
        return None

    if hostname in ("localhost",):
        return "loopback"

    # Try parsing as IP
    try:
        addr = ipaddress.ip_address(hostname)
        if addr.is_loopback:
            return "loopback"
        if addr.is_private:
            return "private_ip"
    except ValueError:
        pass

    # Domain-based checks
    for suffix in _INTERNAL_DOMAINS:
        if hostname.endswith(suffix) or hostname == suffix.lstrip("."):
            return "internal_domain"

    return None


def detect_lateral_movement(results: list[dict]) -> list[dict]:
    """Find credentials for services useful in lateral movement."""
    lateral: list[dict] = []
    for entry in results:
        url_lower = entry.get("url", "").lower()
        for move_type, patterns in _LATERAL_PATTERNS.items():
            if any(pat in url_lower for pat in patterns):
                lateral.append({
                    "url": entry.get("url", ""),
                    "username": entry.get("username", ""),
                    "password": entry.get("password", ""),
                    "type": move_type,
                })
                break  # one category per entry
    return lateral


def analyze_credentials(results: list[dict]) -> dict:
    """Main analysis entry point.

    Runs all detection functions and aggregates statistics by host and
    browser. Returns a comprehensive analysis dictionary.
    """
    total = len(results)
    decrypted = sum(1 for r in results if r.get("password"))

    # Per-host stats
    by_host: dict[str, dict] = {}
    for entry in results:
        host = entry.get("host", "unknown")
        if host not in by_host:
            by_host[host] = {"users": set(), "browsers": set(), "credentials": 0}
        by_host[host]["users"].add(entry.get("user", ""))
        by_host[host]["browsers"].add(entry.get("browser", ""))
        by_host[host]["credentials"] += 1

    # Convert sets to counts for JSON serialisability (keep browsers as set
    # per spec; callers must handle serialisation)
    by_host_out: dict[str, dict] = {}
    for host, info in by_host.items():
        by_host_out[host] = {
            "users": len(info["users"]),
            "browsers": info["browsers"],
            "credentials": info["credentials"],
        }

    # Per-browser counts
    by_browser: dict[str, int] = collections.Counter(
        entry.get("browser", "unknown") for entry in results
    )

    return {
        "total": total,
        "decrypted": decrypted,
        "reused_passwords": detect_password_reuse(results),
        "weak_passwords": detect_weak_passwords(results),
        "admin_panels": detect_admin_panels(results),
        "internal_resources": detect_internal_resources(results),
        "lateral_movement": detect_lateral_movement(results),
        "by_host": by_host_out,
        "by_browser": dict(by_browser),
    }
