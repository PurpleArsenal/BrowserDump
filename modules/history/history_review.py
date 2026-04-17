#!/usr/bin/env python3
"""
BrowserDump -- URL classification from downloaded Chromium browser history: INTERNAL / EXTERNAL.

Three output modes (no mandatory --scope):
  1) --internal          -> only internal URLs (by rules below)
  2) --domain NAME       -> only URLs whose hostname = NAME or *.NAME
  3) --domain NAME --internal -> internal from full history + all URLs with that domain (one INTERNAL block)

INTERNAL by default: private / loopback / link-local IPs. Optionally --scope: name suffixes (*.corp.com).

Examples:
  python3 history_review.py -p ./blobs --internal
  python3 history_review.py -p ./blobs --domain lab.local
  python3 history_review.py -p ./blobs --domain lab.local --internal
  python3 history_review.py -p ./blobs --scope scope.txt --internal
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlparse

BROWSERS = ("chrome", "edge", "opera", "yandex")
BROWSER_ORDER = ("chrome", "edge", "opera", "yandex")
CHROMIUM_EPOCH_OFFSET = 11644473600


def strip_www(host: str) -> str:
    """Remove leading 'www.' from a hostname."""
    h = host.lower().strip()
    return h[4:] if h.startswith("www.") else h


def parse_scope_file(path: Path) -> list:
    """Parse a scope file containing domain suffixes (one per line). Handles accidental scheme/path prefixes."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    out = []
    for line in raw.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower().startswith("https://"):
            line = line[8:]
        elif line.lower().startswith("http://"):
            line = line[7:]
        line = line.split("/")[0].split("@")[-1]
        if line.startswith("[") and "]" in line:
            line = line[1 : line.index("]")]
        elif line.count(":") == 1:
            a, b = line.split(":", 1)
            if b.isdigit():
                line = a
        line = line.strip().lower()
        if line:
            out.append(line)
    return out


def host_matches_suffix(hostname: str, suffix: str) -> bool:
    """Check if hostname matches suffix (exact or subdomain)."""
    h = strip_www(hostname)
    s = strip_www(suffix)
    if not h or not s:
        return False
    return h == s or h.endswith("." + s)


def normalize_domain_arg(s: str) -> str:
    """Normalize a single domain or host from URL: strip whitespace, scheme, path, port."""
    s = (s or "").strip()
    if not s:
        return ""
    s = s.split()[0].split("#", 1)[0]
    if s.lower().startswith("https://"):
        s = s[8:]
    elif s.lower().startswith("http://"):
        s = s[7:]
    s = s.split("/")[0].split("@")[-1]
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1:
        a, b = s.split(":", 1)
        if b.isdigit():
            s = a
    return s.strip().lower()


def url_matches_domain(url: str, domain: str) -> bool:
    """Check if URL hostname matches domain (exact or subdomain); for IPs -- exact literal match."""
    if not domain:
        return True
    try:
        host = urlparse(url).hostname
    except Exception:
        return False
    if not host:
        return False
    host = host.strip()
    dh = domain.lower()
    hl = host.lower()
    if host_is_ip_literal(dh) or host_is_ip_literal(hl):
        return hl.split("%", 1)[0] == dh.split("%", 1)[0]
    return host_matches_suffix(hl, dh)


def ip_is_internal(ip_str: str) -> bool:
    """Check if an IP address is private, loopback, or link-local."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0].strip())
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local)


def host_is_ip_literal(host: str) -> bool:
    """Check if a hostname string is a valid IP address literal."""
    try:
        ipaddress.ip_address(host.split("%", 1)[0].strip())
        return True
    except ValueError:
        return False


def classify(url: str, scope: list) -> dict:
    """Classify a URL as internal or external. Returns {'zone': 'int'|'ext', 'reason': str, 'hostname': str}."""
    result = {"zone": "ext", "reason": "", "hostname": ""}
    if not url:
        return result
    try:
        host = urlparse(url).hostname
    except Exception:
        return result
    if not host:
        return result
    host = host.strip()
    result["hostname"] = host

    if host_is_ip_literal(host):
        if ip_is_internal(host):
            result["zone"] = "int"
            result["reason"] = "private_ip"
            return result
        result["reason"] = "public_ip"
        return result

    hl = host.lower()
    for suf in scope:
        if host_matches_suffix(hl, suf):
            result["zone"] = "int"
            result["reason"] = "scope:%s" % suf
            return result

    return result


def ticks_to_utc(ticks) -> str:
    """Convert Chromium ticks (microseconds since 1601-01-01 UTC) to a human-readable UTC string."""
    if not ticks or ticks <= 0:
        return ""
    try:
        from datetime import datetime, timezone
        dt = datetime.fromtimestamp(ticks / 1_000_000 - CHROMIUM_EPOCH_OFFSET, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(ticks)


def discover_history_files(root: Path) -> dict:
    """Scan root for user/browser/History structure. Returns { user: { browser: [(profile_id, path)] } }."""
    result = {}
    root = root.resolve()
    if not root.is_dir():
        return result
    for ud in sorted(root.iterdir()):
        if not ud.is_dir() or ud.name.startswith("."):
            continue
        user = ud.name
        result[user] = {}
        for br in BROWSERS:
            bd = ud / br
            if not bd.is_dir():
                continue
            profiles = []
            h = bd / "History"
            if h.is_file():
                profiles.append(("Default", h))
            for sub in sorted(bd.iterdir()):
                if sub.is_dir():
                    h = sub / "History"
                    if h.is_file():
                        profiles.append((sub.name, h))
            if profiles:
                result[user][br] = profiles
    return result


def collect_all_urls(root: Path) -> list:
    """Read all URLs from all History databases under root. Returns list of dicts with user, browser, url, etc."""
    data = discover_history_files(root)
    rows = []
    for user in sorted(data):
        for br in BROWSER_ORDER:
            if br not in data[user]:
                continue
            for pid, hp in data[user][br]:
                if not hp.is_file():
                    continue
                try:
                    conn = sqlite3.connect(str(hp))
                    conn.row_factory = sqlite3.Row
                    for r in conn.execute(
                        "SELECT url, title, visit_count, last_visit_time FROM urls WHERE hidden = 0 ORDER BY last_visit_time DESC"
                    ):
                        rows.append({
                            "user": user,
                            "browser": br,
                            "url": (r["url"] or "").strip(),
                            "title": (r["title"] or "").strip(),
                            "visits": r["visit_count"] or 0,
                            "last_visit": ticks_to_utc(r["last_visit_time"] or 0),
                        })
                    conn.close()
                except Exception:
                    pass
    return rows


def render_results_table(rows: list, label: str):
    """Render a formatted table of classified URL results."""
    if not rows:
        print("  (none)")
        print()
        return
    uw, bw, uw2, tw, rw = 16, 8, 48, 28, 16
    sep = "  " + "-" * (uw + bw + uw2 + tw + rw + 30)
    print(
        "  %-*s  %-*s  %-*s  %-*s  %-*s  %s"
        % (uw, "User", bw, "Browser", uw2, "URL", tw, "Title", rw, "Reason", "Last visit")
    )
    print(sep)
    for r in rows:
        u = r["url"]
        if len(u) > uw2:
            u = u[: uw2 - 3] + "..."
        t = r["title"]
        if len(t) > tw:
            t = t[: tw - 3] + "..."
        un = r["user"]
        if len(un) > uw:
            un = un[: uw - 2] + ".."
        reason = r.get("reason", "")
        if len(reason) > rw:
            reason = reason[: rw - 2] + ".."
        print(
            "  %-*s  %-*s  %-*s  %-*s  %-*s  %s"
            % (uw, un, bw, r["browser"], uw2, u, tw, t, rw, reason, r["last_visit"])
        )
    print(sep)
    print()


def main():
    parser = argparse.ArgumentParser(
        description="URL review: INTERNAL / EXTERNAL classification for the operator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-p", "--path", metavar="DIR", required=True, help="Directory with user/browser/History structure")
    parser.add_argument(
        "--scope",
        metavar="FILE",
        help="File with additional internal name suffixes (one per line: corp.contoso.com, site.internal)",
    )
    parser.add_argument(
        "--domain",
        metavar="NAME",
        help="Mode (1): only URLs with this domain. Mode (3): with --internal -- see description at top of script",
    )
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument(
        "--internal",
        "--int",
        dest="only_int",
        action="store_true",
        help="Show only the INTERNAL block (short form: --int)",
    )
    grp.add_argument(
        "--external",
        "--ext",
        dest="only_ext",
        action="store_true",
        help="Show only the EXTERNAL block (short form: --ext)",
    )
    parser.add_argument("--csv", metavar="FILE", help="Export to CSV (UTF-8)")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.is_dir():
        print("Error: not a directory: %s" % root, file=sys.stderr)
        sys.exit(1)

    scope = []
    if args.scope:
        sp = Path(args.scope)
        if not sp.is_file():
            print("Error: --scope file not found: %s" % sp, file=sys.stderr)
            sys.exit(1)
        scope = parse_scope_file(sp)
        if not scope:
            print("Error: --scope is empty (no suffixes): %s" % sp, file=sys.stderr)
            sys.exit(1)

    domain_filter = normalize_domain_arg(args.domain) if args.domain else ""
    if args.domain and not domain_filter:
        print("Error: --domain is empty after normalization", file=sys.stderr)
        sys.exit(1)

    raw = collect_all_urls(root)
    total_all = len(raw)
    # With --internal, do not pre-filter by domain -- otherwise we lose private IPs and other INTERNAL entries.
    apply_domain_prefilter = bool(domain_filter) and not args.only_int
    if apply_domain_prefilter:
        raw = [r for r in raw if url_matches_domain(r["url"], domain_filter)]

    internal, external = [], []

    for rec in raw:
        info = classify(rec["url"], scope)
        rec["zone"] = info["zone"]
        rec["reason"] = info["reason"]
        rec["hostname"] = info["hostname"]
        if info["zone"] == "int":
            internal.append(rec)
        else:
            external.append(rec)

    internal_for_print = internal
    if args.only_int and domain_filter:
        internal_for_print = list(internal)
        for rec in external:
            if url_matches_domain(rec["url"], domain_filter):
                internal_for_print.append(rec)
        internal_for_print.sort(key=lambda r: r.get("last_visit") or "", reverse=True)

    # --domain only: single table, no INTERNAL/EXTERNAL split
    show_domain_only = bool(domain_filter) and not args.only_int and not args.only_ext

    print()
    print("  [*] Directory: %s" % root.resolve())
    if args.only_int and not domain_filter:
        print("  [*] Mode 1: --internal -- internal addresses only")
    if domain_filter:
        if args.only_int:
            print(
                "  [*] Mode 3: --domain %s + --internal -- full history (%d URLs); INTERNAL block: internal + URLs with this domain (%d rows)"
                % (domain_filter, total_all, len(internal_for_print))
            )
        elif not args.only_ext:
            print("  [*] Mode 2: --domain -- only URLs with domain %s (%d of %d in history)" % (domain_filter, len(raw), total_all))
    if not show_domain_only:
        print("  [*] Total URLs in selection: %d" % len(raw))
    print()

    if args.csv:
        all_rows = internal + external
        outp = Path(args.csv)
        outp.parent.mkdir(parents=True, exist_ok=True)
        fields = ["zone", "reason", "user", "browser", "hostname", "url", "title", "visits", "last_visit"]
        with outp.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for r in all_rows:
                w.writerow(r)
        print("  [*] CSV: %s (%d rows)" % (outp.resolve(), len(all_rows)))
        print()

    if show_domain_only:
        domain_rows = list(internal) + list(external)
        domain_rows.sort(key=lambda r: r.get("last_visit") or "", reverse=True)
        print("  +--- Domain %s (%d) ---" % (domain_filter, len(domain_rows)))
        render_results_table(domain_rows, "DOMAIN")
    else:
        if not args.only_ext:
            print("  +--- INTERNAL (%d) ---" % len(internal_for_print))
            render_results_table(internal_for_print, "INTERNAL")

        if not args.only_int:
            print("  +--- EXTERNAL (%d) ---" % len(external))
            render_results_table(external, "EXTERNAL")


if __name__ == "__main__":
    main()
