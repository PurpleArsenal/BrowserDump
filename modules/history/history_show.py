#!/usr/bin/env python3
"""
BrowserDump -- Display structure and contents of a downloaded browser history folder.
Output style matches collect.py.
Last visit timestamps are always UTC (Chromium last_visit_time is stored as a UTC moment).

Usage:
  python3 history_show.py -p ./history_blobs
  python3 history_show.py -p ./history_blobs --urls
  python3 history_show.py -p ./history_blobs --urls --url-list domains.txt
  python3 history_show.py -f ./history_blobs/admin/edge/History --urls
"""
import argparse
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
    if h.startswith("www."):
        return h[4:]
    return h


def load_domain_list(path: Path) -> list:
    """
    Read a domain list file (one domain per line, no scheme): example.com, mail.google.com.
    Empty lines and lines starting with # are skipped.
    If a line accidentally contains http(s):// or a path, only the host portion is extracted.
    """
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


def host_matches_domain(hostname: str, domain: str) -> bool:
    """Check if hostname matches domain (apex or subdomain: sub.example.com matches example.com)."""
    h = strip_www(hostname)
    d = strip_www(domain)
    if not h or not d:
        return False
    return h == d or h.endswith("." + d)


def url_matches_domains(url: str, domains: list) -> bool:
    """Check if a URL's hostname matches any domain in the list."""
    if not url or not domains:
        return False
    try:
        host = urlparse(url).hostname
    except Exception:
        return False
    if not host:
        return False
    host = host.lower()
    for d in domains:
        if host_matches_domain(host, d):
            return True
    return False


def chromium_time_to_str(ticks) -> str:
    """Convert last_visit_time (microseconds since 1601-01-01 UTC) to a human-readable UTC string."""
    if ticks is None or ticks <= 0:
        return ""
    try:
        unix_sec = (ticks / 1_000_000) - CHROMIUM_EPOCH_OFFSET
        from datetime import datetime, timezone

        dt_utc = datetime.fromtimestamp(unix_sec, tz=timezone.utc)
        return dt_utc.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(ticks)


def get_url_rows(history_path: Path, limit: int = 0, domain_rules=None) -> list:
    """Read the urls table from a History database. Timestamps are UTC.
    domain_rules -- list of domains (no scheme): filter by hostname after query; then apply limit."""
    if not history_path.is_file():
        return []
    try:
        conn = sqlite3.connect(str(history_path))
        conn.row_factory = sqlite3.Row
        sql = "SELECT url, title, visit_count, last_visit_time FROM urls WHERE hidden = 0 ORDER BY last_visit_time DESC"
        if not domain_rules and limit > 0:
            sql += " LIMIT %d" % limit
        cur = conn.execute(sql)
        rows = []
        for row in cur:
            url = (row["url"] or "").strip()
            title = (row["title"] or "").strip()
            visit_count = row["visit_count"] or 0
            last_str = chromium_time_to_str(row["last_visit_time"] or 0)
            rows.append((url, title, visit_count, last_str))
        conn.close()
        if domain_rules:
            rows = [r for r in rows if url_matches_domains(r[0], domain_rules)]
            if limit > 0:
                rows = rows[:limit]
        return rows
    except Exception:
        return []


def get_history_stats(history_path: Path) -> tuple:
    """Return (entry count in urls table, last visit as UTC string or None)."""
    if not history_path.is_file():
        return None, None
    try:
        conn = sqlite3.connect(str(history_path))
        cur = conn.execute("SELECT COUNT(*) FROM urls")
        count = cur.fetchone()[0]
        cur = conn.execute("SELECT MAX(last_visit_time) FROM urls WHERE last_visit_time > 0")
        row = cur.fetchone()
        conn.close()
        last_ts = row[0] if row and row[0] else None
        if last_ts:
            last_str = chromium_time_to_str(last_ts)
        else:
            last_str = None
        return count, last_str
    except Exception:
        return None, None


def discover_history_files(root: Path) -> dict:
    """
    Scan root for user/browser/History and user/browser/Profile N/History structure.
    Returns: { user: { browser: [ (profile_id, path_to_History) ] } }
    """
    result = {}
    root = root.resolve()
    if not root.is_dir():
        return result
    for user_dir in sorted(root.iterdir()):
        if not user_dir.is_dir() or user_dir.name.startswith("."):
            continue
        user = user_dir.name
        result[user] = {}
        for browser in BROWSERS:
            browser_dir = user_dir / browser
            if not browser_dir.is_dir():
                continue
            profiles = []
            # Default: browser_dir/History
            h = browser_dir / "History"
            if h.is_file():
                profiles.append(("Default", h))
            for sub in sorted(browser_dir.iterdir()):
                if sub.is_dir():
                    h = sub / "History"
                    if h.is_file():
                        profiles.append((sub.name, h))
            if profiles:
                result[user][browser] = profiles
    return result


def render_url_table(rows: list, url_width: int = 56, title_width: int = 36):
    """Print a formatted URL table with indentation."""
    if not rows:
        print("  |    (no entries)")
        return
    sep = "  |    " + "-" * (url_width + title_width + 12 + 20)
    print("  |    %-*s  %-*s  %5s  %s" % (url_width, "URL", title_width, "Title", "Visits", "Last visit (UTC)"))
    print(sep)
    for url, title, visit_count, last_iso in rows:
        u = (url[: url_width - 3] + "...") if len(url) > url_width else url
        t = (title[: title_width - 3] + "...") if len(title) > title_width else title
        print("  |    %-*s  %-*s  %5d  %s" % (url_width, u, title_width, t, visit_count, last_iso))
    print(sep)


def main():
    parser = argparse.ArgumentParser(
        description="Display structure and contents of a downloaded browser history folder (collect style)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-p", "--path", metavar="DIR", help="Path to history folder (user/chrome, user/edge, ...)")
    parser.add_argument("-f", "--file", metavar="HISTORY_FILE", help="Single History file -- display URLs only (optionally with --urls)")
    parser.add_argument("--urls", action="store_true", help="Display URL table for each History file")
    parser.add_argument("--limit", type=int, default=0, metavar="N", help="Max URL entries per file (0 = all)")
    parser.add_argument(
        "--url-list",
        metavar="FILE",
        help="File with one domain per line (no http/https), e.g. google.com -- filter URL table by hostname match",
    )
    args = parser.parse_args()

    domain_rules = None
    if args.url_list:
        lp = Path(args.url_list)
        if not lp.is_file():
            print("Error: domain list file not found: %s" % lp, file=sys.stderr)
            sys.exit(1)
        domain_rules = load_domain_list(lp)
        if not domain_rules:
            print("Error: %s contains no domains (empty file or only comments)." % lp, file=sys.stderr)
            sys.exit(1)

    show_urls = args.urls or args.url_list

    # Single file mode: -f path/to/History [--urls]
    if args.file:
        hpath = Path(args.file)
        if not hpath.is_file():
            print("Error: file not found: %s" % hpath, file=sys.stderr)
            sys.exit(1)
        print()
        print("  [*] File: %s" % hpath.resolve())
        print("  [*] Timestamps: UTC")
        if domain_rules:
            print("  [*] Domain filter: %d rules from %s" % (len(domain_rules), Path(args.url_list).resolve()))
        count, last_visit = get_history_stats(hpath)
        if count is not None:
            print("  [*] Entries: %d" % count)
            if last_visit:
                print("  [*] Last visit: %s" % last_visit)
        print()
        if show_urls:
            rows = get_url_rows(hpath, args.limit, domain_rules)
            render_url_table(rows)
        print()
        return

    if not args.path:
        parser.error("Specify -p DIR or -f FILE")
    root = Path(args.path)
    if not root.exists():
        print("Error: path not found: %s" % root, file=sys.stderr)
        sys.exit(1)
    if not root.is_dir():
        print("Error: not a directory: %s" % root, file=sys.stderr)
        sys.exit(1)

    data = discover_history_files(root)
    if not data:
        print("No user/browser/History structure found in: %s" % root.resolve(), file=sys.stderr)
        sys.exit(0)

    n_users = len(data)
    n_files = sum(len(profiles) for user_data in data.values() for profiles in user_data.values())

    print()
    print("  [*] Users: %d  |  History files: %d" % (n_users, n_files))
    print("  [*] Directory: %s" % root.resolve())
    print("  [*] Timestamps: UTC")
    if domain_rules:
        print("  [*] Domain filter: %d rules from %s" % (len(domain_rules), Path(args.url_list).resolve()))
    if show_urls and args.limit > 0:
        print("  [*] URL output: up to %d entries per file" % args.limit)
    print()

    for user in sorted(data.keys()):
        user_data = data[user]
        print("  +------------------")
        print("  | User: %s" % user)
        print("  +------------------")
        print("  |")

        for browser in BROWSER_ORDER:
            if browser not in user_data:
                continue
            for profile_id, history_path in user_data[browser]:
                label = "%s: History" % browser.capitalize()
                if profile_id != "Default":
                    label += " (%s)" % profile_id
                print("  |  %s" % label)
                print("  |    Path:   %s" % history_path)
                count, last_visit = get_history_stats(history_path)
                if count is not None:
                    print("  |    History entries: %d" % count)
                    if last_visit:
                        print("  |    Last visit:  %s" % last_visit)
                else:
                    print("  |    (could not read)")
                if show_urls:
                    rows = get_url_rows(history_path, args.limit, domain_rules)
                    render_url_table(rows)
                print("  |")

    print()


if __name__ == "__main__":
    main()
