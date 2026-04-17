"""BrowserDump — Unified browser history module.

Combines history_show.py and history_review.py functionality.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "modules"))

from history.history_show import (  # noqa: E402, F401
    discover_history_files,
    get_history_stats,
    get_url_rows,
    render_url_table,
    chromium_time_to_str,
    load_domain_list,
    host_matches_domain,
    url_matches_domains,
)

from history.history_review import (  # noqa: E402, F401
    classify,
    collect_all_urls,
    render_results_table,
    ip_is_internal,
    host_is_ip_literal,
    parse_scope_file,
    normalize_domain_arg,
    url_matches_domain,
)


def show(
    path: str | Path,
    urls: bool = False,
    limit: int = 0,
    url_list: str | None = None,
) -> None:
    """Display structure and contents of a downloaded browser history folder.

    Args:
        path: Path to history folder.
        urls: If True, display URL table for each History file.
        limit: Max URL entries per file (0 = all).
        url_list: Path to domain filter file.
    """
    root = Path(path)
    if not root.is_dir():
        print("Error: not a directory: %s" % root, file=sys.stderr)
        return

    domain_rules = None
    if url_list:
        lp = Path(url_list)
        if lp.is_file():
            domain_rules = load_domain_list(lp)

    show_urls = urls or bool(url_list)

    data = discover_history_files(root)
    if not data:
        print("No user/browser/History structure found in: %s" % root.resolve(), file=sys.stderr)
        return

    n_users = len(data)
    n_files = sum(len(profiles) for user_data in data.values() for profiles in user_data.values())

    print()
    print("  [*] Users: %d  |  History files: %d" % (n_users, n_files))
    print("  [*] Directory: %s" % root.resolve())
    print("  [*] Timestamps: UTC")
    if domain_rules:
        print("  [*] Domain filter: %d rules" % len(domain_rules))
    print()

    BROWSER_ORDER = ("chrome", "edge", "opera", "yandex")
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
                count, last_visit = get_history_stats(history_path)
                if count is not None:
                    print("  |    History entries: %d" % count)
                    if last_visit:
                        print("  |    Last visit:  %s" % last_visit)
                if show_urls:
                    rows = get_url_rows(history_path, limit, domain_rules)
                    render_url_table(rows)
                print("  |")
    print()


def review(
    path: str | Path,
    scope: str | None = None,
    domain: str | None = None,
    internal: bool = False,
) -> None:
    """URL classification: INTERNAL / EXTERNAL for the operator.

    Args:
        path: Path to history folder.
        scope: Path to file with internal name suffixes.
        domain: Filter to specific domain.
        internal: Show only internal URLs.
    """
    root = Path(path)
    if not root.is_dir():
        print("Error: not a directory: %s" % root, file=sys.stderr)
        return

    scope_list = []
    if scope:
        sp = Path(scope)
        if sp.is_file():
            scope_list = parse_scope_file(sp)

    domain_filter = normalize_domain_arg(domain) if domain else ""

    raw = collect_all_urls(root)
    total_all = len(raw)

    apply_domain_prefilter = bool(domain_filter) and not internal
    if apply_domain_prefilter:
        raw = [r for r in raw if url_matches_domain(r["url"], domain_filter)]

    internal_list, external_list = [], []
    for rec in raw:
        info = classify(rec["url"], scope_list)
        rec["zone"] = info["zone"]
        rec["reason"] = info["reason"]
        rec["hostname"] = info["hostname"]
        if info["zone"] == "int":
            internal_list.append(rec)
        else:
            external_list.append(rec)

    print()
    print("  [*] Directory: %s" % root.resolve())
    print("  [*] Total URLs: %d" % len(raw))

    if internal:
        internal_for_print = internal_list
        if domain_filter:
            internal_for_print = list(internal_list)
            for rec in external_list:
                if url_matches_domain(rec["url"], domain_filter):
                    internal_for_print.append(rec)
            internal_for_print.sort(key=lambda r: r.get("last_visit") or "", reverse=True)
        print()
        print("  +--- INTERNAL (%d) ---" % len(internal_for_print))
        render_results_table(internal_for_print, "INTERNAL")
    elif domain_filter:
        domain_rows = list(internal_list) + list(external_list)
        domain_rows.sort(key=lambda r: r.get("last_visit") or "", reverse=True)
        print()
        print("  +--- Domain %s (%d) ---" % (domain_filter, len(domain_rows)))
        render_results_table(domain_rows, "DOMAIN")
    else:
        print()
        print("  +--- INTERNAL (%d) ---" % len(internal_list))
        render_results_table(internal_list, "INTERNAL")
        print("  +--- EXTERNAL (%d) ---" % len(external_list))
        render_results_table(external_list, "EXTERNAL")
