"""BrowserDump — Output formatters for credential extraction results."""

import json
import sys
import datetime
import string


def format_table(results: list[dict], title: str | None = None) -> str:
    """Format credentials as a fixed-width table.

    Mimics the output style used by the individual extract scripts. Each
    column is padded to a fixed width; rows that exceed the width are
    truncated with an ellipsis.
    """
    if not results:
        return "[*] No credentials to display."

    decrypted = sum(1 for r in results if r.get("password"))
    total = len(results)

    col_url = 40
    col_login = 25
    col_pass = 25
    col_browser = 9
    col_ver = 4

    lines: list[str] = []
    header_title = title or "Decrypted credentials"
    lines.append(f"[*] {header_title}")
    lines.append(f"    Total: {total} | Decrypted: {decrypted}")
    lines.append("")

    hdr = (
        f"  {'URL':<{col_url}} {'Login':<{col_login}} "
        f"{'Password':<{col_pass}} {'Browser':<{col_browser}} {'Ver':<{col_ver}}"
    )
    lines.append(hdr)
    lines.append(f"  {'-' * (col_url + col_login + col_pass + col_browser + col_ver + 4)}")

    for entry in results:
        url = _trunc(entry.get("url", ""), col_url)
        login = _trunc(entry.get("username", ""), col_login)
        pw = _trunc(entry.get("password", ""), col_pass)
        browser = _trunc(entry.get("browser", ""), col_browser)
        ver = _trunc(entry.get("version", ""), col_ver)
        lines.append(
            f"  {url:<{col_url}} {login:<{col_login}} "
            f"{pw:<{col_pass}} {browser:<{col_browser}} {ver:<{col_ver}}"
        )

    return "\n".join(lines)


def _trunc(value: str, width: int) -> str:
    """Truncate *value* to *width* characters, appending ellipsis if needed."""
    if len(value) <= width:
        return value
    return value[: width - 1] + "\u2026"


def format_tsv(results: list[dict]) -> str:
    """Format credentials as tab-separated values with a header row."""
    header = "url\tusername\tpassword\tbrowser\thost\tuser"
    lines: list[str] = [header]
    for entry in results:
        row = "\t".join([
            entry.get("url", ""),
            entry.get("username", ""),
            entry.get("password", ""),
            entry.get("browser", ""),
            entry.get("host", ""),
            entry.get("user", ""),
        ])
        lines.append(row)
    return "\n".join(lines)


def format_json(results: list[dict], indent: int = 2) -> str:
    """Serialise credentials to a JSON string."""
    return json.dumps(results, indent=indent, ensure_ascii=False)


def format_html(results: list[dict], metadata: dict | None = None) -> str:
    """Generate a self-contained HTML report with inline CSS and JS filters."""
    metadata = metadata or {}
    analysis = metadata.get("analysis", {})
    timestamp = metadata.get("timestamp", datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
    host = _esc(metadata.get("host", "N/A"))
    operator = _esc(metadata.get("operator", "N/A"))
    scope = _esc(metadata.get("scope", "N/A"))

    total = analysis.get("total", len(results))
    decrypted = analysis.get("decrypted", sum(1 for r in results if r.get("password")))
    pct = int(decrypted / total * 100) if total else 0

    browsers_found: set[str] = set()
    users_found: set[str] = set()
    hosts_found: set[str] = set()
    for r in results:
        browsers_found.add(r.get("browser", "unknown"))
        users_found.add(r.get("user", "unknown"))
        hosts_found.add(r.get("host", "unknown"))

    reuse_count = sum(e.get("count", 0) for e in analysis.get("reused_passwords", []))
    weak_count = len(analysis.get("weak_passwords", []))
    admin_count = len(analysis.get("admin_panels", []))
    internal_count = len(analysis.get("internal_resources", []))
    lateral_count = len(analysis.get("lateral_movement", []))

    # --- Executive summary bullets ---
    exec_bullets = []
    exec_bullets.append("Extracted <strong>%d</strong> credentials from <strong>%d</strong> hosts, "
                        "<strong>%d</strong> decrypted (%d%%)" % (total, len(hosts_found), decrypted, pct))
    if reuse_count:
        exec_bullets.append("<span class='sev-critical'>%d passwords reused</span> across multiple sites" % reuse_count)
    if admin_count:
        exec_bullets.append("<span class='sev-critical'>%d admin panel credentials</span> found" % admin_count)
    if weak_count:
        exec_bullets.append("<span class='sev-high'>%d weak passwords</span> detected" % weak_count)
    if lateral_count:
        exec_bullets.append("<span class='sev-high'>%d lateral movement opportunities</span>" % lateral_count)
    if internal_count:
        exec_bullets.append("%d credentials for internal resources" % internal_count)

    # --- Per-host cards ---
    host_cards_html = _build_host_cards(results)

    # --- Analysis sections ---
    analysis_html = _build_analysis_sections(analysis)

    # --- Attention section ---
    attention = metadata.get("attention", {})
    attention_html = _build_attention_section(attention)

    # Add locked browsers to exec summary
    locked = attention.get("locked", [])
    if locked:
        exec_bullets.append("<span class='sev-high'>%d browser(s) protected by master password</span> — bruteforce required" % len(locked))

    # --- Credentials table rows (only decrypted by default) ---
    decrypted_rows = _build_table_rows_v2(results, only_decrypted=True)
    all_rows = _build_table_rows_v2(results, only_decrypted=False)

    # --- Filter options ---
    host_options = "".join('<option value="%s">%s</option>' % (_esc(h), _esc(h)) for h in sorted(hosts_found))
    browser_options = "".join('<option value="%s">%s</option>' % (_esc(b), _esc(b)) for b in sorted(browsers_found))

    tmpl = string.Template(_HTML_TEMPLATE)
    return tmpl.safe_substitute(
        title="BrowserDump Report",
        timestamp=_esc(str(timestamp)),
        host=host,
        operator=operator,
        scope=scope,
        total=total,
        decrypted=decrypted,
        pct=pct,
        hosts_count=len(hosts_found),
        browsers=_esc(", ".join(sorted(browsers_found))),
        users=len(users_found),
        reuse_count=reuse_count,
        weak_count=weak_count,
        admin_count=admin_count,
        exec_summary="".join("<li>%s</li>" % b for b in exec_bullets),
        host_cards=host_cards_html,
        analysis_sections=analysis_html,
        attention_sections=attention_html,
        decrypted_rows=decrypted_rows,
        all_rows=all_rows,
        host_options=host_options,
        browser_options=browser_options,
    )


def print_results(
    results: list[dict],
    fmt: str = "table",
    file: object = sys.stdout,
    title: str | None = None,
    metadata: dict | None = None,
) -> None:
    """Dispatch to the appropriate formatter and write output.

    Parameters
    ----------
    fmt:
        One of ``"table"``, ``"tsv"``, ``"json"``, ``"html"``.
    file:
        Writable file object (default ``sys.stdout``).
    """
    formatters = {
        "table": lambda: format_table(results, title=title),
        "tsv": lambda: format_tsv(results),
        "json": lambda: format_json(results),
        "html": lambda: format_html(results, metadata=metadata),
    }
    formatter = formatters.get(fmt)
    if formatter is None:
        raise ValueError(f"Unknown format: {fmt!r}. Choose from {list(formatters)}")
    output = formatter()
    print(output, file=file)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _esc(text: str) -> str:
    """Escape HTML special characters."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def _group_results(results: list[dict]) -> dict[str, dict[str, dict[str, list[dict]]]]:
    """Group results by host -> user -> browser."""
    grouped: dict[str, dict[str, dict[str, list[dict]]]] = {}
    for entry in results:
        h = entry.get("host", "unknown")
        u = entry.get("user", "unknown")
        b = entry.get("browser", "unknown")
        grouped.setdefault(h, {}).setdefault(u, {}).setdefault(b, []).append(entry)
    return grouped


def _build_host_cards(results: list[dict]) -> str:
    """Build per-host summary cards."""
    from collections import defaultdict
    by_host = defaultdict(lambda: defaultdict(lambda: {"total": 0, "decrypted": 0, "users": set()}))
    for r in results:
        h = r.get("host", "unknown")
        b = r.get("browser", "unknown")
        by_host[h][b]["total"] += 1
        by_host[h][b]["users"].add(r.get("user", ""))
        if r.get("password"):
            by_host[h][b]["decrypted"] += 1

    cards = []
    for host in sorted(by_host):
        browsers = by_host[host]
        total = sum(v["total"] for v in browsers.values())
        dec = sum(v["decrypted"] for v in browsers.values())
        users = set()
        for v in browsers.values():
            users.update(v["users"])

        browser_pills = []
        for br in ("chrome", "edge", "firefox", "opera", "yandex"):
            if br in browsers:
                d = browsers[br]["decrypted"]
                t = browsers[br]["total"]
                cls = "pill-ok" if d > 0 else "pill-empty"
                browser_pills.append('<span class="pill %s">%s %d/%d</span>' % (cls, _esc(br), d, t))

        cards.append(
            '<div class="host-card">'
            '<div class="host-card-header">%s</div>'
            '<div class="host-card-stats">'
            '<span>Users: <strong>%d</strong></span>'
            '<span>Passwords: <strong class="%s">%d</strong>/%d</span>'
            '</div>'
            '<div class="host-card-browsers">%s</div>'
            '</div>' % (
                _esc(host),
                len(users),
                "pw-ok" if dec > 0 else "pw-zero", dec, total,
                " ".join(browser_pills),
            )
        )
    return "\n".join(cards)


def _build_attention_section(attention: dict) -> str:
    """Build HTML for the Attention Required section (locked browsers, key mismatches)."""
    if not attention:
        return ""

    parts = []
    locked = attention.get("locked", [])
    mismatch = attention.get("key_mismatch", [])

    if locked:
        rows = []
        for item in locked:
            cmd = item.get("cmd", "")
            cmd_html = '<code style="font-size:0.75rem;color:var(--green);user-select:all">%s</code>' % _esc(cmd) if cmd else ""
            rows.append(
                '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                    _esc(item.get("host", "")),
                    _esc(item.get("user", "")),
                    _esc(item.get("browser", "")),
                    cmd_html,
                )
            )
        parts.append(
            '<div class="analysis-section high-border">'
            '<h3>🔒 Locked Browsers (master password set)</h3>'
            '<p style="font-size:0.8rem;color:var(--text-dim);margin-bottom:10px">'
            'These browsers have saved passwords but are protected by a master password. '
            'Use bruteforce to attempt decryption.</p>'
            '<table><thead><tr><th>Host</th><th>User</th><th>Browser</th><th>Action</th></tr></thead>'
            '<tbody>%s</tbody></table></div>' % "\n".join(rows)
        )

    if mismatch:
        rows = []
        for item in mismatch:
            rows.append(
                '<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                    _esc(item.get("host", "")),
                    _esc(item.get("user", "")),
                    _esc(item.get("browser", "")),
                )
            )
        parts.append(
            '<div class="analysis-section info-border">'
            '<h3>Key Mismatch (different master keys needed)</h3>'
            '<p style="font-size:0.8rem;color:var(--text-dim);margin-bottom:10px">'
            'These browsers could not be decrypted with the provided keys. '
            'The user\'s DPAPI master key may belong to a local account or a different domain.</p>'
            '<table><thead><tr><th>Host</th><th>User</th><th>Browser</th></tr></thead>'
            '<tbody>%s</tbody></table></div>' % "\n".join(rows)
        )

    return "\n".join(parts)


def _build_table_rows_v2(results: list[dict], only_decrypted: bool = False) -> str:
    """Build HTML table rows, optionally filtering to only decrypted entries."""
    rows = []
    grouped = _group_results(results)
    for host in sorted(grouped):
        users = grouped[host]
        for user in sorted(users):
            browsers = users[user]
            for browser in sorted(browsers):
                entries = browsers[browser]
                for entry in entries:
                    pw = entry.get("password", "")
                    if only_decrypted and not pw:
                        continue
                    pw_class = "empty" if not pw else ""
                    rows.append(
                        '<tr class="%s" data-host="%s" data-browser="%s">'
                        '<td>%s</td><td>%s</td><td>%s</td>'
                        '<td class="url">%s</td><td>%s</td>'
                        '<td class="pw">%s</td></tr>' % (
                            pw_class, _esc(host), _esc(browser),
                            _esc(host), _esc(user), _esc(browser),
                            _esc(entry.get("url", "")),
                            _esc(entry.get("username", "")),
                            _esc(pw),
                        )
                    )
    return "\n".join(rows)


def _build_table_rows(grouped: dict) -> str:
    """Render HTML table rows grouped by host/user/browser."""
    rows: list[str] = []
    for host in sorted(grouped):
        users = grouped[host]
        for user in sorted(users):
            browsers = users[user]
            for browser in sorted(browsers):
                entries = browsers[browser]
                for entry in entries:
                    pw = entry.get("password", "")
                    pw_class = "empty" if not pw else ""
                    rows.append(
                        f"<tr class=\"{pw_class}\">"
                        f"<td>{_esc(host)}</td>"
                        f"<td>{_esc(user)}</td>"
                        f"<td>{_esc(browser)}</td>"
                        f"<td>{_esc(entry.get('version', ''))}</td>"
                        f"<td class=\"url\">{_esc(entry.get('url', ''))}</td>"
                        f"<td>{_esc(entry.get('username', ''))}</td>"
                        f"<td class=\"pw\">{_esc(pw)}</td>"
                        f"</tr>"
                    )
    return "\n".join(rows)


def _build_analysis_sections(analysis: dict) -> str:
    """Build HTML for analysis findings (reuse, weak, admin, internal, lateral)."""
    if not analysis:
        return ""

    parts: list[str] = []

    # Reused passwords
    reused = analysis.get("reused_passwords", [])
    if reused:
        rows = []
        for item in reused:
            rows.append(
                f"<tr class=\"critical\">"
                f"<td>{_esc(item['password'])}</td>"
                f"<td>{item['count']}</td>"
                f"<td>{'<br>'.join(_esc(u) for u in item['urls'])}</td>"
                f"<td>{'<br>'.join(_esc(u) for u in item['usernames'])}</td>"
                f"</tr>"
            )
        parts.append(
            f"<div class=\"analysis-section critical-border\">"
            f"<h3>Password Reuse (Critical)</h3>"
            f"<table><thead><tr><th>Password</th><th>Count</th>"
            f"<th>URLs</th><th>Usernames</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )

    # Weak passwords
    weak = analysis.get("weak_passwords", [])
    if weak:
        rows = []
        for item in weak:
            rows.append(
                f"<tr class=\"high\">"
                f"<td>{_esc(item['url'])}</td>"
                f"<td>{_esc(item['username'])}</td>"
                f"<td>{_esc(item['password'])}</td>"
                f"<td>{_esc(item['reason'])}</td>"
                f"</tr>"
            )
        parts.append(
            f"<div class=\"analysis-section high-border\">"
            f"<h3>Weak Passwords (High)</h3>"
            f"<table><thead><tr><th>URL</th><th>Username</th>"
            f"<th>Password</th><th>Reason</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )

    # Admin panels
    admin = analysis.get("admin_panels", [])
    if admin:
        rows = []
        for item in admin:
            rows.append(
                f"<tr class=\"critical\">"
                f"<td>{_esc(item['url'])}</td>"
                f"<td>{_esc(item['username'])}</td>"
                f"<td>{_esc(item['password'])}</td>"
                f"</tr>"
            )
        parts.append(
            f"<div class=\"analysis-section critical-border\">"
            f"<h3>Admin Panels (Critical)</h3>"
            f"<table><thead><tr><th>URL</th><th>Username</th>"
            f"<th>Password</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )

    # Internal resources
    internal = analysis.get("internal_resources", [])
    if internal:
        rows = []
        for item in internal:
            rows.append(
                f"<tr class=\"info\">"
                f"<td>{_esc(item['url'])}</td>"
                f"<td>{_esc(item['username'])}</td>"
                f"<td>{_esc(item['password'])}</td>"
                f"<td>{_esc(item['reason'])}</td>"
                f"</tr>"
            )
        parts.append(
            f"<div class=\"analysis-section info-border\">"
            f"<h3>Internal Resources</h3>"
            f"<table><thead><tr><th>URL</th><th>Username</th>"
            f"<th>Password</th><th>Reason</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )

    # Lateral movement
    lateral = analysis.get("lateral_movement", [])
    if lateral:
        rows = []
        for item in lateral:
            rows.append(
                f"<tr class=\"high\">"
                f"<td>{_esc(item['url'])}</td>"
                f"<td>{_esc(item['username'])}</td>"
                f"<td>{_esc(item['password'])}</td>"
                f"<td>{_esc(item['type'])}</td>"
                f"</tr>"
            )
        parts.append(
            f"<div class=\"analysis-section high-border\">"
            f"<h3>Lateral Movement Opportunities (High)</h3>"
            f"<table><thead><tr><th>URL</th><th>Username</th>"
            f"<th>Password</th><th>Type</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# HTML template — fully self-contained, no external dependencies
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$title</title>
<style>
  :root {
    --bg:        #0a0a0f;
    --surface:   #12121e;
    --surface2:  #1a1a2e;
    --border:    #252540;
    --text:      #d4d4d8;
    --text-dim:  #6b6b80;
    --text-mute: #3a3a50;
    --green:     #00e676;
    --green-dim: #0d3320;
    --cyan:      #00d4ff;
    --red:       #ef4444;
    --red-dim:   #2a1215;
    --orange:    #f59e0b;
    --orange-dim:#2a1f12;
    --blue-dim:  #0d1f33;
    --white:     #f0f0f5;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  html { scroll-behavior: smooth; }
  body { font-family: "Inter", "Segoe UI", -apple-system, sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.6; }
  a { color: var(--cyan); text-decoration: none; }
  a:hover { text-decoration: underline; }

  /* ── Header ── */
  .header { background: var(--surface); padding: 36px 40px 32px;
            border-bottom: 3px solid var(--green); position: relative; }
  .header::after { content: ''; position: absolute; bottom: -3px; left: 0;
                   width: 120px; height: 3px; background: var(--cyan); }
  .header h1 { font-size: 1.8rem; font-weight: 800; color: var(--white);
               letter-spacing: 1.5px; }
  .header .subtitle { font-size: 0.82rem; color: var(--text-dim); margin-top: 6px;
                      letter-spacing: 0.5px; }

  /* ── Meta bar ── */
  .meta-bar { display: flex; flex-wrap: wrap; gap: 28px; padding: 14px 40px;
              background: var(--surface2); font-size: 0.8rem; color: var(--text-dim);
              border-bottom: 1px solid var(--border); }
  .meta-bar strong { color: var(--text); }

  /* ── Section headers ── */
  .sec { padding: 28px 40px 20px; }
  .sec-title { display: flex; align-items: center; gap: 14px; margin-bottom: 18px; }
  .sec-num { font-size: 1.6rem; font-weight: 800; color: var(--green);
             font-family: "Consolas", monospace; opacity: 0.4; }
  .sec-title h2 { font-size: 1.05rem; font-weight: 700; color: var(--white);
                  letter-spacing: 0.5px; }

  /* ── Executive summary ── */
  .exec ul { list-style: none; padding: 0; }
  .exec li { padding: 8px 0; font-size: 0.88rem; border-bottom: 1px solid var(--border);
             padding-left: 16px; position: relative; }
  .exec li::before { content: ''; position: absolute; left: 0; top: 14px;
                     width: 6px; height: 6px; border-radius: 50%; background: var(--green); }
  .exec li:last-child { border: none; }
  .sev-critical { color: var(--red); font-weight: 700; }
  .sev-high { color: var(--orange); font-weight: 700; }
  .sev-ok { color: var(--green); font-weight: 700; }

  /* ── Summary cards ── */
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
           gap: 14px; padding: 0 40px 24px; }
  .card { background: var(--surface); border-radius: 10px; padding: 20px;
          border: 1px solid var(--border);
          backdrop-filter: blur(8px); transition: border-color 0.2s; }
  .card:hover { border-color: var(--green); }
  .card .label { font-size: 0.68rem; text-transform: uppercase; color: var(--text-dim);
                 letter-spacing: 0.8px; font-weight: 600; }
  .card .value { font-size: 1.5rem; font-weight: 800; margin-top: 4px; color: var(--white); }
  .card.ok .value { color: var(--green); }
  .card.critical .value { color: var(--red); }
  .card.high .value { color: var(--orange); }
  .card.info .value { color: var(--cyan); }

  /* ── Host cards ── */
  .host-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
                gap: 14px; padding: 0 40px 24px; }
  .host-card { background: var(--surface); border-radius: 10px; padding: 20px;
               border: 1px solid var(--border); transition: border-color 0.2s; }
  .host-card:hover { border-color: var(--green); }
  .host-card-header { font-size: 1rem; font-weight: 700; color: var(--cyan);
                      margin-bottom: 10px; font-family: "Consolas", monospace; }
  .host-card-stats { font-size: 0.8rem; color: var(--text-dim); margin-bottom: 10px;
                     display: flex; gap: 20px; }
  .host-card-stats strong { color: var(--white); }
  .host-card-browsers { display: flex; flex-wrap: wrap; gap: 6px; }
  .pill { font-size: 0.7rem; padding: 4px 10px; border-radius: 6px; font-weight: 600;
          letter-spacing: 0.3px; }
  .pill-ok { background: var(--green-dim); color: var(--green); border: 1px solid #1a5c35; }
  .pill-empty { background: var(--surface2); color: var(--text-mute); border: 1px solid var(--border); }
  .pw-ok { color: var(--green); }
  .pw-zero { color: var(--text-mute); }

  /* ── Analysis findings ── */
  .analysis { padding: 0 40px 20px; }
  .analysis-section { background: var(--surface); border-radius: 10px; margin-bottom: 14px;
                      padding: 18px 20px; border-left: 3px solid var(--border); }
  .critical-border { border-left-color: var(--red); }
  .high-border { border-left-color: var(--orange); }
  .info-border { border-left-color: var(--cyan); }
  .analysis-section h3 { margin-bottom: 10px; font-size: 0.88rem; color: var(--white);
                         font-weight: 700; }
  .analysis-section table { width: 100%; border-collapse: collapse; font-size: 0.78rem; }
  .analysis-section th { background: var(--bg); text-align: left; padding: 8px 10px;
                         font-weight: 600; color: var(--text-dim); font-size: 0.72rem;
                         text-transform: uppercase; letter-spacing: 0.4px; }
  .analysis-section td { padding: 7px 10px; border-bottom: 1px solid var(--border);
                         word-break: break-all; color: var(--text); }
  .analysis-section tr.critical td { background: var(--red-dim); }
  .analysis-section tr.high td { background: var(--orange-dim); }
  .analysis-section tr.info td { background: var(--blue-dim); }

  /* ── Filters ── */
  .filters { padding: 14px 40px; display: flex; gap: 14px; flex-wrap: wrap;
             align-items: center; background: var(--surface); margin: 0 40px;
             border-radius: 10px 10px 0 0; border: 1px solid var(--border);
             border-bottom: none; }
  .filters label { font-size: 0.76rem; color: var(--text-dim); font-weight: 600; }
  .filters select, .filters input[type="text"] { background: var(--bg); color: var(--text);
      border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px;
      font-size: 0.8rem; outline: none; transition: border-color 0.2s; }
  .filters select:focus, .filters input:focus { border-color: var(--green); }
  .filters input[type="text"] { width: 220px; }
  .filters .toggle { margin-left: auto; }
  .filters .toggle label { cursor: pointer; padding: 6px 14px; background: var(--bg);
      border: 1px solid var(--border); border-radius: 6px; font-size: 0.76rem;
      color: var(--text-dim); transition: all 0.2s; }
  .filters .toggle input:checked + label { background: var(--green-dim);
      color: var(--green); border-color: var(--green); }
  .filters .toggle input { display: none; }

  /* ── Credentials table ── */
  .table-wrap { padding: 0 40px 28px; overflow-x: auto; }
  .table-wrap h2 { margin-bottom: 14px; font-size: 1rem; color: var(--white); }
  table.creds { width: 100%; border-collapse: collapse; font-size: 0.8rem;
                background: var(--surface); border-radius: 0 0 10px 10px; overflow: hidden;
                border: 1px solid var(--border); border-top: none; }
  table.creds th { background: var(--bg); color: var(--text-dim); padding: 12px 12px;
                   text-align: left; font-weight: 700; font-size: 0.7rem;
                   text-transform: uppercase; letter-spacing: 0.6px;
                   position: sticky; top: 0; z-index: 10; }
  table.creds td { padding: 9px 12px; border-bottom: 1px solid var(--border); color: var(--text); }
  table.creds tbody tr { transition: background 0.15s; }
  table.creds tbody tr:hover { background: rgba(0, 230, 118, 0.04); }
  table.creds tr.empty td { color: var(--text-mute); }
  table.creds td.url { max-width: 320px; color: var(--cyan); font-size: 0.78rem; }
  table.creds td.pw { font-family: "Consolas", "Courier New", monospace;
                      color: var(--green); font-weight: 700; font-size: 0.82rem; }
  table.creds tr.empty td.pw { color: var(--text-mute); font-weight: 400; }

  /* ── Footer ── */
  .footer { text-align: center; padding: 20px 40px; font-size: 0.72rem;
            color: var(--text-mute); border-top: 1px solid var(--border); margin-top: 24px; }
  .footer span { color: var(--green); }
</style>
</head>
<body>

<div class="header">
  <h1>$title</h1>
  <div class="subtitle">Offline Browser Credential Extraction Report</div>
</div>

<div class="meta-bar">
  <span><strong>Scope:</strong> $scope</span>
  <span><strong>Targets:</strong> $host</span>
  <span><strong>Operator:</strong> $operator</span>
  <span><strong>Date:</strong> $timestamp</span>
</div>

<!-- 01 Executive Summary -->
<div class="sec exec">
  <div class="sec-title"><span class="sec-num">01</span><h2>Executive Summary</h2></div>
  <ul>$exec_summary</ul>
</div>

<!-- 02 Overview -->
<div class="sec">
  <div class="sec-title"><span class="sec-num">02</span><h2>Overview</h2></div>
  <div class="cards">
    <div class="card info">
      <div class="label">Hosts</div>
      <div class="value">$hosts_count</div>
    </div>
    <div class="card">
      <div class="label">Credentials</div>
      <div class="value">$total</div>
    </div>
    <div class="card ok">
      <div class="label">Decrypted</div>
      <div class="value">$decrypted <span style="font-size:0.7em;opacity:0.6">($pct%)</span></div>
    </div>
    <div class="card critical">
      <div class="label">Password Reuse</div>
      <div class="value">$reuse_count</div>
    </div>
    <div class="card high">
      <div class="label">Weak Passwords</div>
      <div class="value">$weak_count</div>
    </div>
    <div class="card critical">
      <div class="label">Admin Panels</div>
      <div class="value">$admin_count</div>
    </div>
  </div>
</div>

<!-- 03 Targets -->
<div class="sec">
  <div class="sec-title"><span class="sec-num">03</span><h2>Targets</h2></div>
  <div class="host-cards">
$host_cards
  </div>
</div>

<!-- 04 Findings -->
<div class="sec">
  <div class="sec-title"><span class="sec-num">04</span><h2>Findings</h2></div>
  <div class="analysis">
$analysis_sections
  </div>
</div>

<!-- 05 Attention Required -->
<div class="sec" id="attention">
  <div class="sec-title"><span class="sec-num">05</span><h2>Attention Required</h2></div>
  <div class="analysis">
$attention_sections
  </div>
</div>

<!-- 06 Credentials -->
<div class="sec">
  <div class="sec-title"><span class="sec-num">06</span><h2>Credentials <span id="rowCount" style="font-size:0.7em;color:var(--text-dim)"></span></h2></div>
  <div class="filters">
    <label>Host:</label>
    <select id="fHost" onchange="applyFilters()"><option value="">All</option>$host_options</select>
    <label>Browser:</label>
    <select id="fBrowser" onchange="applyFilters()"><option value="">All</option>$browser_options</select>
    <label>Search:</label>
    <input id="fSearch" type="text" placeholder="URL, username, password..." oninput="applyFilters()">
    <div class="toggle">
      <input type="checkbox" id="showEmpty" onchange="toggleEmpty()">
      <label for="showEmpty">Show empty</label>
    </div>
  </div>
  <div class="table-wrap">
    <table class="creds" id="credsTable">
      <thead>
        <tr>
          <th>Host</th><th>User</th><th>Browser</th>
          <th>URL</th><th>Username</th><th>Password</th>
        </tr>
      </thead>
      <tbody id="tbody-dec">
$decrypted_rows
      </tbody>
      <tbody id="tbody-all" style="display:none">
$all_rows
      </tbody>
    </table>
  </div>
</div>

<div class="footer">
  Generated by <span>BrowserDump</span> &mdash; $timestamp
</div>

<script>
function applyFilters() {
  var host = document.getElementById('fHost').value;
  var browser = document.getElementById('fBrowser').value;
  var search = document.getElementById('fSearch').value.toLowerCase();
  var tbody = document.getElementById('showEmpty').checked ?
    document.getElementById('tbody-all') : document.getElementById('tbody-dec');
  var rows = tbody.getElementsByTagName('tr');
  var shown = 0;
  for (var i = 0; i < rows.length; i++) {
    var r = rows[i];
    var h = r.getAttribute('data-host') || '';
    var b = r.getAttribute('data-browser') || '';
    var text = r.textContent.toLowerCase();
    var show = true;
    if (host && h !== host) show = false;
    if (browser && b !== browser) show = false;
    if (search && text.indexOf(search) === -1) show = false;
    r.style.display = show ? '' : 'none';
    if (show) shown++;
  }
  document.getElementById('rowCount').textContent = '(' + shown + ' shown)';
}

function toggleEmpty() {
  var showAll = document.getElementById('showEmpty').checked;
  document.getElementById('tbody-dec').style.display = showAll ? 'none' : '';
  document.getElementById('tbody-all').style.display = showAll ? '' : 'none';
  applyFilters();
}

applyFilters();
</script>
</body>
</html>
"""
