"""Builds one self-contained web page from the findings, so a human can read an incident without the terminal.
Every value is escaped: findings can contain text written by an attacker, and it must never run in the browser."""
import re
from datetime import datetime
from html import escape

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1b2430;--dim:#5b6675;--line:#dde2e8;--red:#b3261e;--redbg:#fbe9e7;
--amber:#8a5300;--amberbg:#fdf0d9;--green:#1c6b3c;--greenbg:#e4f3e9;--blue:#1f4f8f;--bluebg:#e5edf8}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--ink:#e6eaf0;--dim:#9aa6b5;--line:#2d3642;
--red:#ff9b91;--redbg:#40201d;--amber:#f5c06b;--amberbg:#3a2c12;--green:#8fd6a8;--greenbg:#18341f;--blue:#9cc1f5;--bluebg:#1b2c45}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;line-height:1.25;margin:0 0 4px}
h2{font-size:18px;margin:36px 0 10px}
.dim{color:var(--dim)} .small{font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:16px}
.facts b{display:block;font-size:13px;font-weight:600;color:var(--dim);margin-bottom:6px}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;min-width:560px} th,td{text-align:left;vertical-align:top;padding:9px 14px;border-top:1px solid var(--line)}
tr:first-child th{border-top:0} th{font-size:13px;color:var(--dim);font-weight:600;white-space:nowrap}
td{overflow-wrap:anywhere} td:first-child{overflow-wrap:normal} .nw{white-space:nowrap}
code{font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.tag{display:inline-block;padding:1px 8px;border-radius:5px;font-size:13px;font-weight:600;white-space:nowrap;margin:0 4px 4px 0;
background:var(--bluebg);color:var(--blue)}
.red{background:var(--redbg);color:var(--red)} .amber{background:var(--amberbg);color:var(--amber)}
.green{background:var(--greenbg);color:var(--green)} .plain{background:var(--line);color:var(--ink)}
details{margin-top:10px;overflow:hidden} summary{cursor:pointer;font-weight:600;padding:6px 0}
.card p{margin:0 0 8px} .card p:last-child{margin:0}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;margin:0}
@media print{body{background:#fff}main{max-width:none;padding:0}}
"""
VERDICT = {"tp": ("Real threat", "red"), "fp": ("False positive", "green")}
DECISION = {"deny": ("Denied by policy", "plain"), "needs_approval": ("Needs approval", "amber"), "auto": ("Automatic", "blue")}


def e(x):
    return escape(str(x if x is not None else ""))


def tag(text, style=""):
    return f'<span class="tag {style}">{e(text)}</span>'


def table(heads, rows, empty):
    """rows hold ready-made HTML: every value in them must already have gone through e(), tag() or code()."""
    if not rows:
        return f'<p class="dim">{e(empty)}</p>'
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="wrap"><table><tr>{"".join(f"<th>{e(h)}</th>" for h in heads)}</tr>{body}</table></div>'


def code(x):
    return f"<code>{e(x)}</code>"


def unique(items, key):
    seen, kept = set(), []
    for i in items:
        if key(i) not in seen:
            seen.add(key(i))
            kept.append(i)
    return kept


def elapsed(first, now):
    try:
        a, b = (datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S") for t in (first, now))
        m = int((b - a).total_seconds() // 60)
        return f"+{m // 60} h {m % 60:02d}" if m >= 60 else f"+{m} min"
    except ValueError:
        return ""


def build(findings, tasks, alerts, actions):
    by = lambda k: [f for f in findings if f["kind"] == k]
    rep = (by("report") or [{}])[-1]
    title = {a["id"]: a for a in alerts}
    red, amber = set(rep.get("compromised", [])), set(rep.get("exposed", []))
    host = lambda h: tag(h, "red" if h in red else "amber" if h in amber else "plain")
    names = lambda xs, style: "".join(tag(x, style) for x in xs) or '<span class="dim">None recorded</span>'
    incident = next((f for f in by("incident") if not f.get("related")), None)
    first = title.get(incident["alert"], {}) if incident else {}
    out = [f"<h1>{e(first.get('title') or 'No incident opened yet')}</h1>"]
    if incident:
        out.append(f'<p class="dim">Incident opened from {e(incident["alert"])}. All event times are UTC.</p>')

    waiting = [t for t in tasks if t["status"] == "blocked"]
    if waiting:
        out.append(f'<h2>Waiting for you ({len(waiting)})</h2>' + table(["Task", "What", "Next step"], [
            (e(t["id"]), e(t["title"]) + (f'<br><span class="dim small">{e(t["body"])}</span>' if t["kind"] == "escalation" else ""),
             code("soc approve") if t["kind"] == "action" else "Investigate it yourself" if t["assignee"] == "human"
             else code(f"soc retry {t['id']}")) for t in waiting], ""))

    if rep:
        out.append('<h2>At a glance</h2><div class="facts" style="margin-top:0">' + "".join(f'<div class="card"><b>{h}</b>{v}</div>' for h, v in (
            ("Patient zero", host(rep.get("patient_zero"))), ("Compromised hosts", names(rep.get("compromised", []), "red")),
            ("Exposed hosts", names(rep.get("exposed", []), "amber")), ("Accounts used", names(rep.get("accounts", []), "plain")))) + "</div>")
        if rep.get("exfil"):
            out.append(f'<div class="card" style="margin-top:12px"><b class="dim small">Data theft</b><br>{e(rep["exfil"])}</div>')
    else:
        out.append('<h2>At a glance</h2><p class="dim">No report yet: the lead writes it at the end.</p>')

    rows = sorted(unique(by("timeline"), lambda f: (f["time"][:19], f["host"], f["evidence"])), key=lambda f: f["time"])
    out.append("<h2>Timeline</h2>" + table(["Time", "Host", "Event and evidence"], [
        (f'<span class="nw">{e(f["time"][11:19])}</span><br><span class="dim small nw">{e(f["time"][:10] if i == 0 else elapsed(rows[0]["time"], f["time"]))}</span>',
         host(f["host"]), e(f["event"]) + f'<br><span class="dim">{code(f["evidence"])}</span>') for i, f in enumerate(rows)], "No timeline recorded yet."))

    if rep.get("summary"):                            # one long paragraph: one line per sentence reads better
        lines = re.split(r"(?<=[.;])\s+(?=[A-Z])", str(rep["summary"]))
        out.append("<h2>Summary by the lead</h2><div class=\"card\">" + "".join(f"<p>{e(x)}</p>" for x in lines) + "</div>")

    out.append("<h2>Proposed actions</h2>" + table(["Action", "Target", "Policy", "Status"], [
        (code(a["action"]), e(a["target"]), tag(*DECISION.get(a["decision"], (a["decision"], "plain")))
         + (f'<br><span class="dim small">{e(a["why"])}</span>' if a["why"] else ""), e(a["status"])) for a in actions], "None proposed yet."))

    out.append("<h2>Alerts</h2>" + table(["Alert", "Verdict", "Reason"], [
        (f'<b>{e(v["alert"])}</b><br><span class="dim small">{e(title.get(v["alert"], {}).get("title"))}</span>',
         tag(*VERDICT.get(v["verdict"], (v["verdict"], "plain"))), e(v["reason"])) for v in by("verdict")], "No verdict recorded yet."))

    iocs = sorted(unique(by("ioc"), lambda f: (f["type"], f["value"].lower())), key=lambda f: f["type"])
    out.append(f"<h2>Indicators ({len(iocs)})</h2>" + table(["Type", "Value", "Source"], [
        (e(f["type"]), code(f["value"]), code(f["source"])) for f in iocs], "None recorded yet."))

    hits = sorted(unique(by("hit"), lambda f: (f["host"], f["ioc"].lower(), f["evidence"])), key=lambda f: f["host"])
    out.append("<h2>Details</h2>")
    out.append(f"<details><summary>Sightings by host ({len(hits)})</summary>" + table(["Host", "Indicator", "What it shows", "Evidence"], [
        (host(f["host"]), code(f["ioc"]), e(f["note"]), code(f["evidence"])) for f in hits], "None recorded yet.") + "</details>")
    leads = by("lead")
    out.append(f"<details><summary>Leads ({len(leads)})</summary>" + table(["Host or account", "Why", "By"], [
        (e(f["value"]), e(f["why"]), e(f["agent"])) for f in leads], "None recorded yet.") + "</details>")
    out.append(f"<details><summary>Agent work ({len(tasks)} tasks)</summary>" + table(["Task", "Agent", "Status", "Title and closing note"], [
        (e(t["id"]), e(t["assignee"]), tag(t["status"], {"done": "green", "blocked": "amber"}.get(t["status"], "")),
         f'<b>{e(t["title"])}</b>' + (f'<pre class="small">{e(t["summary"])}</pre>' if t["summary"] else "")) for t in tasks], "No tasks yet.") + "</details>")
    out.append(f'<p class="dim small" style="margin-top:36px">Generated {datetime.now():%Y-%m-%d %H:%M} by soc html. '
               "Written by AI agents: check the cited evidence before you act on it.</p>")
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{e(first.get('title') or 'SOC report')}</title><style>{CSS}</style></head><body><main>{''.join(out)}</main></body></html>")
