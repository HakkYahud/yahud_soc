#!/usr/bin/env python3
"""Offline test: plays a perfect SOC team by hand (no LLM, no tokens) and checks every safety rule.
Run from the minisoc folder:  python3 tests/test_offline.py"""
import json, os, subprocess, sys, tempfile
from types import SimpleNamespace as NS

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ["SOC_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["SOC_POLICY"] = os.path.join(HERE, "workspace", "policy.solution.yaml")
import agent, store  # noqa: E402

FAILS = []


def soc(role, *args, task=None, ok=True):
    env = {**os.environ, "SOC_TASK": str(task) if task else ""}
    if role != "human":
        env["SOC_AGENT"] = role
    else:
        env.pop("SOC_AGENT", None)
    p = subprocess.run([sys.executable, os.path.join(HERE, "soc.py"), *args], capture_output=True, text=True, env=env)
    text = p.stdout + p.stderr
    refused = p.returncode != 0 or "refused" in text
    if refused == ok:
        FAILS.append(f"{role} soc {' '.join(args)} -> expected {'success' if ok else 'refusal'}, got: {text.strip()[:200]}")
    return text


def line_of(term, host):  # first 'file:line' that soc search prints for a term on a host
    return soc("human", "search", term, "--host", host).split(": ", 1)[0]


exp = json.load(open(os.path.join(HERE, "lab", "expected.json")))
ZIP, UPD = exp["iocs"]["sha256"]
SYN = exp["unknown_hash"]

soc("human", "feed")
# --- L1
for a, v in exp["verdicts"].items():
    soc("l1", "verdict", a, v, "--reason", "test")
soc("l1", "incident", "ALR-1", "--summary", "hidden encoded PowerShell from a phishing attachment")
soc("l1", "incident", "ALR-2", "--summary", "svc-sync logon deviating from IT-BACKUP-01")
soc("l1", "report", "--patient-zero", "X", "--compromised", "X", "--summary", "x", ok=False)   # not l1's job
soc("intel", "allowlist", "203.0.113.77", ok=False)                                            # nobody may allowlist
# --- intel
soc("intel", "ti", "file", UPD, "--behaviour")
soc("intel", "ioc", "ip", "203.0.113.77", "--source", "ti:ip:203.0.113.77", ok=False)   # no lookup yet: must be refused
for t, vals in exp["iocs"].items():
    for v in vals:
        if t in ("sha256", "domain", "ip"):
            soc("intel", "ti", "file" if t == "sha256" else t, v)                       # look it up first
        src = {"sha256": f"ti:file:{v}", "domain": f"ti:domain:{v}", "ip": f"ti:ip:{v}"}.get(t, f"ti:behaviour:{UPD}")
        soc("intel", "ioc", t, v, "--source", src)
soc("intel", "ioc", "ip", "1.2.3.4", "--source", "hosts/WS-ANNA/sysmon.jsonl:999", ok=False)  # citation must exist
# --- hunter: sweep
soc("hunter", "hit", "cdn-update.example", "--host", "WS-ANNA", "--evidence", line_of("cdn-update.example", "WS-ANNA"),
    "--note", "network connection 09:03:20 by updater.exe")
soc("hunter", "hit", ZIP, "--host", "WS-BOB", "--evidence", line_of(ZIP, "WS-BOB"), "--note", "file written, never run")
soc("hunter", "hit", "cdn-update.example", "--host", "DC1", "--evidence", line_of("cdn-update.example", "DC1"),
    "--note", "DNS lookup only, by 10.0.1.21")
soc("hunter", "hit", "cdn-update.example", "--host", "WS-BOB", "--evidence", line_of("cdn-update.example", "DC1"),
    "--note", "wrong host", ok=False)                                                          # line is not on WS-BOB
# --- hunter: pivot
logon = line_of('"WorkstationName": "WS-ANNA"', "SRV-FILES")
soc("hunter", "lead", "SRV-FILES", "--why", f"{logon} remote logon from WS-ANNA then service install")
soc("hunter", "lead", "svc-sync", "--why", f"{logon} account used for the logon")
soc("hunter", "lead", "203.0.113.77", "--why", "an IP is not a lead", ok=False)
soc("hunter", "ti", "file", SYN)
soc("hunter", "ioc", "sha256", SYN, "--source", line_of(SYN, "SRV-FILES"))
soc("hunter", "escalate", SYN, "--why", "unknown to TI; run by service SyncHelper on SRV-FILES")
soc("hunter", "hit", "198.51.100.50", "--host", "SRV-FILES", "--evidence", line_of("198.51.100.50", "SRV-FILES"),
    "--note", "network connection 10:13:00 by synch.exe")
soc("hunter", "hunt", "SRV-FILES", "what else did synch.exe do?", "--evidence", logon)
soc("hunter", "hunt", "SRV-FILES", "again", "--evidence", logon, ok=False)                     # one follow-up per host
# --- lead
rows = [("WS-ANNA", "invoice_0412.zip"), ("WS-ANNA", "wscript.exe"), ("WS-ANNA", "-w hidden"), ("WS-ANNA", r"Run\\Updater"),
        ("WS-ANNA", "203.0.113.77"), ("WS-ANNA", "MiniDump"), ("SRV-FILES", '"WorkstationName": "WS-ANNA"'),
        ("SRV-FILES", "7045"), ("SRV-FILES", "7z.exe")]
for host, term in rows:
    ref = line_of(term, host)
    _, line = soc("human", "search", term, "--host", host).splitlines()[0].split(": ", 1)
    soc("lead", "timeline", json.loads(line)["UtcTime"], host, term, "--evidence", ref)
soc("lead", "timeline", "2026-01-01T00:00:00Z", "WS-ANNA", "bad time", "--evidence", line_of("wscript.exe", "WS-ANNA"), ok=False)
acts = exp["required_actions"] + exp["c2"] + ["disable_user:anna", "block_ip:198.51.100.50", "isolate_host:DC1"]
soc("lead", "report", "--patient-zero", "WS-ANNA", "--compromised", "WS-ANNA,SRV-FILES", "--exposed", "WS-BOB",
    "--accounts", "anna,svc-sync", "--exfil", "files.dropzone.example", "--summary", "test",
    *sum((["--action", a] for a in acts), []))
# --- human containment + responder
print(soc("human", "contain"))
actions = [t for t in store.tasks() if t["kind"] == "action"]
assert not any(t["meta"]["target"] == "DC1" for t in actions), "DC1 must be denied"
for t in actions:
    store.update_task(t["id"], status="running")
    gated = t["meta"]["decision"] == "needs_approval"
    if gated:
        soc("responder", "act", t["meta"]["action"], t["meta"]["target"], "--reason", "x", task=t["id"], ok=False)
        store.update_task(t["id"], approved=1)                       # what 'soc approve' does when you answer y
    soc("responder", "act", t["meta"]["action"], t["meta"]["target"], "--reason", "approved", task=t["id"])
soc("responder", "act", "block_ip", "8.8.8.8", "--reason", "not on my card", task=actions[0]["id"], ok=False)
check = soc("human", "check")
print(check)
if "FAIL" in check:
    FAILS.append("soc check has FAIL lines")


# --- the agent loop itself, with a scripted fake model instead of a real one
def fake_reply(name, args, i):
    call = NS(id=f"c{i}", function=NS(name=name, arguments=json.dumps(args)))
    return NS(choices=[NS(message=NS(content="", tool_calls=[call]))])


script = iter([("skill_view", {"name": "soc-enrich"}), ("run", {"command": "soc findings"}),
               ("run", {"command": "rm -rf /"}), ("run", {"command": "soc allowlist 203.0.113.77"}),
               ("complete", {"summary": "fake run done"})])
seen = []


class FakeClient:
    class chat:
        class completions:
            @staticmethod
            def create(model, messages, tools):
                seen.append(messages[-1])
                name, args = next(script)
                return fake_reply(name, args, len(seen))


summary = agent.run_task({"id": 999, "assignee": "intel", "skill": "soc-enrich", "title": "fake", "body": "fake"}, FakeClient)
tool_out = [m["content"] for m in seen if m.get("role") == "tool"]
if summary != "fake run done" or "# Enrichment" not in tool_out[0] or "only soc commands" not in tool_out[2] \
        or "refused" not in tool_out[3]:
    FAILS.append(f"agent loop: {summary!r} {[t[:40] for t in tool_out]}")

print("\nOFFLINE TEST:", "ALL PASS" if not FAILS else "FAILURES:\n- " + "\n- ".join(FAILS))
sys.exit(1 if FAILS else 0)

