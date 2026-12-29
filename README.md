# yahud_soc

A small Security Operations Center run by AI agents. Five agents triage alerts, enrich indicators, hunt across
hosts, write the incident report and carry out approved containment (simulated).

This is a training project. The evidence in `lab/` is fake.

**The main principle: the model proposes, a trusted source confirms, and the code enforces.**

## Contents

- [How an alert is handled](#how-an-alert-is-handled)
- [Project files](#project-files)
- [Setup and first run](#setup-and-first-run)
- [How an agent works](#how-an-agent-works)
- [Agents and subagents](#agents-and-subagents)
- [SOUL.md and skills](#soulmd-and-skills)
- [Shared memory](#shared-memory)
- [Hunting](#hunting)
- [Safety rules](#safety-rules)
- [Triage method](#triage-method)
- [Adding something new](#adding-something-new)
- [Before using real data](#before-using-real-data)

## How an alert is handled

```mermaid
flowchart LR
    A[Alert] --> L1[l1<br>triage]
    L1 -->|fp| X[Verdict recorded]
    L1 -->|not sure| H[Human]
    L1 -->|tp| I[intel<br>enrich]
    I --> HU[hunter<br>sweep and pivot]
    HU --> LE[lead<br>timeline and report]
    LE --> P{Policy}
    P -->|deny| D[Refused]
    P -->|needs approval| AP[Human approves]
    P -->|auto| R[responder<br>act]
    AP --> R
```

| Agent | Question it answers | Skill | Permissions |
|---|---|---|---|
| `l1` | Is this alert real? | `soc-triage` | search, ti, record, incident |
| `intel` | Which indicators are bad, and what is linked to them? | `soc-enrich` | search, ti, record |
| `hunter` | Where else, and where did the attacker go next? | `soc-hunt` | search, ti, record |
| `lead` | What happened, and what should we do? | `soc-lead` | search, ti, record, timeline, report |
| `responder` | Carry out one approved action | `soc-respond` | act |

## Project files

| Path | Role |
|---|---|
| `agent.py` | The engine: the loop between the model and its tools |
| `soc.py` | The `soc` commands and every safety rule |
| `store.py` | The shared memory: a SQLite file with two tables |
| `page.py` | The web page made by `soc html` |
| `workspace/agents/<role>/SOUL.md` | Who the agent is |
| `workspace/agents/<role>/skills/<name>/SKILL.md` | How to do a kind of work |
| `workspace/roles.yaml` | Which commands each agent may run |
| `workspace/policy.yaml` | Which containment actions are allowed |
| `lab/` | The exercise: alerts, fake logs, fake threat intel, expected answers |

In short: `agent.py` makes the agent run, the skills make it good, and `soc.py` keeps it safe.

## Setup and first run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install openai pyyaml
```

Set the model in your terminal. Any OpenAI-compatible API that supports tools works. Never commit the key.

```bash
export LLM_BASE_URL="https://..."
export LLM_API_KEY="..."
export LLM_MODEL="model-name"
```

Then run the exercise:

```bash
python3 soc.py feed       # create one triage task per alert
python3 soc.py run        # agents work until the board is idle
python3 soc.py board      # see the tasks
python3 soc.py findings   # see what was recorded
python3 soc.py show-timeline   # see the attack in time order
python3 soc.py html --open     # read the whole incident as a web page
python3 soc.py policy     # preview the decision for each proposed action
python3 soc.py contain    # create the action tasks
python3 soc.py approve    # approve or refuse the gated ones
python3 soc.py run        # responder carries out what is allowed
python3 soc.py check      # compare with the expected answers
```

Other commands: `retry <task>` restarts a stuck agent task, and `reset` deletes all tasks and findings.

| Optional variable | Default | Purpose |
|---|---|---|
| `SOC_MAX_TURNS` | 40 | Maximum calls to the model per task |
| `SOC_MAX_OUTPUT` | 6000 | Characters of command output given to the model |
| `SOC_DB` | `soc.db` | Database file |
| `SOC_POLICY` | `workspace/policy.yaml` | Policy file |

## How an agent works

An agent is **a model running in a loop with tools**. The model only reads and writes text. The code does the rest.

1. The code sends the conversation to the model.
2. The model replies with a request, for example "run `soc context`".
3. The code runs the command and adds the result to the conversation.
4. The code sends everything again, and the model chooses the next step.
5. The loop ends when the model calls `complete`.

The heart of `run_task()` in `agent.py`, simplified:

```python
messages = [{"role": "system", "content": system_prompt(role)},          # SOUL.md + list of skills
            {"role": "user", "content": f"Task #{task['id']}: ..."}]     # the task and the alert

for turn in range(MAX_TURNS):
    reply = client.chat.completions.create(model=..., messages=messages, tools=TOOLS)
    msg = reply.choices[0].message
    calls = msg.tool_calls or []
    messages.append({"role": "assistant", ...})                          # save what the model asked

    if not calls:                                                        # only text: remind it
        messages.append({"role": "user", "content": "Use your tools. ..."})
        continue

    for c in calls:
        args = json.loads(c.function.arguments or "{}")
        if c.function.name == "complete":
            return args.get("summary", "")
        if c.function.name == "skill_view":
            result = ...                                                 # the full text of one skill
        elif c.function.name == "run":
            result = run_soc(args.get("command", ""), role, task["id"])
        messages.append({"role": "tool", "tool_call_id": c.id, "content": result})

raise RuntimeError(f"no complete() after {MAX_TURNS} turns")
```

### The model has no memory

Everything it knows is in `messages`, so the whole list is sent at every turn and grows each time.
`append` only saves a message. `create` is what sends the list.

| Message role | Who is speaking |
|---|---|
| `system` | Permanent instructions: `SOUL.md` and the list of skills |
| `user` | The task, or the reminder to use the tools |
| `assistant` | The model's own earlier replies |
| `tool` | The result of a tool, given by the code |

These are not the agent roles (`l1`, `intel`, ...). They only label who is speaking.

### The three tools

| Tool | What the code does |
|---|---|
| `skill_view(name)` | Returns the full text of one of the agent's skills |
| `run(command)` | Runs one `soc` command and returns its output |
| `complete(summary)` | Ends the task |

`tool_call_id` links each result to its request. If the model asks for two commands in one reply, the code adds two
`tool` messages, each with its own ID.

### Example

```text
Turn 1  model: skill_view("soc-triage")                 code: returns the playbook
Turn 2  model: run("soc context")                       code: returns what is normal
Turn 3  model: run("soc search update.exe --host ...")  code: returns the log lines
Turn 4  model: run("soc verdict A1 tp --reason ...")    code: verdict recorded
Turn 5  model: run("soc incident A1 --summary ...")     code: creates intel, hunter and lead tasks
Turn 6  model: complete("A1 is a real attack ...")      the loop ends
```

If a task fails, `soc run` tries it once more with a new conversation. After two failures it is `blocked`.

## Agents and subagents

A subagent is the same loop, started by another agent that waits for its answer.

| | Subagent | This project |
|---|---|---|
| Who starts it | A parent agent | `soc run`, which is ordinary code |
| Does the first agent wait? | Yes | No, it has already finished |
| How results are passed on | A summary returned to the parent | Findings in the database |

Separate agents give three benefits: each has one job, only the permissions it needs, and a short, clean conversation.

## SOUL.md and skills

| | `SOUL.md` | Skill (`SKILL.md`) |
|---|---|---|
| Content | Who the agent is, and rules for every task | The playbook for one kind of work |
| When the model sees it | From the first turn | Only after it asks with `skill_view` |

`skills(role)` loads every skill in the agent's folder. At first, the model sees only names and descriptions:

```python
menu = "\n".join(f"- {n}: {d}" for n, (d, _) in skills(role).items())
return f"{soul}\n\nYour skills (load the full text with skill_view before you start):\n{menu}"
```

A useful skill gives the exact command, what each answer means, and how to decide: `tp`, `fp` or escalate.
Group skills by how you investigate (process, email, identity, network), not one per ATT&CK technique.

## Shared memory

Agents never talk to each other directly. They share work through `store.py`:

| Table | Content |
|---|---|
| `tasks` | Who must do what, its status, and what it depends on |
| `findings` | Facts recorded by the agents: verdicts, IOCs, hits, timeline, report |

`depends_on` controls **when** an agent starts, and `findings` holds **what** it needs to know:

```python
def ready_tasks():
    done = {t["id"] for t in tasks("done")}
    return [t for t in tasks("ready") if all(d in done for d in t["depends_on"])]
```

Only what is recorded with a `soc` command counts. If `intel` looks up an IP but never runs `soc ioc`, `hunter`
does not see it.

### The board

`soc board` lists every task and its status. It only reads the database, and only a human can use it.

```text
  1 done     l1        ALERT ALR-1: ...
  2 done     intel     INTEL ALR-1: enrich the indicators
  3 running  hunter    HUNT ALR-1: sweep the estate and pivot  deps=[2]
  4 ready    lead      LEAD ALR-1: timeline and report  deps=[3]
  5 blocked  human     ESCALATE: ...
```

The columns are the task number, its status, who does it, its title, and the tasks it depends on.

| Status | Meaning | What to do |
|---|---|---|
| `ready` | Can start once its `deps` are done | `soc run` |
| `running` | An agent is working on it | Wait. If nothing is running, `soc retry <task>` |
| `done` | Finished | Nothing |
| `blocked` | Waits for a human, or failed twice | See below |

| Blocked task | What to do |
|---|---|
| `responder`, title `ACTION: ...` | `soc approve` |
| `human`, title `ESCALATE: ...` | Investigate it yourself |
| Any other agent | It failed twice: `soc retry <task>` |

The board shows **who is doing what**. `soc findings` shows **what they discovered**.

### How tasks are started

The code looks for work in the database, not the model. `soc run` repeats this loop, in `cmd_run()` (simplified):

```python
while True:
    ready = [t for t in store.ready_tasks() if t["assignee"] != "human"]    # read the tasks table
    if not ready:
        return out("board idle. ...")                                       # nothing left: stop
    t = ready[0]
    store.update_task(t["id"], status="running")
    summary = agent.run_task(t)                                             # start the agent named in the task
    store.update_task(t["id"], status="done", summary=summary)
```

The agent is chosen when the task is **created**, and saved in its `assignee` column. `soc run` only reads that name and
starts the matching agent:

| Created by | Assigned to |
|---|---|
| `soc feed` | `l1` |
| `soc incident` | `intel`, `hunter` and `lead` |
| `soc hunt` | `hunter` |
| `soc contain` | `responder` |
| `soc escalate` | `human` (never started by `soc run`) |

- The database is checked once after each task, so a task created by an agent is picked up by the next check.
- Checking the database uses no tokens. Only `agent.run_task()` calls the model.
- Tasks run one at a time.
- When no task is ready, `soc run` stops. It does not wait for new alerts: after a new `soc feed`, start it again.

### How commands reach the database

`soc.py` contains no SQL. Every read and write goes through `store.py`:

```text
soc board  ->  cmd_board()  ->  store.tasks()  ->  db()  ->  soc.db
               soc.py           store.py           store.py
```

```python
@contextmanager
def db():
    c = sqlite3.connect(DB)          # opens the file, or creates it
    try:
        c.row_factory = sqlite3.Row
        c.executescript(SCHEMA)      # creates the tables if they don't exist
        with c:                      # commit on success, roll back on error
            yield c
    finally:
        c.close()
```

SQLite is a single file: there is no server, address or password. `soc.db` is not committed to Git, because it is
created again when needed.

### Reading an incident as a web page

```bash
python3 soc.py html --open
```

This reads the database and writes `reports/incident.html`, then opens it in the browser. The page shows what is waiting
for a human, the hosts and accounts involved, the timeline with its evidence, the lead's summary, the proposed actions
with the policy decision, the alerts and the indicators.

- It is a snapshot: run the command again after each `soc run`.
- Only a human can create it.
- Findings can contain text written by an attacker, so `page.py` displays everything as plain text.
- `reports/` is not committed to Git, because the page contains log data.

## Hunting

There are two kinds of hunt:

| | Machines | When |
|---|---|---|
| Main hunt | All of them | Once per incident, after `intel` |
| Follow-up hunt (`soc hunt`) | One machine, in depth | Only with proof that the attack reached it |

`soc hunt` needs a log line from that machine as evidence:

| Evidence | Accepted? |
|---|---|
| Remote logon: Windows 4624, type 3 or 10 | Yes |
| New service: Windows 7045 | Yes |
| Process start (Sysmon 1) that involves an indicator already recorded with `soc ioc` | Yes |
| File only received, DNS lookup, web connection | No: record it with `soc hit` |

The check is in `cmd_hunt()`, in `soc.py`:

```python
arrival = (ev.get("EventID") == 4624 and ev.get("LogonType") in (3, 10)) or ev.get("EventID") == 7045
executed = ran_known_ioc(ev)
if not rel.startswith(f"hosts/{a.host}/") or not (arrival or executed):
    sys.exit("refused: ...")
```

`arrival` means that someone logged on from another machine, or that a service was installed. `executed` means that a
known malicious file ran. One of the two is enough.

`ran_known_ioc()` returns `True` or `False`. It compares the event with the recorded hashes, paths, file names, domains,
IPs and URLs:

```python
def ran_known_ioc(ev):
    if ev.get("EventID") != 1:
        return False
    text = " ".join(str(ev.get(k, "")) for k in ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "Hashes")).lower()
    return any(f["type"] in ("sha256", "path", "filename", "domain", "ip", "url") and f["value"].lower() in text
               for f in store.findings("ioc") if f["value"].strip())
```

Two more rules keep the investigation from growing without end:

- A machine gets only one follow-up hunt.
- A process start is not accepted for the machine where the incident started: the main hunt already covers it.

The report waits for every follow-up hunt.

**Limits:** the code checks the type of event, not who caused it. An administrator's logon is also a 4624, so `hunter`
must compare it with the approved logons in `soc context`. An indicator that is too general, such as `powershell.exe`,
would make any use of that program count as proof.

## Safety rules

`SOUL.md` and skills are only text. A model can forget them, or be tricked by text hidden in a log (prompt injection).
Real limits are in the code.

**1. An agent can only run `soc` commands, and cannot choose its identity** (`agent.py`)

```python
if not argv or argv[0] != "soc":
    return "error: only soc commands are allowed"
env = {**os.environ, "SOC_AGENT": role, "SOC_TASK": str(task_id)}
```

There is no shell, and `role` comes from the task, never from the model.

**2. Each command checks the agent's permissions** (`soc.py`, `roles.yaml`)

```python
if cap not in (roles.get("roles", {}).get(AGENT) or []):
    sys.exit(f"refused: agent '{AGENT}' is not allowed to '{cap}' (roles.yaml)")
```

No agent has `allowlist`, so none of them can silence an alert.

**3. Evidence must exist** (`soc.py`)

A hit must cite a real `file:line` that contains the indicator. A threat intel source must match a lookup that was
really made.

**4. The policy decides on containment** (`policy.yaml`)

The first matching rule wins, and anything unmatched is denied by default:

```yaml
rules:
  - action: "*"
    target: [DC1, "10.0.0.5", administrator, krbtgt]
    decision: deny
default: deny
```

**5. A person approves high-impact actions** (`soc.py`)

```python
def gate(action, decision):
    return "needs_approval" if decision == "auto" and action in HIGH_IMPACT else decision
```

Isolating a host or disabling a user always needs a human, whatever the policy says. `soc act` checks the policy and
the approval again just before acting.

## Triage method

| Verdict | What it requires |
|---|---|
| `tp` | Evidence of malicious activity |
| `fp` | Evidence of a **harmless explanation** |
| Escalate | Neither one, or the evidence conflicts |

- "Nothing bad found" is not an `fp`. It is missing evidence.
- "Unknown to threat intel" does not mean safe.
- A log is evidence that something happened. A sentence inside a log is only a claim: verify it with a trusted source.
- Known does not mean safe: account, host, path and time must all match the context.
- A file on disk is not an execution, and a DNS lookup is not a connection.

| Host role | Meaning |
|---|---|
| Patient zero | First host where attacker code ran |
| Compromised | Attacker code ran there, or the attacker logged on |
| Exposed | Received attacker material, with no sign that it ran |

## Adding something new

| Need | What to add |
|---|---|
| Same job, different method | A skill: `workspace/agents/<role>/skills/<name>/SKILL.md` |
| New data or action | A `soc` command: a `cmd_...` function and its `sub(...)` line in `main()` |
| A job that needs different permissions | An agent: its folder, a line in `roles.yaml`, and code that creates its tasks |

A new command:

```python
def cmd_hello(a):
    need("search")                 # always check a permission, or use human_only()
    out(f"Hello {a.name}")

sub("hello", cmd_hello, A("name"))  # in main()
```

`soc feed` assigns `soc-triage` to every alert. To use other triage skills, change it to choose one from the alert type.

## Before using real data

- **Model provider:** everything the agent reads is sent to the model. Use a provider the client's contract allows, or
  a model you host.
- **Clients:** one database, context and policy per client. The code chooses the client, never the agent.
- **Secrets:** API keys stay in the code's environment. The model never sees them.
- **Search errors:** "SIEM unavailable" must never look like "no results".
- **Start slowly:** comments only at first, compared with the analysts' own verdicts. Automate one alert type at a time.
- **Containment:** the agent proposes, and a person or a separate service acts.
