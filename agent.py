"""The agent loop: one LLM, one task, three tools. This is all an 'agent' is.
Works with any OpenAI-compatible API (DeepSeek, OpenAI, LiteLLM, Ollama, vLLM...)."""
import json, os, re, shlex, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENTS = os.path.join(HERE, "workspace", "agents")
MAX_TURNS = int(os.environ.get("SOC_MAX_TURNS", "40"))
MAX_OUTPUT = int(os.environ.get("SOC_MAX_OUTPUT", "6000"))

TOOLS = [
    {"type": "function", "function": {
        "name": "skill_view", "description": "Load the full instructions (playbook) of one of your skills, by name.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "run", "description": "Run ONE command of the SOC toolbelt and get its output, e.g. "
        "soc search \"cdn-update.example\" --host WS-ANNA . Only commands starting with 'soc' are allowed. "
        "Run 'soc --help' or 'soc <command> --help' to see the options. "
        "To search text that starts with a dash, put -- first: soc search -- -enc",
        "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}},
    {"type": "function", "function": {
        "name": "complete", "description": "Finish your task with a short summary for the humans. "
        "Only what you recorded with soc commands counts; the summary is just a note.",
        "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}}},
]


def skills(role):
    """{name: (description, full text)} from agents/<role>/skills/*/SKILL.md"""
    found, root = {}, os.path.join(AGENTS, role, "skills")
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        text = open(os.path.join(root, name, "SKILL.md"), encoding="utf-8").read()
        m = re.search(r"^description:\s*(.+)$", text, re.M)
        found[name] = (m.group(1).strip() if m else "", text)
    return found


def system_prompt(role):
    """The context the model always sees: its identity (SOUL.md) + a one-line menu of its skills."""
    soul = open(os.path.join(AGENTS, role, "SOUL.md"), encoding="utf-8").read()
    menu = "\n".join(f"- {n}: {d}" for n, (d, _) in skills(role).items())
    return f"{soul}\n\nYour skills (load the full text with skill_view before you start):\n{menu}"



def run_soc(command, role, task_id):
    """Execute one toolbelt command AS this agent. No shell: pipes, ';' and other programs are impossible."""
    try:
        argv = shlex.split(command)
    except ValueError as ex:
        return f"error: {ex}"
    if not argv or argv[0] != "soc":
        return "error: only soc commands are allowed"
    env = {**os.environ, "SOC_AGENT": role, "SOC_TASK": str(task_id)}
    p = subprocess.run([sys.executable, os.path.join(HERE, "soc.py")] + argv[1:], capture_output=True, text=True, timeout=60, env=env)
    text = (p.stdout + p.stderr).strip() or "(no output)"
    if len(text) > MAX_OUTPUT:                        # warn the human AND the agent: a silent cut hides evidence
        total = len(text)
        text = text[:MAX_OUTPUT].rsplit("\n", 1)[0]   # don't leave half a log line
        print(f"  WARNING [{role}] output cut: {len(text)} of {total} characters shown for: {command[:100]}")
        text += "\n(OUTPUT CUT: some results are missing. Narrow your search with --host or a more specific term.)"
    return text

def make_client():
    from openai import OpenAI
    return OpenAI(base_url=os.environ["LLM_BASE_URL"], api_key=os.environ["LLM_API_KEY"])


def save_transcript(role, task, messages):
    """Write the whole conversation to transcripts/task-<id>-<role>-try<n>.md, so a human can review it."""
    folder = os.path.join(HERE, "transcripts")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"task-{task['id']}-{role}-try{task.get('failures', 0) + 1}.md")
    with open(path, "w", encoding="utf-8") as f:
        for m in messages:
            f.write(f"\n===== {m['role'].upper()} =====\n")
            if m.get("reasoning_content"):
                f.write(f"[thinking] {m['reasoning_content']}\n")
            f.write((m.get("content") or "") + "\n")
            for c in m.get("tool_calls", []):
                f.write(f"-> {c['function']['name']} {c['function']['arguments']}\n")


def run_task(task, client=None):
    role, client = task["assignee"], client or make_client()
    sk = skills(role)
    messages = [{"role": "system", "content": system_prompt(role)},
                {"role": "user", "content": f"Task #{task['id']}: {task['title']}\nSkill to use: {task['skill']}\n\n{task['body']}"}]
    for turn in range(MAX_TURNS):
        reply = client.chat.completions.create(model=os.environ.get("LLM_MODEL", "deepseek-chat"),
                                               messages=messages, tools=TOOLS)
        msg = reply.choices[0].message
        calls = msg.tool_calls or []
        messages.append({"role": "assistant", "content": msg.content or "",
                         **({"tool_calls": [{"id": c.id, "type": "function", "function": {
                             "name": c.function.name, "arguments": c.function.arguments}} for c in calls]} if calls else {})})
        if getattr(msg, "reasoning_content", None) is not None:      # DeepSeek needs its thinking sent back
            messages[-1]["reasoning_content"] = msg.reasoning_content
        save_transcript(role, task, messages)
        if not calls:      # the model answered in prose: push it back to its tools
            messages.append({"role": "user", "content": "Use your tools. Call complete when you are finished."})
            continue
        for c in calls:
            try:
                args = json.loads(c.function.arguments or "{}")
            except ValueError:
                args = {}
            if c.function.name == "complete":
                return args.get("summary", "")
            if c.function.name == "skill_view":
                result = sk.get(args.get("name", ""), (None, f"no skill named {args.get('name')}; yours: {', '.join(sk)}"))[1]
            elif c.function.name == "run":
                result = run_soc(args.get("command", ""), role, task["id"])
            else:
                result = f"unknown tool {c.function.name}"
            print(f"  [{role} {turn + 1}] {c.function.name} {json.dumps(args)[:140]}\n      -> {result[:200]!r}")
            messages.append({"role": "tool", "tool_call_id": c.id, "content": result})
    raise RuntimeError(f"no complete() after {MAX_TURNS} turns")

