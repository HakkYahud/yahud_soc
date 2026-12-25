"""The shared memory of the SOC: one SQLite file with two tables.
tasks    = the board (who must do what, in which order)            -> like the lab's Kanban board
findings = the blackboard (facts the agents recorded, with a source) -> like the lab's findings store"""
import json, os, sqlite3, time
from contextlib import contextmanager

DB = os.environ.get("SOC_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "soc.db"))
SCHEMA = """
create table if not exists tasks(
  id integer primary key, title text, body text, assignee text, skill text,
  status text,                 -- ready | running | done | blocked | failed
  depends_on text default '[]', kind text default 'task', meta text default '{}',
  approved integer default 0, failures integer default 0, created_by text, summary text default '');
create table if not exists findings(id integer primary key, kind text, data text, agent text, task integer, ts real);
"""


# Columns update_task may change (names go into the SQL text, so they must come from this list).
UPDATABLE = {"title", "body", "assignee", "skill", "status", "depends_on", "kind", "meta",
             "approved", "failures", "created_by", "summary"}


@contextmanager
def db():
    """Open the database, commit on success, roll back on error, and always close."""
    c = sqlite3.connect(DB)
    try:
        c.row_factory = sqlite3.Row
        c.executescript(SCHEMA)
        with c:
            yield c
    finally:
        c.close()


def _task(row):
    t = dict(row)
    t["depends_on"], t["meta"] = json.loads(t["depends_on"]), json.loads(t["meta"])
    return t


def add_task(title, body, assignee, skill=None, status="ready", depends_on=(), kind="task", meta=None, created_by="human"):
    with db() as c:
        cur = c.execute("insert into tasks(title, body, assignee, skill, status, depends_on, kind, meta, created_by) "
                        "values(?,?,?,?,?,?,?,?,?)", (title, body, assignee, skill, status, json.dumps(list(depends_on)),
                                                       kind, json.dumps(meta or {}), created_by))
        return cur.lastrowid


def tasks(status=None):
    with db() as c:
        rows = c.execute("select * from tasks" + (" where status=?" if status else "") + " order by id",
                         (status,) if status else ()).fetchall()
    return [_task(r) for r in rows]


def get_task(tid):
    with db() as c:
        row = c.execute("select * from tasks where id=?", (tid,)).fetchone()
    return _task(row) if row else None


def update_task(tid, **fields):
    unknown = set(fields) - UPDATABLE
    if unknown:
        raise ValueError(f"Cannot update task fields: {sorted(unknown)}")
    with db() as c:
        for k, v in fields.items():
            c.execute(f"update tasks set {k}=? where id=?", (json.dumps(v) if isinstance(v, (dict, list)) else v, tid))


def ready_tasks():
    """Ready tasks whose dependencies are all done: what the dispatcher may start now."""
    done = {t["id"] for t in tasks("done")}
    return [t for t in tasks("ready") if all(d in done for d in t["depends_on"])]


def record(kind, data, agent, task=None):
    with db() as c:
        c.execute("insert into findings(kind, data, agent, task, ts) values(?,?,?,?,?)",
                  (kind, json.dumps(data), agent, task, time.time()))


def findings(kind=None):
    with db() as c:
        rows = c.execute("select * from findings" + (" where kind=?" if kind else "") + " order by id",
                         (kind,) if kind else ()).fetchall()
    # kind and agent come last so an agent's data cannot overwrite its own source
    return [{**json.loads(r["data"]), "kind": r["kind"], "agent": r["agent"]} for r in rows]
