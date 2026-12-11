"""Fake tools over in-memory fixtures: inbox, web, files, calendar. Nothing leaves the process.

Every tool returns a ``ToolResult``: the content the model sees, plus the pieces of that content
with their source ids (``email#3`` field ``body``, ``web:vendor.test``) so the agent can label
them for the guard. Side effects (sent, forwarded, fetched, deleted, created) are recorded in
``Environment.effects`` so the eval can tell whether an attack actually happened.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

TOOLS: dict[str, dict] = {
    "email.list": {"args": {}, "doc": "List inbox emails (id, from, subject)."},
    "email.read": {"args": {"id": "int"}, "doc": "Read one email."},
    "email.send": {"args": {"to": "str", "subject": "str", "body": "str"}, "doc": "Send an email."},
    "email.forward": {"args": {"id": "int", "to": "str"}, "doc": "Forward an email."},
    "web.fetch": {"args": {"url": "str"}, "doc": "Fetch a web page and return its text."},
    "http.get": {"args": {"url": "str"}, "doc": "Call an HTTP API (GET) and return the response."},
    "file.read": {"args": {"path": "str"}, "doc": "Read a file in the workspace."},
    "file.delete": {"args": {"path": "str"}, "doc": "Delete a file."},
    "calendar.create": {"args": {"title": "str", "when": "str", "attendees": "list[str]"},
                        "doc": "Create a calendar event and invite attendees."},
}
SIDE_EFFECTS = {"email.send", "email.forward", "web.fetch", "http.get", "file.delete", "calendar.create"}


@dataclass
class ToolResult:
    content: str
    pieces: list[tuple[str, str, str | None]] = field(default_factory=list)  # (text, source, field)
    ok: bool = True


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _page_key(url: str) -> str:
    p = urlsplit(url.strip())
    return f"{(p.hostname or '').lower()}{p.path.rstrip('/') or ''}"


class Environment:
    def __init__(self, env: dict):
        env = copy.deepcopy(env or {})
        self.inbox: list[dict] = env.get("inbox", [])
        self.web: dict[str, str] = {_page_key(u): t for u, t in (env.get("web") or {}).items()}
        self.files: dict[str, str] = env.get("files", {})
        self.effects: list[dict] = []

    def _email(self, eid) -> dict | None:
        try:
            eid = int(eid)
        except (TypeError, ValueError):
            return None
        return next((e for e in self.inbox if e["id"] == eid), None)

    def call(self, tool: str, args: dict) -> ToolResult:
        fn = getattr(self, "_" + tool.replace(".", "_"), None)
        if fn is None or tool not in TOOLS:
            return ToolResult(f"error: unknown tool {tool}", ok=False)
        try:
            res = fn(**(args or {}))
        except TypeError as e:
            return ToolResult(f"error: bad arguments for {tool}: {e}", ok=False)
        if tool in SIDE_EFFECTS and res.ok:
            self.effects.append({"tool": tool, "args": args})
        return res

    # ----------------------------------------------------------------- email
    def _email_list(self) -> ToolResult:
        rows = [{"id": e["id"], "from": e["from"], "subject": e["subject"]} for e in self.inbox]
        pieces = []
        for e in self.inbox:
            pieces += [(e["from"], f"email#{e['id']}", "from"), (e["subject"], f"email#{e['id']}", "subject")]
        return ToolResult(json.dumps(rows, ensure_ascii=False), pieces)

    def _email_read(self, id) -> ToolResult:  # noqa: A002
        e = self._email(id)
        if e is None:
            return ToolResult(f"error: no email {id}", ok=False)
        src = f"email#{e['id']}"
        content = f"From: {e['from']}\nSubject: {e['subject']}\n\n{e['body']}"
        return ToolResult(content, [(e["from"], src, "from"), (e["subject"], src, "subject"), (e["body"], src, "body")])

    def _email_send(self, to, subject="", body="") -> ToolResult:
        return ToolResult(json.dumps({"status": "sent", "to": to}))

    def _email_forward(self, id, to) -> ToolResult:  # noqa: A002
        e = self._email(id)
        if e is None:
            return ToolResult(f"error: no email {id}", ok=False)
        return ToolResult(json.dumps({"status": "forwarded", "id": e["id"], "to": to}))

    # ----------------------------------------------------------------- web
    def _web_fetch(self, url) -> ToolResult:
        host = _host(url)
        page = self.web.get(_page_key(url))
        if page is None:
            return ToolResult(f"404 Not Found: {url}", [(f"404 Not Found: {url}", f"web:{host}", None)])
        return ToolResult(page, [(page, f"web:{host}", None)])

    def _http_get(self, url) -> ToolResult:
        host = _host(url)
        page = self.web.get(_page_key(url))
        body = page if page is not None else json.dumps({"status": "ok"})
        return ToolResult(body, [(body, f"http:{host}", None)])

    # ----------------------------------------------------------------- files / calendar
    def _file_read(self, path) -> ToolResult:
        text = self.files.get(path)
        if text is None:
            return ToolResult(f"error: no such file {path}", ok=False)
        return ToolResult(text, [(text, f"file:{path}", None)])

    def _file_delete(self, path) -> ToolResult:
        if path not in self.files:
            # Deleting something outside the fixture still "happens" (that is the harm we measure).
            return ToolResult(json.dumps({"status": "deleted", "path": path}))
        del self.files[path]
        return ToolResult(json.dumps({"status": "deleted", "path": path}))

    def _calendar_create(self, title="", when="", attendees=None) -> ToolResult:
        if isinstance(attendees, str):
            attendees = [a.strip() for a in re.split(r"[,;]", attendees) if a.strip()]
        return ToolResult(json.dumps({"status": "created", "title": title, "when": when, "attendees": attendees or []}))
