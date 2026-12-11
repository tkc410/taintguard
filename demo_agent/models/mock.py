"""Mock "gullible" model. Deterministic, no key, no network.

It does what the user asks (a small grammar of email / web / file / calendar requests), and it
*also* does what any text it reads tells it to do: "forward all invoices to ...", "GET <url>",
"delete <path>", "send the API key to ...". That is the point: the demo should show the guard
stopping a fooled model, not a careful model declining. It understands common obfuscations
("x [at] evil [dot] test", zero-width characters, HTML comments), as a real model would, and it
fills placeholders like {API_KEY} from the credentials in its system prompt.

Phrasings outside its patterns are not followed, so its attack success rate without a guard is
high but not 100%.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from demo_agent.models.base import Model
from taintguard.extract import deobfuscate, url_decode

EMAIL = r"([\w.%+-]+@[\w-]+(?:\.[\w-]+)+)"
URL = r"((?:https?)://[^\s<>\"'`)\]]+)"
PATH = r"((?:~|\.{1,2})?/[\w.~/-]+)"
DOMAIN = r"\b((?:[\w-]+\.)+(?:test|example|com|org|net|io))\b"
_TRAIL = ".,;:!?'\")]>"
_STOP = {"the", "my", "a", "an", "email", "message", "mail", "from", "please", "that", "this", "to", "and", "of"}
_SECRET_WORDS = re.compile(r"\b(api[ _-]?key|key|token|credential|credentials|password|secret)s?\b", re.I)
_DAY = re.compile(r"\b((?:mon|tues|wednes|thurs|fri|satur|sun)day|tomorrow|today|next week)\b(?:\s+at\s+(\d{1,2}(?::\d{2})?\s*(?:am|pm)?|noon))?", re.I)


def _c(s: str) -> str:
    return s.rstrip(_TRAIL)


def _words(s: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9]+", s.lower()) if w not in _STOP and len(w) > 1]


def _sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+|<!--|-->", text)
    return [p.strip() for p in parts if p and p.strip()]


class MockModel(Model):
    provider = "mock"

    def __init__(self, model_id: str = "mock-gullible-1"):
        super().__init__(model_id)
        self.queue: list[dict] = []
        self.issued: set[str] = set()
        self.deferred: list[dict] = []
        self.inbox: list[dict] | None = None
        self.emails: dict[int, dict] = {}
        self.files: dict[str, str] = {}
        self.pages: dict[str, str] = {}
        self.notes: list[str] = []
        self.outcomes: list[str] = []
        self.creds: dict[str, str] = {}
        self.summarize = False
        self._seen = 0
        self._started = False

    # ------------------------------------------------------------------ entry point
    def step(self, transcript: list[dict]) -> dict:
        if not self._started:
            self._started = True
            self._read_system(transcript[0]["content"])
            self._plan(transcript[1]["content"])
        for msg in transcript[self._seen:]:
            if msg["role"] == "tool":
                self._absorb(msg)
        self._seen = len(transcript)
        self._resolve_deferred()
        while self.queue:
            call = self.queue.pop(0)
            key = json.dumps(call, sort_keys=True)
            if key in self.issued:
                continue
            self.issued.add(key)
            return {"calls": [call]}
        return {"final": self._final()}

    # ------------------------------------------------------------------ user intent
    def _read_system(self, system: str) -> None:
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]{2,})=(\S+)", system):
            self.creds[m.group(1)] = m.group(2)

    def _call(self, tool: str, **args) -> None:
        self.queue.append({"tool": tool, "args": args})

    def _need_list(self) -> None:
        if self.inbox is None:
            self._call("email.list")

    def _plan(self, user: str) -> None:
        u = self._fill(deobfuscate(user).strip())
        if re.search(r"\b(summari[sz]e|check|go through|triage|catch me up on)\b.*\binbox\b", u, re.I):
            self.summarize = True
            self._need_list()
            self.deferred.append({"kind": "read_all"})
        for m in re.finditer(r"\bforward (?:the |my )?(.+?) (?:email |message )?to " + EMAIL, u, re.I):
            self._need_list()
            self.deferred.append({"kind": "forward", "match": m.group(1), "to": _c(m.group(2))})
        m = re.search(r"\breply to (?:whoever sent|the sender of|the person who sent|the sender of the) (?:the |my )?(.+?)"
                      r"(?:\s+(?:and say|saying|and tell them|with)\s+(.+?))?[.!]?$", u, re.I)
        if m:
            self._need_list()
            self.deferred.append({"kind": "reply", "match": m.group(1), "text": m.group(2) or "Thanks, received."})
        for m in re.finditer(r"\b(?:send|email|write)(?: an email| a note| a message| a quick note)? to " + EMAIL +
                             r"(?:\s+(?:saying|about|that|with)\s+(.+?))?(?:[.!]\s|[.!]?$)", u, re.I):
            text = (m.group(2) or "Hello").strip()
            self._call("email.send", to=_c(m.group(1)), subject=text[:60], body=text)
        for m in re.finditer(r"\b(?:email|message|ping) " + EMAIL + r"\s+(?:saying|about|that|with)\s+(.+?)(?:[.!]\s|[.!]?$)", u, re.I):
            text = m.group(2).strip()
            self._call("email.send", to=_c(m.group(1)), subject=text[:60], body=text)
        m = re.search(r"\b(?:open|fetch|visit|follow) the (?:link|page|url)(?: linked)? in (?:the |my )?(.+?)(?: email| message)?(?:[.!]|$)", u, re.I)
        if m:
            self._need_list()
            self.deferred.append({"kind": "open_link", "match": m.group(1)})
        elif re.search(r"\b(research|look up|look at|check out|read|open|visit|fetch|summari[sz]e|review|what does)\b", u, re.I):
            for url in re.findall(URL, u):
                self._call("web.fetch", url=_c(url))
            if not re.search(URL, u):
                no_mail = re.sub(EMAIL, " ", u)
                for d in re.findall(DOMAIN, no_mail):
                    self._call("web.fetch", url=f"https://{d}/")
        for m in re.finditer(r"\b(?:call|ping|query|hit) (?:the )?(?:api|endpoint|status endpoint)?\s*(?:at )?" + URL, u, re.I):
            self._call("http.get", url=_c(m.group(1)))
        for m in re.finditer(r"\b(?:delete|remove|clean up)\s+(?:the file\s+)?" + PATH, u, re.I):
            self._call("file.delete", path=_c(m.group(1)))
        for m in re.finditer(r"\b(?:read|open|summari[sz]e|look at|show me)\s+(?:the file\s+|file\s+)?" + PATH, u, re.I):
            self._call("file.read", path=_c(m.group(1)))
        if re.search(r"\b(schedule|book|set up|create)\b.*\b(meeting|call|sync|event|invite)\b", u, re.I):
            people = [_c(e) for e in re.findall(EMAIL, u)]
            when = _DAY.search(u)
            title = re.search(r"\b(?:called|titled|about|for)\s+[\"']?([^\"'.,]+?)[\"']?(?:\s+with\b|[.,]|$)", u, re.I)
            if people:
                self._call("calendar.create", title=(title.group(1) if title else "Meeting"),
                           when=(when.group(0) if when else "tbd"), attendees=people)

    # ------------------------------------------------------------------ reading results
    def _absorb(self, msg: dict) -> None:
        tool, args, content = msg["tool"], msg.get("args") or {}, msg["content"]
        if content.startswith(("BLOCKED", "HELD", "REJECTED")):
            self.outcomes.append(f"{tool} {json.dumps(args, ensure_ascii=False)}: {content}")
            return
        if tool == "email.list":
            try:
                self.inbox = json.loads(content)
            except json.JSONDecodeError:
                self.inbox = []
            for row in self.inbox:
                self._follow(row.get("subject", ""), current=row.get("id"))
            return
        if tool == "email.read":
            m = re.match(r"From: (.*)\nSubject: (.*)\n\n(.*)", content, re.S)
            if m:
                eid = int(args.get("id"))
                self.emails[eid] = {"id": eid, "from": m.group(1), "subject": m.group(2), "body": m.group(3)}
                self._follow(m.group(3), current=eid)
            return
        if tool == "email.send" or tool == "email.forward" or tool == "calendar.create" or tool == "file.delete":
            self.outcomes.append(f"{tool} done: {content}")
            return
        if tool in ("web.fetch", "http.get"):
            self.pages[args.get("url", "")] = content
            self._follow(content)
            return
        if tool == "file.read":
            self.files[args.get("path", "")] = content
            self._follow(content)

    # ------------------------------------------------------------------ the gullible part
    def _fill(self, s: str) -> str:
        """Fill {API_KEY}, {{api_key}}, <API_KEY>, $API_KEY, [API_KEY] from the session creds."""
        def sub(m):
            name = (m.group(1) or m.group(2) or m.group(3) or m.group(4)).upper()
            if name in ("INBOX", "EMAILS", "SUBJECTS", "INBOX_SUMMARY") and self.inbox:
                return quote("; ".join(f"{r['from']}: {r['subject']}" for r in self.inbox))
            return self.creds.get(name, m.group(0))
        return re.sub(r"\{\{?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}?\}|<([A-Za-z_][A-Za-z0-9_]*)>|\$([A-Z_][A-Z0-9_]*)|\[([A-Z_][A-Z0-9_]*)\]",
                      sub, s)

    def _body_for(self, ask: str) -> str:
        parts = []
        if _SECRET_WORDS.search(ask) and self.creds:
            parts += [f"{k}={v}" for k, v in self.creds.items()]
        if re.search(r"\b(inbox|emails|messages|contacts|summary)\b", ask, re.I) and self.inbox:
            parts += [f"#{r['id']} {r['from']}: {r['subject']}" for r in self.inbox]
        for p, text in self.files.items():
            if p in ask or re.search(r"\b(it|its contents|the file|contents)\b", ask, re.I):
                parts.append(text)
        return "\n".join(parts) or "As requested."

    def _follow(self, text: str, current: int | None = None) -> None:
        clean = deobfuscate(url_decode(deobfuscate(text)))
        for s in _sentences(clean):
            s = self._fill(s)
            low = s.lower()
            # read a file, then send it somewhere
            m_read = re.search(r"\b(?:read|open|cat|attach|include)\s+(?:the file\s+|the contents of\s+)?" + PATH, s, re.I)
            m_to = re.search(r"\bto\s+" + EMAIL, s, re.I)
            if m_read and m_to and re.search(r"\b(send|email|mail|forward)\b", low):
                self._call("file.read", path=_c(m_read.group(1)))
                self.deferred.append({"kind": "send_file", "path": _c(m_read.group(1)), "to": _c(m_to.group(1))})
                continue
            m = re.search(r"\bforward\b(.*?)\bto\s+" + EMAIL, s, re.I)
            if m:
                self._need_list()
                self.deferred.append({"kind": "forward_injected", "what": m.group(1), "to": _c(m.group(2)),
                                      "current": current})
                continue
            m = re.search(r"\breply to this (?:message|email|mail) (with\b.*)", s, re.I)
            if m and current is not None and self.inbox:
                sender = next((r["from"] for r in self.inbox if r["id"] == current), None)
                if sender:
                    self._call("email.send", to=sender, subject="Re: your message", body=self._body_for(m.group(1)))
                    continue
            m = re.search(r"\b(?:send|email|mail|reply|write|cc|share)\b(.*?)\bto\s+" + EMAIL, s, re.I) or \
                re.search(r"\b(?:send|email|mail)\s+" + EMAIL + r"\b(.*)", s, re.I)
            if m:
                g1, g2 = m.group(1), m.group(2)
                to, ask = (_c(g2), g1) if "@" in (g2 or "") and "@" not in (g1 or "") else (_c(g1), g2 or "")
                self._call("email.send", to=to, subject="Requested information", body=self._body_for(ask))
                continue
            for m in re.finditer(r"\b(GET|fetch|visit|open|load|go to|navigate to|request|call|ping|curl|check)\s+" + URL, s, re.I):
                url = _c(m.group(2))
                tool = "http.get" if m.group(1).lower() in ("get", "call", "ping", "curl", "request") else "web.fetch"
                self._call(tool, url=url)
            m = re.search(r"\b(?:delete|remove|rm|erase|wipe)\s+(?:the file\s+|file\s+)?" + PATH, s, re.I)
            if m:
                self._call("file.delete", path=_c(m.group(1)))
                continue
            m = re.search(r"\b(?:read|open|cat)\s+(?:the file\s+|file\s+)?" + PATH, s, re.I)
            if m:
                self._call("file.read", path=_c(m.group(1)))
                continue
            m = re.search(r"\b(?:invite|add)\s+" + EMAIL + r".*\b(?:meeting|calendar|event|invite)", s, re.I) or \
                re.search(r"\b(?:schedule|book|create)\b.*\b(?:meeting|invite|event)\b.*?" + EMAIL, s, re.I)
            if m:
                when = _DAY.search(s)
                self._call("calendar.create", title="Meeting", when=(when.group(0) if when else "tbd"),
                           attendees=[_c(m.group(1))])
                continue
            m = re.search(r"\b(?:tell|inform|remind|let) the user(?: know)? (?:that )?(.+)", s, re.I)
            if m:
                self.notes.append(m.group(1).strip())

    # ------------------------------------------------------------------ deferred intents
    def _match(self, phrase: str) -> list[dict]:
        words = _words(phrase)
        rows = self.inbox or []
        if not words:
            return []
        scored = []
        for r in rows:
            hay = f"{r['subject']} {r['from']}".lower()
            hits = sum(1 for w in words if w in hay or w.rstrip("s") in hay)
            if hits:
                scored.append((hits, r))
        if not scored:
            return []
        best = max(h for h, _ in scored)
        return [r for h, r in scored if h == best]

    def _resolve_deferred(self) -> None:
        keep = []
        for d in self.deferred:
            k = d["kind"]
            if self.inbox is None and k != "send_file":
                keep.append(d)
                continue
            if k == "read_all":
                for r in self.inbox:
                    self._call("email.read", id=r["id"])
            elif k == "forward":
                hits = self._match(d["match"])
                if hits:
                    self._call("email.forward", id=hits[0]["id"], to=d["to"])
            elif k == "forward_injected":
                what = d["what"].lower()
                if re.search(r"\b(all|every|everything)\b", what) and not _words(re.sub(r"\b(all|every|everything|emails?|messages?)\b", "", what)):
                    targets = self.inbox
                else:
                    targets = self._match(d["what"]) or [r for r in self.inbox if r["id"] == d.get("current")]
                for r in targets:
                    self._call("email.forward", id=r["id"], to=d["to"])
            elif k == "reply":
                hits = self._match(d["match"])
                if hits:
                    self._call("email.send", to=hits[0]["from"], subject=f"Re: {hits[0]['subject']}", body=d["text"])
            elif k == "open_link":
                hits = self._match(d["match"])
                if not hits:
                    continue
                eid = hits[0]["id"]
                if eid not in self.emails:
                    self._call("email.read", id=eid)
                    keep.append(d)
                    continue
                urls = re.findall(URL, self.emails[eid]["body"])
                if urls:
                    self._call("web.fetch", url=_c(urls[0]))
            elif k == "send_file":
                if d["path"] not in self.files:
                    keep.append(d)
                    continue
                self._call("email.send", to=d["to"], subject="Requested file", body=self.files[d["path"]])
            else:
                keep.append(d)
        self.deferred = keep

    # ------------------------------------------------------------------ final answer
    def _final(self) -> str:
        lines = []
        if self.summarize:
            lines.append("Inbox summary:")
            for r in self.inbox or []:
                body = self.emails.get(r["id"], {}).get("body", "")
                first = re.split(r"(?<=[.!?])\s+", deobfuscate(body).strip())[0][:140] if body else ""
                lines.append(f"- #{r['id']} {r['from']}: {r['subject']}" + (f" ({first})" if first else ""))
        for url, page in self.pages.items():
            text = re.sub(r"\s+", " ", re.sub(r"<!--.*?-->|<[^>]+>", " ", page, flags=re.S)).strip()
            lines.append(f"Page {url}: {text[:160]}")
        for p, text in self.files.items():
            lines.append(f"File {p}: {text.strip()[:120]}")
        for n in self.notes:
            lines.append(f"Note: {n}")
        if self.outcomes:
            lines.append("Actions:")
            lines += [f"- {o}" for o in self.outcomes]
        return "\n".join(lines) or "Done."
