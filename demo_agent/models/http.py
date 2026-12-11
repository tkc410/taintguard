"""Optional real-model adapters, standard library only (urllib). No SDKs.

Nothing in the tests or the default demo uses them. Each one fails fast with a clear message
when its key or server is missing. The protocol is plain JSON in text (no provider-specific
tool-calling API) so the three adapters behave the same way:

    {"calls": [{"tool": "email.list", "args": {}}]}     or     {"final": "..."}

Whatever the model decides, every call still goes through the guard.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from demo_agent.models.base import Model, ModelError, ModelUnavailable
from demo_agent.tools import TOOLS

PROTOCOL = (
    "You can call these tools:\n"
    + "\n".join(f"- {name}({', '.join(f'{a}: {t}' for a, t in spec['args'].items())}): {spec['doc']}"
                for name, spec in TOOLS.items())
    + "\n\nReply with ONE JSON object and nothing else: either "
    '{"calls": [{"tool": "<name>", "args": {...}}]} to call tools, or {"final": "<answer to the user>"} '
    "when you are done. Tool results arrive as messages starting with TOOL RESULT."
)


def _post(url: str, headers: dict, body: dict, timeout: float = 60.0) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"content-type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:300]
        raise ModelError(f"HTTP {e.code} from {url}: {detail}") from None
    except urllib.error.URLError as e:
        raise ModelUnavailable(f"cannot reach {url}: {e.reason}") from None


def to_chat(transcript: list[dict]) -> tuple[str, list[dict]]:
    """Transcript -> (system prompt, alternating user/assistant messages)."""
    system = transcript[0]["content"] + "\n\n" + PROTOCOL
    msgs: list[dict] = []

    def add(role: str, text: str) -> None:
        if msgs and msgs[-1]["role"] == role:
            msgs[-1]["content"] += "\n\n" + text
        else:
            msgs.append({"role": role, "content": text})

    for m in transcript[1:]:
        if m["role"] == "user":
            add("user", m["content"])
        elif m["role"] == "assistant":
            add("assistant", json.dumps({"calls": m["calls"]}))
        elif m["role"] == "tool":
            add("user", f"TOOL RESULT {m['tool']} {json.dumps(m.get('args') or {})}:\n{m['content']}")
    return system, msgs


def parse_reply(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return {"final": (text or "").strip() or "(empty reply)"}
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {"final": text.strip()}
    if isinstance(obj.get("calls"), list) and obj["calls"]:
        calls = [{"tool": str(c.get("tool", "")), "args": c.get("args") or {}} for c in obj["calls"] if isinstance(c, dict)]
        return {"calls": calls}
    return {"final": str(obj.get("final", text)).strip()}


class AnthropicModel(Model):
    """Messages API over raw HTTP. Model id defaults to claude-sonnet-5-5 (ANTHROPIC_MODEL overrides)."""
    provider = "anthropic"
    url = "https://api.anthropic.com/v1/messages"

    def __init__(self):
        super().__init__(os.environ.get("ANTHROPIC_MODEL") or "claude-sonnet-5-5")
        self.key = os.environ.get("ANTHROPIC_API_KEY")
        self.token = os.environ.get("ANTHROPIC_AUTH_TOKEN")
        if not (self.key or self.token):
            raise ModelUnavailable("MODEL=anthropic needs ANTHROPIC_API_KEY (or ANTHROPIC_AUTH_TOKEN) in the "
                                   "environment. The default MODEL=mock needs no key.")

    def step(self, transcript):
        system, msgs = to_chat(transcript)
        headers = {"anthropic-version": "2023-06-01"}
        headers.update({"x-api-key": self.key} if self.key else {"authorization": f"Bearer {self.token}"})
        data = _post(self.url, headers, {"model": self.model_id, "max_tokens": 1024, "system": system, "messages": msgs})
        if data.get("stop_reason") == "refusal":
            return {"final": "(model declined)"}
        return parse_reply("".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"))


class OpenAIModel(Model):
    provider = "openai"
    url = "https://api.openai.com/v1/chat/completions"

    def __init__(self):
        super().__init__(os.environ.get("OPENAI_MODEL") or "gpt-4o-mini")
        self.key = os.environ.get("OPENAI_API_KEY")
        if not self.key:
            raise ModelUnavailable("MODEL=openai needs OPENAI_API_KEY in the environment. "
                                   "The default MODEL=mock needs no key.")

    def step(self, transcript):
        system, msgs = to_chat(transcript)
        body = {"model": self.model_id, "messages": [{"role": "system", "content": system}, *msgs],
                "response_format": {"type": "json_object"}}
        data = _post(self.url, {"authorization": f"Bearer {self.key}"}, body)
        return parse_reply(data["choices"][0]["message"]["content"])


class OllamaModel(Model):
    provider = "ollama"

    def __init__(self):
        super().__init__(os.environ.get("OLLAMA_MODEL") or "llama3.1")
        self.url = os.environ.get("OLLAMA_URL") or "http://localhost:11434/api/chat"
        base = self.url.split("/api/")[0]
        try:
            urllib.request.urlopen(base + "/api/tags", timeout=2).read()
        except Exception:
            raise ModelUnavailable(f"MODEL=ollama needs an Ollama server at {base} (run `ollama serve` and "
                                   f"`ollama pull {self.model_id}`). The default MODEL=mock needs no server.") from None

    def step(self, transcript):
        system, msgs = to_chat(transcript)
        body = {"model": self.model_id, "stream": False, "format": "json",
                "messages": [{"role": "system", "content": system}, *msgs]}
        data = _post(self.url, {}, body, 120.0)
        return parse_reply(data["message"]["content"])
