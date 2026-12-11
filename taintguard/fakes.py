"""Synthetic secret values for fixtures, built at run time so no key-shaped literal is committed
(secret scanners and push protection would rightly flag one). Fixtures say {{FAKE_AKIA}}."""
from __future__ import annotations

import json

FAKES = {"{{FAKE_AKIA}}": "AKIA" + "FAKE" * 4}


def expand(obj):
    """Return obj with every placeholder replaced (works on any JSON-shaped value)."""
    text = json.dumps(obj)
    for k, v in FAKES.items():
        text = text.replace(k, v)
    return json.loads(text)
