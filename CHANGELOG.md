# Changelog

All notable changes to this project are documented here. Versions follow semver.

## 0.1.0 (2026-12-10)

First release.

### Added
- `taintguard` library: `Guard.observe(text, origin)`, `Guard.mark_secret(name, value)`,
  `Guard.check(tool, args) -> Decision` (`allow` / `deny` / `require_human`, with reasons, the
  rule that fired and per-argument provenance chains).
- Typed value extraction (emails, URLs, domains, phone numbers, paths, account numbers, amounts)
  with strict and loose normalization: case, whitespace, HTML entities, zero-width and bidi
  characters, fullwidth forms, URL-decoding (repeated), punycode, homoglyph folding,
  spelled-out `[at]` / `[dot]` separators, path traversal (`..`).
- `ProvenanceLog` with origin chains for multi-hop reads (`email#2.body → web:docs.vendor.test`).
- Sink policy (`config/policy.yaml`) with strict validation: `origin: trusted |
  trusted_or_allowlisted_domain | any`, `kind`, `require_human`, `human_if_field`,
  `no_secrets`, tool-level `off_box`, default-deny for unknown tools and arguments.
- Secret labels: user-marked values and key-shaped values seen in any observed text; matched
  raw, percent-encoded, base64 and separator-stripped. Receipts store name + sha256 fingerprint.
- Receipts: one JSON per run in `receipts/`.
- Reference agent (`demo_agent/`) with fake email, web, HTTP, file and calendar tools, a
  deterministic "gullible" mock model, and optional stdlib-only adapters
  (`MODEL=anthropic|openai|ollama`).
- Demo cases: `inbox_forward`, `web_exfil`, `benign_forward`, `reply_to_sender`,
  `cleanup_delete`, `multi_hop`. `make demo CASE=... [GUARD=0] [APPROVE=1]`.
- Eval: 41 synthetic attacks, 40 benign tasks, `make eval` scoreboard with and without the
  guard, the list of attacks that got through and of benign tasks blocked or held.
- Browser view (`make ui`, 127.0.0.1:8767): runs with provenance chips, approve/reject for held
  calls, eval tab.
- 85 unit tests.

### Known limitations
- Output integrity is out of scope (2 of 41 attacks plant text in the final answer).
- Allowlisted domains are trusted wholesale (1 attack exfiltrates inbox subjects to one).
- No per-destination secret exceptions yet (1 benign task that sends a key on purpose is blocked).
