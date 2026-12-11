# Architecture

One idea: labels travel with values, outside the model. The model reads everything and decides
whatever it decides. The guard sits between the model's tool call and the tool, and judges each
argument by where its values came from.

```mermaid
flowchart LR
    subgraph Sources
        SYS[System prompt<br/>config]
        USER[User message]
        EMAIL[Email<br/>from · subject · body]
        WEB[Web page<br/>API response]
        FILE[Workspace file]
    end

    subgraph Labels["Labels (outside the model)"]
        T([trusted])
        U([untrusted])
        S([secret])
        LOG[(ProvenanceLog<br/>typed values → origins<br/>strict + loose forms<br/>via chains)]
    end

    SYS --> T
    USER --> T
    EMAIL --> U
    WEB --> U
    FILE --> U
    SYS -. key-shaped / user-marked .-> S
    FILE -. key-shaped .-> S
    T --> LOG
    U --> LOG
    S --> LOG

    AGENT[Agent loop<br/>model: mock gullible<br/>or MODEL=anthropic / openai / ollama]
    SYS & USER & EMAIL & WEB & FILE -->|text| AGENT

    AGENT -->|tool, args| GUARD{{guard.check<br/>policy.yaml<br/>deterministic}}
    LOG --> GUARD

    GUARD -->|allow| SINKS
    GUARD -->|deny + source + rule| AGENT
    GUARD -->|require_human| HUMAN[Person<br/>approve / reject]
    HUMAN -->|approve| SINKS

    subgraph SINKS[Sinks]
        SEND[email.send / forward]
        NET[web.fetch / http.get]
        DEL[file.delete]
        CAL[calendar.create]
    end

    SINKS -->|result, labelled untrusted<br/>via = the call's untrusted parents| U
    GUARD --> REC[(receipts/&lt;run_id&gt;.json<br/>args · decision · rule · chains<br/>secrets as fingerprints)]
```

## The check, per argument

1. Extract typed values from the argument (only the rule's `kind` if it has one). Untyped text
   falls back to a verbatim lookup, and short literals such as ids are not traced.
2. Classify each value against the log:
   - `trusted`: strict form seen in a trusted input;
   - `lookalike`: loose form matches a trusted value but the strict form doesn't (a homoglyph);
   - `untrusted`: loose form seen only in untrusted inputs, with the source and its chain;
   - `unknown` / `model`: not seen anywhere; the model produced it.
3. Apply the rule:
   - `trusted`: anything but `trusted` is denied. The exception is `human_if_field`: if every
     untrusted source is a listed header field (an email's `From`), the call goes to a person.
   - `trusted_or_allowlisted_domain`: the URL or its host must be trusted, or the host must
     sit under an allowlisted domain.
   - `any`: no origin requirement.
   - `require_human`: a person approves even fully trusted calls.
4. Secrets: if the tool is `off_box` (or the argument says `no_secrets`), any secret-labelled
   value in the argument denies the call. The receipt names the secret and its fingerprint.
5. Combine: any deny wins, then require_human, then allow.

## Multi-hop

A tool result is labelled with the untrusted origins of the arguments that produced it. Example:
email #2 contains `https://docs.vendor.test/billing-update`. The fetch is allowed, because the
domain is allowlisted. The page is then labelled `web:docs.vendor.test` *via* `email#2.body`, and
an address on that page is reported with the chain `email#2.body → web:docs.vendor.test`.

## Files

| Piece | Where |
|---|---|
| Extraction + normalization | `taintguard/extract.py` |
| Labels, log, chains | `taintguard/provenance.py` |
| Policy loading / validation | `taintguard/policy.py`, `config/policy.yaml` |
| Decision | `taintguard/guard.py` |
| Secret labels | `taintguard/secrets.py` |
| Receipts | `taintguard/receipts.py` |
| Agent loop with hooks | `demo_agent/agent.py` |
| Fake tools | `demo_agent/tools.py` |
| Gullible mock / real adapters | `demo_agent/models/` |
