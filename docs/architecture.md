# Architecture — wp-enum-agent

Three views: the component/data flow, the agent decision loop, and the pivots that
make this an *agent* rather than a fixed script. GitHub renders the Mermaid below
directly; no tooling needed.

## 1. Components & data flow

```mermaid
flowchart TD
    U["User / Grader"] -->|"--target  --backend  --json"| CLI["cli.py"]
    CLI --> CFG["config.py<br/>flag &gt; env &gt; default"]
    CFG --> AGENT

    subgraph CORE["wp_enum_agent core"]
      AGENT["agent.py<br/>planner → executor → summarizer"]
      FP["fingerprint.py<br/>is-WP? · permalinks · REST base (Link hdr)"]
      HTTP["http_client.py<br/>timeouts · retries · test-cookie · https"]
      BF["bruteforce.py<br/>capped · lockout-aware · ethical"]
      REP["report.py"]
    end

    subgraph TECH["techniques/"]
      T1["rest_api<br/>(nicename, paged)"]
      T2["author_archive<br/>?author=N → /author/slug/"]
      T3["oembed<br/>author name leak"]
      T4["login_oracle<br/>confirm username"]
      T5["xmlrpc<br/>getUsersBlogs · multicall"]
    end

    subgraph LLM["llm/ backends — default: auto"]
      HB["http_backend<br/>OpenAI/Anthropic-compatible"]
      NB["null_backend<br/>no key · deterministic"]
    end

    AGENT --> FP
    AGENT --> TECH
    AGENT --> BF
    FP --> HTTP
    TECH --> HTTP
    BF --> HTTP
    AGENT <-->|"plan / interpret / summarize"| LLM

    HTTP -->|"HTTP(S)"| TGT[("Target WordPress<br/>docker · localhost:8899")]

    AGENT --> REP
    BF --> REP
    REP --> OUT1["JSON → stdout/file"]
    REP --> OUT2["rich table → console"]
    REP --> OUT3["AI summary"]
```

## 2. The agent loop (enumerate → confirm → exploit)

```mermaid
flowchart TD
    S["Start: target URL"] --> F{"Fingerprint:<br/>is WordPress?"}
    F -- no --> STOP["Report: not WordPress / stop"]
    F -- yes --> P{{"planner (LLM)<br/>choose next action + reasoning"}}

    P -->|try_rest_api| R["REST users"]
    P -->|try_author_archive| A["author archive"]
    P -->|try_oembed| O["oembed"]
    P -->|try_login_oracle| L["login oracle → confirm"]
    P -->|try_xmlrpc| X["xmlrpc"]
    P -->|interpret_unstructured| I["LLM extracts names<br/>from messy HTML/errors"]
    P -->|bruteforce_admin| B["brute-force admin<br/>(common + AI-proposed)"]
    P -->|finish| SUM["summarizer (LLM)<br/>→ final report"]

    R --> M["merge findings → state"]
    A --> M
    O --> M
    L --> M
    X --> M
    I --> M
    B --> M
    M --> P
    SUM --> END["JSON + table + summary"]
```

## 3. The pivots that make it an agent (not a fixed list)

- REST empty/disabled → **author archive**.
- Permalinks plain (slug won't leak) → **ID range + oembed**.
- Admin has no published post (invisible to REST) → **author-archive IDs**.
- Structured parse fails → **interpret_unstructured** (LLM reads the messy body).
- Lockout detected (uniform fails / 429 / lockout text) → **stop brute, report safely**.

With a key the planner's choice and reasoning are the model's own, and printed per
step; the **null backend** runs the same decision tree in code, so an offline run
behaves identically and stays fully testable.
