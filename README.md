# wp-enum-agent

An **AI-driven WordPress user-enumeration agent** with an authorised-only admin
login brute-force. It fingerprints a WordPress target, then an LLM-backed agent
plans and runs enumeration techniques one step at a time — reasoning about what to
try next from what it has already learned — corroborates usernames, flags related
misconfigurations, and (on a target you own) demonstrates how a leaked username plus
weak password hygiene leads to account compromise.

It runs with or without an API key: give it a key and a real model drives the loop,
interprets unstructured responses and writes the summary; with no key it falls back
to a deterministic planner that makes the same decisions, so the tool is always
runnable and every run is reproducible.

## Demo

[![Watch the demo on YouTube](https://img.youtube.com/vi/dEPwY04J45M/maxresdefault.jpg)](https://youtu.be/dEPwY04J45M)

▶️ **Watch the walkthrough** — a full run of *enumerate → confirm → exploit*: the no-key deterministic run, a real model driving the loop, the login-oracle confirmation, the honest limitations, the green CI, and the 48-test suite.

- **YouTube:** https://youtu.be/dEPwY04J45M
- **Google Drive:** https://drive.google.com/file/d/1A2CQXqhqqOLGh-kgmwgj_ZtRduFuv_oj/view?usp=sharing
- **In-repo copy:** [`docs/demo.mp4`](docs/demo.mp4)

> **Authorised use only.** This tool performs active enumeration and a login
> brute-force. Only ever point it at a WordPress instance you own or have explicit
> written permission to test. A ready-made, intentionally-vulnerable target is
> bundled under [`target/`](target/) — use that.

---

## Why an agent (and not a fixed script)

WordPress exposes several enumeration vectors, and which one works depends on how the
site is configured: the REST API may be open or locked, permalinks may be pretty or
plain, author archives may redirect or render, XML-RPC may be on or off. A human
pentester probes, reads the response, and decides the next move from what they just
saw. This tool models exactly that loop:

```mermaid
flowchart LR
    FP["fingerprint"] --> P{{"plan (LLM)"}}
    P --> E["execute technique"]
    E --> M["merge → report"]
    M -->|repeat until done| P
    P -->|finish| D["detections"] --> SUM["AI summary"]
```

> Full component, agent-loop and decision-pivot diagrams: **[docs/architecture.md](docs/architecture.md)**.

The LLM is **load-bearing**, not decorative. It:

1. **Plans** — picks the next technique from those still available, given the live
   state (REST open/blocked, permalinks, users found so far, whether an admin is
   known). Its reasoning is printed for every step.
2. **Interprets** — when a technique gets a 200 response it can't parse structurally
   (a custom-themed author archive, a non-JSON endpoint), the raw body is handed to
   the model to recover a name the regexes missed.
3. **Synthesises passwords** — proposes targeted guesses from the discovered display
   names (e.g. `Jane@2024`) that a static list wouldn't contain.
4. **Summarises** — writes the human-readable risk narrative.

A deterministic floor guarantees the enumeration sweep always runs and the
load-bearing caveats are always stated, so a flaky or over-cautious model can never
produce an empty or overclaiming report.

---

## Enumeration techniques

| Technique | Vector | Confidence | Notes |
|---|---|---|---|
| `rest_api` | `/wp-json/wp/v2/users` | MEDIUM | Highest signal. `slug` = `user_nicename`, a *probable* login. Only lists users with a published post. |
| `author_archive` | `/?author=N` → `/author/<slug>/` | MEDIUM / LOW | Works when REST is blocked; finds a postless admin by ID. Soft-404-aware. |
| `oembed` | `/wp-json/oembed/1.0/embed` | MEDIUM / LOW | Leaks `author_name`/`author_url`; can survive when `/wp/v2/users` is locked. |
| `xmlrpc` | `xmlrpc.php` | — | Detection + brute-force amplifier (see limitations). |
| `login_oracle` | `wp-login.php` error messages | HIGH | Differential: a control username establishes the baseline, so it confirms real users without false-positiving on hardened sites. |

Usernames are **merged** across techniques (case-insensitive) and promoted to the
highest confidence any vector supports — the login oracle is what turns a MEDIUM
guess into a HIGH confirmation.

---

## Install

Requires Python 3.11+.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Run

```bash
# Start the bundled intentionally-vulnerable target (Docker/Podman):
cd target && docker compose up -d && ./seed.sh && cd ..

# Deterministic planner (no API key needed):
wp-enum-agent --target http://localhost:8899 --backend null

# AI planner — set a key (copy .env.example to .env and fill it in):
export WP_ENUM_API_KEY=sk-...          # or OPENAI_API_KEY
wp-enum-agent --target http://localhost:8899

# Machine-readable output (pure JSON on stdout, progress on stderr):
wp-enum-agent --target http://localhost:8899 --json > report.json
```

Useful flags: `--backend {auto,http,null}`, `--model`, `--base-url`,
`--max-attempts`, `--max-steps`, `--passwords a,b,c`, `--timeout`, `--insecure`,
`-v/--verbose`. Configuration precedence is **CLI flag > environment variable >
default**; see [`.env.example`](.env.example) for every variable.

---

## Example run

Against the bundled target, deterministic planner (reproducible, no key):

```
$ wp-enum-agent --target http://localhost:8899 --backend null
step 1: rest_api       — REST /wp/v2/users is the highest-signal vector; try it first.
step 2: author_archive — Corroborate via author-archive and catch any postless users.
step 3: oembed         — oEmbed can leak an author even when the users endpoint is locked.
step 4: xmlrpc         — Check xmlrpc.php (brute-force amplifier / extra attack surface).
step 5: login_oracle   — Confirm candidate usernames via the wp-login error oracle.
step 6: bruteforce_admin — Admin identified; attempt the capped password check.
step 7: finish         — No further actions worthwhile; compile the report.

 Discovered users
 admin        high  1  rest_api, author_archive, login_oracle
 editor_jane  high  2  rest_api, author_archive, login_oracle
 author_mike  high  3  rest_api, author_archive, oembed, login_oracle

Brute-force: weak password found for 'admin' after 4 attempt(s).

Misconfigurations:
  ▪ LOW    WordPress version disclosed
  ▪ MEDIUM xmlrpc.php is enabled
  ▪ MEDIUM User enumeration is possible
```

With a real model (`--backend http`) the step reasoning is the model's own — it
re-orders techniques and explains the enumerate → confirm → exploit progression in
prose — and the summary is written by the model, e.g.:

> *User enumeration was confirmed: three valid accounts (admin, editor_jane,
> author_mike) leaked via the open REST /wp/v2/users endpoint, author archives,
> oEmbed, and a wp-login.php oracle. xmlrpc.php was enabled with system.multicall,
> and a brute force recovered valid credentials admin/admin123 … Limitation:
> anonymous role assignment could not be confirmed (admin was inferred from user ID
> 1), and the REST users route only exposes users with published posts, so
> additional accounts may exist undetected.*

---

## Detections

Alongside enumeration the agent runs cheap misconfiguration rules
(`src/wp_enum_agent/detections/`) and reports structured findings in the JSON and
console output:

- **version_disclosure** — exact version via the generator tag and/or `readme.html`.
- **xmlrpc_surface** — `xmlrpc.php` enabled; `system.multicall` raises severity
  (brute-force amplification / pingback SSRF).
- **open_user_enumeration** — which anonymous vectors leaked usernames, and the
  remediation.

New rules are a small subclass of `Detection` added to `DEFAULT_DETECTIONS`.

---

## How it was tested

```bash
pip install -e ".[dev]"
pytest -q        # 31 tests
ruff check . && black --check .
```

Tests use `responses` to mock a self-consistent fake WordPress, so no network or
container is needed. Coverage includes config precedence, the user-merge/confidence
model, each technique against mocked HTTP, the **login-oracle false-positive and
hardening cases**, the capped/lockout-aware brute-force, the detection rules, and a
full **mocked-LLM agent-loop** test (a scripted AI backend, the early-finish floor,
and the LLM-error → deterministic fallback). CI (GitHub Actions) runs the suite and
the linters on every push.

---

## Limitations (read these)

This tool is deliberately honest about what it can and cannot claim:

- **Slug ≠ login.** The REST/author/oEmbed slug is `user_nicename`, derived from the
  login by default but independently editable. It is a *probable* login, which is why
  those vectors report MEDIUM until the login oracle confirms HIGH.
- **REST blind spot.** The unauthenticated `/wp/v2/users` endpoint only lists users
  who have authored a published post, so a postless admin is invisible there (the
  author-archive-by-ID sweep exists to catch that case).
- **Admin is inferred.** Roles are not exposed to anonymous callers, so "admin" is
  inferred from `user_id == 1`. A site whose original admin was renamed/removed may
  not have an id-1 admin; the tool then brute-forces the highest-confidence account
  and says so.
- **XML-RPC multicall is mostly mitigated.** Modern WordPress aborts a
  `system.multicall` after the first failed auth, so the single-request amplification
  only succeeds if a correct password happens to be tried first. The tool attempts it
  opportunistically and falls back to the reliable form login — it never pretends the
  amplifier still works on patched installs.
- **Brute-force is a demo, not a cracker.** The built-in list is tiny and capped
  (default 40, `--max-attempts`), rate-limited, and stops immediately on a lockout or
  429 so it never locks out the account it is testing. Extend with `--passwords`.
- **The found password appears in JSON output** only when `found` is true; this is an
  authorised-test evidence artifact, not something to publish.

---

## Design decisions

- **Custom agent loop, no framework** — the control flow (plan → execute → merge,
  bounded step budget, per-call LLM-to-deterministic fallback) is small enough to read
  in one file (`agent.py`) and testable without a key.
- **Switchable backends** behind one interface (`llm/base.py`): an Anthropic-style
  HTTP backend and a deterministic null backend. `auto` uses HTTP when a key is present.
- **Src layout, typed models, no raise-on-expected-failure** — techniques return
  `list[User]` and note failures rather than throwing, so one dead vector never aborts
  a scan.

## Project layout

```
src/wp_enum_agent/
  agent.py          the plan/execute/summarise loop + deterministic floor
  fingerprint.py    is-it-WordPress, REST state, version, permalinks
  techniques/       rest_api, author_archive, oembed, xmlrpc, login_oracle
  detections/       version disclosure, xmlrpc surface, open enumeration
  bruteforce.py     capped, lockout-aware login brute-force
  llm/              base interface, http backend, deterministic null backend
  models.py         User / Report / confidence model
  config.py cli.py http_client.py report.py discovery.py
target/             intentionally-vulnerable WordPress (docker compose + seed)
tests/              pytest suite (mocked HTTP + mocked LLM)
```
