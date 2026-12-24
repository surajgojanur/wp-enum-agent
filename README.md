# wp-enum-agent

**An AI agent that enumerates WordPress users the way a pentester would** — it
fingerprints a site, then an LLM plans and runs enumeration techniques one step at a
time (*enumerate → confirm → exploit*), corroborates the usernames it finds, flags
misconfigurations, and — on a box you own — shows how a leaked username plus a weak
password leads to account takeover.

It **runs with or without an API key**, so you can try it in under a minute.

---

## Demo

[![Watch the demo on YouTube](https://img.youtube.com/vi/dEPwY04J45M/maxresdefault.jpg)](https://youtu.be/dEPwY04J45M)

A full walkthrough of a real run — the no-key deterministic mode, a real model
driving the loop, the login-oracle confirmation, the honest limitations, green CI,
and the test suite.

- ▶️ **YouTube:** https://youtu.be/dEPwY04J45M
- 📁 **Google Drive:** https://drive.google.com/file/d/1A2CQXqhqqOLGh-kgmwgj_ZtRduFuv_oj/view?usp=sharing
- 💾 **In-repo copy:** [`docs/demo.mp4`](docs/demo.mp4)

---

## Quick start

> **Requirements:** Python 3.11+ and Docker (or Podman) for the practice target.

### 1 · Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

### 2 · Start the practice target

A throwaway, **intentionally-vulnerable** WordPress is bundled under
[`target/`](target/). It runs only on your machine, at `http://localhost:8899`.

```bash
cd target
docker compose up -d db wordpress          # first run pulls the images
# wait a few seconds until http://localhost:8899/wp-login.php loads, then seed it:
docker compose run --rm -T --entrypoint sh wpcli < seed.sh
cd ..
```

> ⚠️ **Authorised use only.** This tool actively enumerates and brute-forces a login.
> Point it only at the bundled target or a site you own / have written permission to
> test.

### 3 · Run it — no API key needed

```bash
wp-enum-agent --target http://localhost:8899 --backend null
```

This uses a built-in deterministic planner, so it works instantly and the output is
fully reproducible.

### 4 · Run it with a real AI model (optional)

Create a file named **`.env`** in the project root:

```ini
WP_ENUM_LLM=auto
WP_ENUM_API_KEY=<your-key>
WP_ENUM_BASE_URL=https://agentrouter.org
WP_ENUM_MODEL=deepseek-v4.1-flash
WP_ENUM_LLM_UA=<user-agent-if-your-gateway-requires-one>
```

Then:

```bash
wp-enum-agent --target http://localhost:8899 --backend http -v
```

> 🔑 **Reviewing this submission?** A temporary, rate-limited key (scoped only to
> run this demo) is included in the submission email — paste it into the `.env`
> above. If it ever stops responding, the `--backend null` run shows the same
> decision flow with no key at all.

---

## What you'll see

```
$ wp-enum-agent --target http://localhost:8899 --backend null
step 1: rest_api         — REST /wp/v2/users is the highest-signal vector; try it first.
step 2: author_archive   — Corroborate via author-archive and catch any postless users.
step 3: oembed           — oEmbed can leak an author even when the users endpoint is locked.
step 4: xmlrpc           — Check xmlrpc.php (brute-force amplifier / extra attack surface).
step 5: login_oracle     — Confirm candidate usernames via the wp-login error oracle.
step 6: bruteforce_admin — Admin identified; attempt the capped password check.
step 7: finish           — No further actions worthwhile; compile the report.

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

With `--backend http`, a real model drives the loop: the step-by-step reasoning is
the model's own, it re-orders techniques based on what it learns, and it writes the
final risk summary itself.

**Other handy flags:** `--json` (machine-readable output), `--backend {auto,http,null}`,
`--max-attempts`, `--passwords a,b,c`, `-v/--verbose`. See [`.env.example`](.env.example)
for every configuration variable. Precedence is **CLI flag > environment variable > default**.

---

## How it works

A human pentester probes, reads each response, and decides the next move. This tool
models that loop — the LLM is **load-bearing**, not decoration:

```mermaid
flowchart LR
    FP["fingerprint"] --> P{{"plan (LLM)"}}
    P --> E["execute technique"]
    E --> M["merge → report"]
    M -->|repeat until done| P
    P -->|finish| D["detections"] --> SUM["AI summary"]
```

1. **Plans** the next technique from the live state (REST open/blocked, users found so far…).
2. **Interprets** responses it can't parse structurally — hands the raw body to the model to recover a name.
3. **Synthesises** targeted password guesses from the discovered names (e.g. `Jane@123`) that a static list wouldn't have.
4. **Summarises** the risk in plain language.

A deterministic floor guarantees the enumeration sweep always runs and the key
caveats are always stated — a flaky model can never produce an empty or overclaiming
report. Full diagrams: **[docs/architecture.md](docs/architecture.md)**.

### Enumeration techniques

| Technique | Vector | Confidence | Notes |
|---|---|---|---|
| `rest_api` | `/wp-json/wp/v2/users` | MEDIUM | Highest signal. The `slug` is a *probable* login. Only lists users with a published post. |
| `author_archive` | `/?author=N` → `/author/<slug>/` | MEDIUM / LOW | Works when REST is blocked; finds a postless admin by ID. |
| `oembed` | `/wp-json/oembed/1.0/embed` | MEDIUM / LOW | Leaks the author; can survive when `/wp/v2/users` is locked. |
| `xmlrpc` | `xmlrpc.php` | — | Detection + brute-force amplifier (see limitations). |
| `login_oracle` | `wp-login.php` errors | HIGH | Confirms real users against a control baseline — the step that turns a MEDIUM guess into a HIGH confirmation. |

---

## Tests

```bash
pip install -e ".[dev]"
pytest -q                     # 48 tests
ruff check . && black --check .
```

Tests mock a self-consistent fake WordPress (no network or container needed) and
cover each technique, the login-oracle false-positive case, the capped/lockout-aware
brute-force, the detection rules, and a full **mocked-LLM agent-loop** run. GitHub
Actions runs the suite and linters on every push (Python 3.11–3.13).

---

## Limitations (please read)

This tool is deliberately honest about what it can and cannot prove:

- **Slug ≠ login.** The enumerated name is `user_nicename` — a *probable* login, not
  a guaranteed one. That's why those vectors stay MEDIUM until the login oracle
  confirms HIGH.
- **REST blind spot.** `/wp/v2/users` only lists users with a published post, so a
  postless admin is invisible there (the author-archive-by-ID sweep exists to catch it).
- **Admin is inferred.** Roles aren't exposed anonymously, so "admin" is inferred
  from `user_id == 1`; the report says so.
- **XML-RPC multicall is mostly mitigated.** Modern WordPress aborts a multicall after
  the first failed login, so the tool tries it opportunistically and falls back to the
  reliable form login — it never pretends the amplifier still works on patched sites.
- **Brute-force is a demo, not a cracker.** Tiny built-in list, capped
  (`--max-attempts`), rate-limited, and it stops instantly on a lockout/429 so it can
  never lock out the account it's testing. Extend with `--passwords`.

---

## Project layout

```
src/wp_enum_agent/
  agent.py          the plan → execute → merge loop + deterministic floor
  fingerprint.py    is-it-WordPress, REST state, version, permalinks
  techniques/       rest_api, author_archive, oembed, xmlrpc, login_oracle
  detections/       version disclosure, xmlrpc surface, open enumeration
  bruteforce.py     capped, lockout-aware login brute-force
  llm/              base interface, HTTP backend, deterministic null backend
  models.py         User / Report / confidence model
target/             intentionally-vulnerable WordPress (docker compose + seed)
tests/              pytest suite (mocked HTTP + mocked LLM)
```

Licensed under the MIT License — see [`LICENSE`](LICENSE).
