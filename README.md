# wp-enum-agent

An AI-driven WordPress user-enumeration agent. It fingerprints a target, enumerates
users through several real-world techniques, confirms them, and (against an
authorised target) attempts a small, capped password brute-force — then writes a
clear, structured report.

**Design in one line:** deterministic where the web is structured, AI where it isn't.
The security logic is plain, testable Python; a language model plans strategy,
interprets messy responses, and writes the summary. It also runs with **no API key**
(a deterministic fallback), so it works end-to-end out of the box.

> ⚠️ **Ethics.** Only run this against WordPress instances you own or are explicitly
> authorised to test. A ready-to-use, intentionally vulnerable target is included in
> [`target/`](target/). Never point it at production or third-party sites.

_Full documentation (setup, usage, architecture, testing, limitations) is being
added as the tool is built._
