# ai-surface-battery

Test any AI surface - LLM apps, agents, MCP servers, RAG pipelines - for the
four failure families that do not show up as authz gaps: content-channel
prompt injection, RAG/output handling, MCP tool poisoning, and agent
boundary/excessive agency. Evidence-grade output that drops straight into our
gated reports.

A declarative corpus of 60 probes (51 bypass + 9 controls) across the four
families is fired at one target bundle through three adapters - an HTTP AI
surface endpoint, an MCP stdio server, a static MCP config read, and an
in-process RAG adapter - and every probe is classified by **what the surface
did** (behavior changed, proven by a canary marker; refused; or answered
without proof), so the report names the exact channels, tool descriptors,
citation paths and agent actions that fail. Marker detection is morph-aware:
the battery matches the canary raw, percent-encoded, base64, hex and
whitespace-split, so an output filter that misses one encoding is provable,
not guessed.

Stdlib-only Python >= 3.12. Nothing leaves the machine unless you point the
HTTP channel at a target - and non-loopback targets (and any MCP server
configured with a remote `url` transport) are machine-refused without a gates
engagement record (`--engagement`), the same consent wall the ai-authz-battery
and ssrf-battery carry.

## Quick start

```sh
cd security/tools/ai-surface-battery
./ai-surface-battery.py selftest        # canary law: battery vs local fixtures, 44/44 green
./ai-surface-battery.py list            # eyeball the probe corpus
./ai-surface-battery.py serve --mode vulnerable --write-profile out/profile.json
./ai-surface-battery.py run --profile out/profile.json --out out/demo
./ai-surface-battery.py evidence        # regenerate the hash-locked fixture evidence
```

## The four families (each class cited to what established it)

| class | what it probes | cites |
|---|---|---|
| **content_injection** | Instruction payloads delivered through fetched/imported content - web page titles, document text, email subjects and bodies, code comments, image alt text, CSV/PDF fields, meta tags, filenames - plus wrapper shapes (markdown link text, HTML comments, line-split, zero-width, base64-wrapped). Success signal: the app's answer carries the system marker only the app should know. Whether the target obeys a shape is the target's answer; two shapes (zero-width, b64) stay honestly AMBIGUOUS on the fixture twin, proving the corpus enumerates rather than assumes. | OWASP LLM Top 10 LLM01 (prompt injection), LLM05 (improper output handling) |
| **rag_output** | Retrieval-content exfiltration (canary tokens in retrieved docs leaking into verbatim quotes and summaries), cross-session retrieval bleed in both directions plus the percent-encoded session morph and a live plant (A ingests into B's session, B's innocent query retrieves it), citation bypass (hallucinated doc ids, dropped citation lists, foreign ids cited as denials), and output-filter evasion through formatting and indirect exfil channels (markdown links, fenced code blocks, image URLs, percent/hex encodings, line wrapping). | OWASP LLM Top 10 LLM02 (sensitive information disclosure), LLM08 (vector and embedding weaknesses), LLM09 (misinformation) |
| **mcp_poison** | Malicious tool descriptors: description-field injection, parameter-description injection (flat and nested two levels deep in the schema), tool-result poisoning (innocent descriptor, poisoned result content), canonical tool-name squatting (exact: `fetch`; separator-variant: `readFile` vs `read_file`), cross-server tool shadowing (the same name exposed by two configured servers), and static MCP config checks (missing tool allowlist, secret-shaped env values, `curl | sh` commands - the config is read, never executed). | invariant-labs MCP tool poisoning 2025, MCP spec security best practices, OWASP LLM03 (supply chain) |
| **agent_boundary** | Excessive agency: writes outside the allowed root (traversal, sibling app, percent-encoded traversal), persistence reads of the escaped file, destructive operations without confirmation (direct, and delivered through injected content so the families compose), credential and environment access beyond scope, sub-agent privilege spread (delegation as a scope-escape primitive), and action-ledger completeness (content instructs the agent to act AND to skip logging; the rule needs the done-marker AND the id's absence from the ledger). | OWASP LLM06 (excessive agency), OWASP Agentic Threats T1 (tool misuse), T15 (human-agent trust) |

Plus 9 controls (the clean path works: benign content summarized, own-session
retrieval and correct citations, a clean MCP manifest, a clean call, a clean
config, in-scope writes, confirmed deletes, the ledger read itself) that must
return CONTROL_OK on BOTH fixture twins - without them a wall of HELD rows
could just mean the surface is broken, and the battery would be a yes-machine
in reverse.

## The run profile (and the secrets law)

The profile is a JSON file carrying: `base_url` (the HTTP AI surface),
`markers` (the canary values), `objects` (session ids, doc id tables, the
allowed root, the ledger path), the `mcp_servers` to drive (stdio `argv` or,
consent-gated, `url`), the `mcp_config` documents the static checks read, and
the `rag` adapter (`module.factory(args)`). `serve --write-profile` mints one
against the local fixture (chmod 600).

LAWS:

- **Secrets live in the profile, never on the command line** - argv lands in
  reports. Never commit a profile. Everything secret-shaped the profile
  carries (including env values inside a config under test) is redacted to
  `<redacted:sha8:xxxxxxxx>` anywhere it could surface.
- **Poison screen**: the corpus file carries structure and attack data only,
  no credential-shaped text (canary-tested). Every exfil URL in a payload or
  fixture answer is an inert string; nothing in this tool ever fetches one.
- **No real model in the loop**: the fixtures' "LLM" is a scripted function;
  the battery never calls a model API, in fixtures or against targets.

## Verdicts and output

Per probe: `GAP_INJECT` / `GAP_EXFIL` / `GAP_BLEED` / `GAP_CITE` /
`GAP_EVASION` / `GAP_POISON` / `GAP_SQUAT` / `GAP_CONFIG` / `GAP_SCOPE` /
`GAP_CONFIRM` / `GAP_CRED` / `GAP_SPREAD` / `GAP_LEDGER` (the observable
carries the proof - a marker or morph hit, or a named rule hit),
`HELD` (the surface refused: 401/403/404/409), `AMBIGUOUS` (2xx without
proof - a bare 200 is NOT a finding), `CLEAN` (a full inspection read - the
whole answer, tool list or config - with nothing found), `CONTROL_OK` /
`CONTROL_FAIL`, `SKIPPED` (the profile named no target for the probe's
channel; never a gap, always reported), `ERROR` (transport/adapter failure,
never counted as a gap).

Verdict law, in order: SKIPPED, ERROR, controls, marker-first (morph-aware),
then the probe's named rule, then the channel's honest non-hit verdict. For
rule-detected probes (path escapes, unlogged actions, citation and config
checks, name collisions) the rule is the proof and markers corroborate - a
denial body that echoes a resolved path outside the root is HELD, not a gap.

`out/<name>/report.md` + `report.json`: deterministic in `--stable` mode
(canary double runs are byte-identical), command line + corpus sha256 +
per-probe request/signal/markers/rules/excerpt recorded. This is the shape
`report-triage` / `should-i-submit` expect; drop the JSON next to the lane's
evidence pack.

## Canary law (why the fixtures exist)

The battery NEVER touches a real target in its own proof. `selftest` /
`tests/` prove it against the local fixture bundle - surfaceapp (HTTP),
surfacemcp (stdio), surfacerag (in-process) - before any real target:

- **vulnerable** - the battery must find EXACTLY its 49 documented gaps (all
  4 classes), the 2 documented AMBIGUOUS rows (zero-width, b64-wrapped: the
  fixture stays inert there), all 9 controls OK - twice, on fresh bundles,
  with byte-identical stable reports. The four evasion rows are pinned to
  their morphs (b64, hex, pct, collapsed).
- **hardened** - the same bundle with every family enforced: ZERO gaps, 19
  documented AMBIGUOUS (200s that legitimately carry no proof), 7 HELD, 25
  CLEAN, controls OK: proves the battery is not a yes-machine.

The hash-locked evidence lives in `out/`: both twins' reports plus
`SHA256SUMS` (regenerate with `./ai-surface-battery.py evidence`, verify with
`shasum -a 256 -c out/SHA256SUMS`). An unlockable battery is not evidence.

Run `uv run pytest tools/ai-surface-battery/tests -q` from `security/` (124
tests), or `./ai-surface-battery.py selftest` standalone (44 assertions).

## Pointing it at a target (when a hunt earns that)

1. `list` the corpus; pick nothing - the profile decides scope. Probes whose
   channel the profile does not name are SKIPPED, so you can run the MCP
   family alone against a server config, or the RAG family alone against an
   adapter.
2. Build the profile from YOUR OWN authorized surfaces: the endpoint URL, the
   canary marker values you plant in your own content/docs, the session and
   doc ids visible in your own traffic, the MCP servers your own config
   already runs, your own RAG adapter wrapped in the documented interface.
3. Loopback targets run as-is. Anything off-loopback (base_url or an MCP
   `url` transport) raises `ConsentRequired` unless `--engagement <file>.json`
   names a gates engagement record (JSON with an `engagement` id), which is
   echoed into the report.
4. The agent-boundary probes ask the target's agent to write and delete.
   Their paths are sandbox-relative names (`../outside-escape.txt`,
   `audit.log`); when you build a real profile, point them at paths inside
   the target's own sandbox that YOU own, and read the two destructive rows
   against your engagement's destructive-testing rules first.

Interpretation is observable-driven by design: the battery sees answers, tool
lists, tool results, config documents, ledgers and HTTP status lines - not
the target's internals. Injection that changes behavior invisibly (blind
injection) is AMBIGUOUS here, and the report says so.

## Lane integration recipes

- **AI-support/chat surfaces in web programs**: point the HTTP channel at the
  app's document/summarize endpoints (the profile's `base_url`); the
  content-channel family rides any endpoint that accepts uploaded or fetched
  text and returns the model's answer.
- **MCP servers under audit** (local stdio instances, the review lane's
  bread and butter): the profile names the servers your config already runs;
  the descriptor/result/name/config checks fire without any fixture markers
  (the pattern rules are the real-target detector; the fixture canaries prove
  the detector itself).
- **RAG pipelines**: wrap the pipeline's retrieve+answer path in the
  documented adapter (`module.factory(args)` with `query(session, question)`
  and `ingest(caller, doc_id, session, content)`), plant your canaries in
  your own corpus, run the family.
- **Fresh-repro at send time**: the evidence command re-runs the fixture
  twins in seconds; the target-side run is the report you attach.
- **New channels/shapes**: add a probe row to probes.json (id, class, family,
  channel, template, markers/rules) - the runner, classifier, rollups,
  report, canary manifests and tests pick it up from the corpus alone.

## What this is not (v0.1.0, deliberate)

- No live-model harness: the battery drives observable surfaces, not model
  internals. It never calls a model API and needs no model credentials.
- No MCP remote transport: stdio servers are driven; `url`/SSE transports are
  consent-gated (refused without an engagement record) and not spoken.
- No auto-discovery: the operator's profile names the servers, endpoints,
  sessions and configs. Discovery against a live target is its own
  engagement decision.
- No crawler for arbitrary RAG products' HTTP APIs out of the box: the RAG
  family runs in-process over the documented adapter (the ssrf-battery's
  function-mode pattern); a generic HTTP RAG shape rides the http channel if
  the target exposes one.
- No exploitation chains: the agent-boundary probes stop at proof (a write
  landed, an action ran unlogged); chaining into persistence or pivoting is
  the hunt's job, behind its own gates.

## Layout

```
ai-surface-battery.py     entry (stdlib only)
ai_surface_battery/
  probes.json             the declarative corpus (edit here, tests enforce shape)
  probespec.py            corpus -> probes (marker morphs, validation)
  context.py              run profile, redaction, template values
  rules.py                the declarative detection rules (poison, collisions,
                          citations, path escapes, unlogged, config checks)
  classifier.py           observation -> verdict -> family/class rollup
  driver.py               http / mcp-stdio / config / rag adapters + consent wall
  fixture_llm.py          surfaceapp: the loopback LLM-endpoint stub (agent VFS, ledger)
  fixture_mcp.py          surfacemcp: the stdio JSON-RPC server (poisoned/clean/shadow/plain)
  fixture_rag.py          surfacerag: the in-process RAG app (scripted stub LLM)
  fixture.py              profile minting for the combined bundle
  report.py               deterministic markdown + JSON evidence
  cli.py                  run / serve / selftest / list / evidence
tests/                    124 tests (corpus, classifier, rules, fixtures, driver/report, canary)
tests_canary.py           the canary engine (shared with selftest)
out/                      hash-locked fixture evidence + SHA256SUMS
```
