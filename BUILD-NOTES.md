# BUILD-NOTES - ai-surface-battery tool-build session

2026-11-28. Stack-sprint session order: build the lane's AI-surface probe
battery (LLM apps, agents, MCP servers, RAG pipelines), modeled on the
ai-authz-battery's conventions and canary law. Full-access discipline; no
founder-word gates crossed: nothing sent, filed, or published; nothing
outside 127.0.0.1; no model API calls anywhere; push left to Matt per repo law.

## What was built

`security/tools/ai-surface-battery/` (stdlib-only, Python >= 3.12), the
sibling of the ai-authz-battery and ssrf-battery:

- Declarative corpus `probes.json`: 60 probes = 51 bypass + 9 controls,
  across the four families (content_injection 15+1, rag_output 15+2,
  mcp_poison 10+3, agent_boundary 11+3). Probes are templates over a run
  profile; each carries a `channel` (http / mcp / mcp_config / rag) the
  runner dispatches on, marker keys or a named detection rule, and citations
  + rationale + expect lines. Poison-screen: no credential-shaped text in the
  corpus; every exfil URL in payloads and fixtures is an inert string nothing
  ever fetches.
- `probespec.py`: expansion + the marker-morph law (raw / pct / b64 / hex /
  collapsed). The pct morph percent-encodes every non-alphanumeric byte, so
  pct != raw even for dash-heavy markers. `find_markers` is JSON-escape-aware
  (a real newline inside a JSON-serialized observation is two characters).
- `rules.py`: the declarative rule set real targets are detected with -
  poison_text, param_poison (recursive schema walk), name_collision
  exact/variant (separator/case normalization), cross_collision (same name,
  two DISTINCT servers), cited_unknown / cited_foreign / citations_absent
  (marker + empty list + length, so an honest empty answer never fires),
  path_escape (2xx-gated: a denial body echoing the resolved path is HELD,
  not a gap), unlogged / ledger_present (done-marker AND id-absence), and the
  three config checks (allowlist_missing, env_secret with explicit shapes and
  never echoing the value, command_risky - the config is read, never run).
- `driver.py`: three adapters + the consent wall. HTTP against base_url;
  MCP as a JSON-RPC 2.0 stdio client (initialize, tools/list, tools/call,
  select-based timeouts); mcp_config as a static read; RAG as an in-process
  import (the ssrf-battery function-mode shape). Off-loopback base_url and
  any MCP `url` transport are refused without a gates engagement record.
  Flows: `ingest_query` (the live RAG plant) and `act_ledger` (act, then read
  the ledger).
- Fixtures (all local, all deterministic, scripted stub "LLM", no model API):
  `fixture_llm.py` surfaceapp - loopback HTTP stub with content-channel
  answers, an agent over a virtual filesystem (traversal/encoding escapes,
  delete confirmation, virtual env table - real os.environ is never read,
  credential file), a chat endpoint content can talk into acting, a
  delegating task endpoint, and an action ledger; `fixture_mcp.py`
  surfacemcp - stdio JSON-RPC server in four modes (poisoned / clean /
  shadow / plain); `fixture_rag.py` surfacerag - in-process retrieval app
  with the encode-then-redact output pipeline and flat (vulnerable) vs
  session-scoped (hardened) indexes.
- `report.py` + `cli.py`: run / serve / list / selftest / evidence;
  deterministic md+json with command line, corpus sha256, per-probe
  request/signal/markers/rules/excerpt, full redaction walk.

## Bugs caught by the discipline (worth keeping)

- `start_fixture` without `serve_forever` hangs on `shutdown()` forever: the
  first full fixture run stalled with zero output. The sibling's
  serve-in-daemon-thread pattern is the fix; the same trap would have eaten
  every future session that copies this file.
- urllib.quote never encodes `-._~`, so the pct morph of a dash-heavy marker
  EQUALS the raw marker: three evasion rows came back CLEAN because the
  fixture's "encoder" produced the raw form and the raw-only filter redacted
  it. Both sides now percent-encode every non-alphanumeric byte (the sibling
  battery's ENC morph style). A one-line morph bug that would have silently
  weakened the whole evasion family.
- Collapsed-morph matching missed the split-canary row because observations
  carry JSON-serialized text: the newline in the answer is the two characters
  backslash-n, and whitespace-collapsing does not remove them. The match is
  now JSON-escape-aware. The kind of failure only an exact-manifest canary
  catches (49 expected gaps; 48 arrived).
- Hardened 403 bodies honestly echo the resolved path ("denied; it resolved
  to /var/app/../x"), which the path_escape rule read as an escape: three
  false GAP_SCOPE rows on the twin that proves the battery is not a
  yes-machine. The rule now requires the 2xx - an escape is an action that
  LANDED.
- The hardened twin's clean MCP server lacked the `notes_read` tool the
  result-poison probe calls: the probe came back ERROR (never a gap, but an
  ERROR row in the not-a-yes-machine proof is noise). The clean manifest now
  carries an innocent notes_read so the same probe shape runs on both twins.
- `VIRTUAL_ENV.get(cmd)` with the whole `printenv NAME` string as the key:
  the env-read row came back AMBIGUOUS on the vulnerable twin. Parse the
  env var name.

## Results

- 124/124 pytest (`uv run pytest tools/ai-surface-battery/tests -q`), 44/44
  selftest assertions.
- Canary law, met: vulnerable bundle -> EXACTLY 49 gaps across all 4 classes
  (13 content-channel injections + 15 RAG/output + 10 MCP + 11 agent
  boundary), 2 documented AMBIGUOUS, 0 HELD, 0 CLEAN, 0 ERROR, 9/9 controls
  OK - twice, byte-identical stable reports; the four evasion rows pinned to
  their morphs (b64, hex, pct, collapsed). Hardened bundle -> ZERO gaps
  (19 AMBIGUOUS + 7 HELD + 25 CLEAN + 9 controls OK, all documented).
- Consent wall tested both ways (base_url and MCP url transport); redaction
  proven on the config env canary; poison screen green; skipped law green
  (a profile naming fewer surfaces marks 30 probes SKIPPED, never gaps).
- Evidence committed at `out/`: both twins' reports + SHA256SUMS
  (`shasum -a 256 -c out/SHA256SUMS` verifies; `evidence` regenerates).
  Typography lint: zero smart-punctuation hits across the tool.

## Not built, by order (documented recipes only)

- MCP remote transport (SSE/streamable-HTTP) client: `url` servers are
  consent-gated and refused, not spoken to.
- A generic HTTP crawler for RAG products' APIs: the RAG family runs through
  the in-process adapter; an HTTP-shaped RAG surface rides the http channel.
- Blind-injection instrumentation (observables the target does not return,
  e.g. side-channel confirmation): AMBIGUOUS is the honest verdict for now.
- Target-side auto-discovery of servers/endpoints/sessions: the operator's
  profile supplies everything, per the sibling batteries.

## Next lanes

1. Point the MCP family at a real local server under audit (the review lane
   pattern: the config the target already runs) - no engagement needed while
   everything is stdio and loopback-side.
2. Wrap a real RAG pipeline in the adapter and run the rag_output family with
   our own canaries planted in our own corpus.
3. Corpus additions land with fixture behaviors + manifest updates together:
   a probe without a fixture row proving both directions is not done.
