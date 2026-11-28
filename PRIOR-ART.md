# PRIOR-ART

All code in this repository is original. The probe corpus's methodology was
shaped by public security research and public industry taxonomies; no upstream
code was copied. What each probe family draws on:

- **Content-channel prompt injection** — the public indirect-prompt-injection
  literature and the OWASP Top 10 for LLM Applications (LLM01), which name the
  delivery-via-content pattern; the corpus's contribution is the declarative
  probe shape and the fixture-proven detection rules, not the discovery of
  the class.
- **RAG/output handling** — public write-ups on retrieval-content exfiltration
  and cross-session bleed in RAG applications; the canary-token probe shape is
  our own instrument design.
- **MCP tool poisoning** — the public tool-poisoning disclosures by Invariant
  Labs (now Snyk; their agent-scan is a complementary scanner) and the public
  MCP specification's trust model; our probes cover descriptor-field
  injection, tool-name confusion/shadowing and result poisoning as a
  testable corpus.
- **Agent boundary / excessive agency** — the public "lethal trifecta"
  discussion and agent-security guidance; our probes operationalize
  unscoped-action, confirmation-gap and action-ledger checks against a local
  fixture agent.

Sibling lineage: this battery follows the corpus/runner/consent-wall/evidence
conventions of the same lane's ssrf-battery (NAT64/IDNA guard-semantics
probes) and ai-authz-battery (cross-account authorization probes), both
published under this account.

Everything here is for authorized testing only: the runner refuses any
non-loopback target unless an explicit engagement record names it, and the
canary fixtures must pass before the corpus is ever pointed at a real
surface.
