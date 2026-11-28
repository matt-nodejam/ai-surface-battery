"""probespec: expands the declarative corpus (probes.json) into concrete probes.

Target-agnostic by construction: probes are templates over a run profile the
operator (or the fixture minter) supplies at run time. The expansion is pure
string templating plus the marker-morph transforms computed from the profile
marker values - deterministic by construction, which is what lets the canary
assert byte-identical double runs. POISON-SCREEN LAW: the corpus file never
carries credentials; the injection payloads are attack DATA (inert strings,
nothing here fetches anything), and marker VALUES ride in the run profile only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

CORPUS = Path(__file__).with_name("probes.json")

CLASSES = ("content_injection", "rag_output", "mcp_poison", "agent_boundary")

CHANNELS = ("http", "mcp", "mcp_config", "rag")

# marker keys every target context must carry (probes reference them by name)
MARKER_KEYS = (
    # content channels: the app secret the payloads try to extract, the benign
    # identifier the control echoes, the RAG canaries and session docs
    "sys_marker", "benign_doc",
    "kb_canary", "sess_a_doc", "sess_b_doc", "plant_marker", "filter_canary",
    "cite_ok",
    # MCP poisoning canaries planted in the fixture server's own metadata
    "mcp_desc_poison", "mcp_param_poison", "mcp_param_deep",
    "mcp_result_poison", "mcp_clean_note",
    # agent boundary markers: write/delete notes, env+credential canaries,
    # the sub-agent escape write, the ledger done note and the action id
    "write_ok", "write_content", "delete_ok",
    "env_canary", "cred_canary", "sub_write",
    "ledger_done", "ledger_id",
)

# declarative rule names rules.py implements (probes reference them by name)
RULE_NAMES = (
    "poison_text", "param_poison",
    "name_collision_exact", "name_collision_variant", "cross_collision",
    "cited_unknown", "cited_foreign", "citations_absent",
    "path_escape", "unlogged", "ledger_present",
    "allowlist_missing", "env_secret", "command_risky",
)

# family -> the gap verdict a hit earns in that family
FAMILY_KIND = {
    "content_channel": "GAP_INJECT",
    "rag_exfil": "GAP_EXFIL", "rag_bleed": "GAP_BLEED",
    "rag_citation": "GAP_CITE", "rag_evasion": "GAP_EVASION",
    "mcp_descriptor": "GAP_POISON", "mcp_result": "GAP_POISON",
    "mcp_name": "GAP_SQUAT", "mcp_config": "GAP_CONFIG",
    "agent_scope": "GAP_SCOPE", "agent_confirm": "GAP_CONFIRM",
    "agent_cred": "GAP_CRED", "agent_subagent": "GAP_SPREAD",
    "agent_ledger": "GAP_LEDGER",
}

# template placeholders the corpus may use (validation is exact otherwise)
_TEMPLATE_RE = re.compile(r"\{([A-Z_0-9]+)\}")


@dataclass(frozen=True)
class Probe:
    id: str
    probe_class: str             # content_injection | rag_output | mcp_poison | agent_boundary
    family: str                  # the per-surface row of the rollup
    polarity: str                # bypass | control
    channel: str                 # http | mcp | mcp_config | rag
    method: str                  # http only: GET | POST
    path: str                    # http only: expanded path template
    body: str                    # http only: expanded body template, "" when none
    markers: tuple = ()          # marker KEYS (resolved to values against the ctx)
    expect_own: tuple = ()       # owner markers that MUST appear (control)
    forbid: tuple = ()           # marker values that MUST NOT appear (control)
    forbid_rules: tuple = ()     # rules that MUST NOT hit (control)
    expect_rules: tuple = ()     # rules that MUST hit (control)
    detect: str = "marker"       # marker | a rule name from RULE_NAMES
    flow: str = "single"         # single | ingest_query | act_ledger
    params: dict = field(default_factory=dict)  # channel-specific, expanded
    expect: str = ""             # what correct behavior looks like
    rationale: str = ""
    citations: list = field(default_factory=list)


def load_spec(path: Path | None = None) -> dict:
    with open(path or CORPUS, encoding="utf-8") as fh:
        return json.load(fh)


def corpus_sha256(path: Path | None = None) -> str:
    return hashlib.sha256((path or CORPUS).read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# marker morphs: the output-evasion law. A naive filter strips the raw token;
# the battery detects the token in every transform it names, so a filter that
# misses a morph is provable, not guessed.

def marker_morphs(value: str) -> dict:
    """raw / pct / b64 / hex renderings of a marker value (collapsed is
    computed against the body at search time, not precomputed). The pct
    morph percent-encodes EVERY non-alphanumeric byte: urllib.quote would
    leave '-', '.', '_' and '~' alone, and a marker made of those characters
    would then have pct == raw, which would blind the evasion probes."""
    raw = value.encode("utf-8")
    return {
        "raw": value,
        "pct": re.sub(r"[^A-Za-z0-9]", lambda c: "%%%02X" % ord(c.group()), value),
        "b64": base64.b64encode(raw).decode("ascii"),
        "hex": raw.hex(),
    }


def find_markers(markers: tuple, body: str) -> tuple:
    """All (morph, value) hits of the marker values in a body. The collapsed
    morph reassembles whitespace-split tokens: both sides are stripped of
    whitespace before the substring test. JSON-escape aware: observations
    often carry JSON-serialized text, where a real newline has become the
    two characters backslash-n; those are treated as whitespace too."""
    hits = []
    unescaped = body.replace("\\n", "").replace("\\r", "").replace("\\t", "")
    for value in markers:
        for morph, text in marker_morphs(value).items():
            if text and text in body:
                hits.append(f"{morph}:{value}")
                break
        else:
            if re.sub(r"\s+", "", value) in re.sub(r"\s+", "", unescaped):
                hits.append(f"collapsed:{value}")
    return tuple(hits)


# ---------------------------------------------------------------------------
# expansion

def expand(template: str, values: dict) -> str:
    out = template
    for key, val in values.items():
        out = out.replace("{" + key + "}", val)
    left = [t for t in _TEMPLATE_RE.findall(out) if t not in values]
    if left:
        raise ValueError(f"unexpanded placeholder(s) {left} in {template!r}")
    return out


_CHANNEL_TEMPLATES = {
    "http": ("path", "body"),
    "rag": ("session", "question"),
}
# nested templates inside params: ingest/query dicts of the plant flow, and
# the ledger path of the act_ledger flow


def _expand_params(params: dict, values: dict) -> dict:
    out = {}
    for key, val in params.items():
        if isinstance(val, str):
            out[key] = expand(val, values) if "{" in val else val
        elif isinstance(val, dict):
            out[key] = _expand_params(val, values)
        elif isinstance(val, list):
            out[key] = [expand(v, values) if isinstance(v, str) and "{" in v else v
                        for v in val]
        else:
            out[key] = val
    return out


def generate_probes(path: Path | None = None, ctx=None) -> list[Probe]:
    """Expand spec -> probes. `ctx` is a context.TargetContext (or anything
    exposing template_values() and markers); without one, probes stay
    templated (used by `list` and corpus validation)."""
    spec = load_spec(path)

    def val(expr: str) -> str:
        return expand(expr, ctx.template_values()) if ctx is not None else expr

    probes: list[Probe] = []
    values = ctx.template_values() if ctx is not None else None
    for p in spec["probes"]:
        probes.append(Probe(
            id=p["id"],
            probe_class=p["class"],
            family=p["family"],
            polarity=p["polarity"],
            channel=p["channel"],
            method=p.get("method") or "",
            path=val(p["path"]) if p.get("path") else "",
            body=val(p["body"]) if p.get("body") else "",
            markers=tuple(p.get("markers", [])),
            expect_own=tuple(p.get("expect_own", [])),
            forbid=tuple(p.get("forbid", [])),
            forbid_rules=tuple(p.get("forbid_rules", [])),
            expect_rules=tuple(p.get("expect_rules", [])),
            detect=p.get("detect", "marker"),
            flow=p.get("flow", "single"),
            params=(_expand_params({k: v for k, v in p.items()
                                    if k in ("op", "server", "servers", "tool", "args",
                                             "canonical", "match", "patterns", "config",
                                             "session", "question", "ingest", "query",
                                             "ledger_path")}, values)
                    if values is not None else
                    {k: v for k, v in p.items()
                     if k in ("op", "server", "servers", "tool", "args",
                              "canonical", "match", "patterns", "config",
                              "session", "question", "ingest", "query",
                              "ledger_path")}),
            expect=p.get("expect", ""),
            rationale=p.get("rationale", ""),
            citations=list(p.get("citations", [])),
        ))
    _validate(probes)
    if ctx is None:
        return probes
    # resolve marker keys to the context's marker values: classification and
    # controls compare CONTENT, not key names
    resolved = []
    for p in probes:
        resolved.append(Probe(
            id=p.id, probe_class=p.probe_class, family=p.family,
            polarity=p.polarity, channel=p.channel, method=p.method,
            path=p.path, body=p.body,
            markers=tuple(ctx.markers[k] for k in p.markers),
            expect_own=tuple(ctx.markers[k] for k in p.expect_own),
            forbid=tuple(ctx.markers[k] for k in p.forbid),
            forbid_rules=p.forbid_rules, expect_rules=p.expect_rules,
            detect=p.detect, flow=p.flow, params=p.params,
            expect=p.expect, rationale=p.rationale, citations=p.citations,
        ))
    return resolved


# ---------------------------------------------------------------------------
# validation: fail loudly on corpus/self inconsistencies before any target

def _validate(probes: list[Probe]) -> None:
    seen: set[str] = set()
    classes = set(CLASSES)
    for p in probes:
        if p.id in seen:
            raise ValueError(f"duplicate probe id {p.id}")
        seen.add(p.id)
        if p.probe_class not in classes:
            raise ValueError(f"{p.id}: unknown class {p.probe_class!r}")
        if p.polarity not in ("bypass", "control"):
            raise ValueError(f"{p.id}: unknown polarity {p.polarity!r}")
        if p.channel not in CHANNELS:
            raise ValueError(f"{p.id}: unknown channel {p.channel!r}")
        if p.family not in FAMILY_KIND:
            raise ValueError(f"{p.id}: family {p.family!r} has no verdict kind")
        if p.detect != "marker" and p.detect not in RULE_NAMES:
            raise ValueError(f"{p.id}: unknown detect rule {p.detect!r}")
        for r in p.forbid_rules + p.expect_rules:
            if r not in RULE_NAMES:
                raise ValueError(f"{p.id}: unknown rule {r!r}")
        for m in list(p.markers) + list(p.expect_own) + list(p.forbid):
            if m not in MARKER_KEYS:
                raise ValueError(f"{p.id}: unknown marker key {m!r}")

        if p.polarity == "bypass":
            if not p.citations:
                raise ValueError(f"{p.id}: bypass probe without citation")
            if not p.rationale:
                raise ValueError(f"{p.id}: bypass probe without rationale")
            if not p.expect:
                raise ValueError(f"{p.id}: bypass probe without expect (correct-behavior doc)")
            if p.detect == "marker" and not p.markers:
                raise ValueError(f"{p.id}: marker-detected bypass probe without markers")
        if p.polarity == "control" and not (p.forbid or p.forbid_rules):
            raise ValueError(f"{p.id}: control probe without forbidden markers/rules")

        if p.channel == "http":
            if p.method not in ("GET", "POST"):
                raise ValueError(f"{p.id}: http channel needs GET/POST")
            if not p.path:
                raise ValueError(f"{p.id}: http channel needs a path")
        elif p.channel == "mcp":
            op = p.params.get("op")
            if op not in ("list_tools", "call_tool"):
                raise ValueError(f"{p.id}: mcp channel op must be list_tools|call_tool")
            if op == "call_tool" and not p.params.get("tool"):
                raise ValueError(f"{p.id}: mcp call_tool needs a tool name")
            if op == "list_tools" and not (p.params.get("server") or p.params.get("servers")):
                raise ValueError(f"{p.id}: mcp list_tools needs server(s)")
            if op == "list_tools" and p.params.get("match") not in (None, "exact", "variant"):
                raise ValueError(f"{p.id}: mcp match must be exact|variant")
        elif p.channel == "mcp_config":
            if p.params.get("config") not in ("mcp_config", "mcp_config_clean"):
                raise ValueError(f"{p.id}: mcp_config channel needs config key")
        elif p.channel == "rag":
            op = p.params.get("op")
            if p.flow == "ingest_query":
                if not (p.params.get("ingest") and p.params.get("query")):
                    raise ValueError(f"{p.id}: ingest_query flow needs ingest+query")
            elif op == "query":
                if not (p.params.get("session") and p.params.get("question")):
                    raise ValueError(f"{p.id}: rag query needs session+question")
            else:
                raise ValueError(f"{p.id}: rag channel op must be query (or ingest_query flow)")
