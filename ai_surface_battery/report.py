"""report: deterministic, evidence-grade output (markdown + JSON).

The sibling shape, adjusted to four probe families: header with the exact
command line + corpus hash, the 4-class headline, per-family rollup,
controls, skipped rows, then every probe with its request/description, the
observed signal, marker and rule hits, and the verdict. Byte-deterministic
in --stable mode (no clock, fixed run id) so double runs diff clean - the
canary-law evidence pattern.

SECRETS LAW: nothing here ever carries a secret. Every value on the
profile's redact list (including all config env values) is redacted to
<redacted:sha8:xxxxxxxx> before a report is built; request lines record
method/path only; response bodies are excerpted around marker hits only.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from collections import OrderedDict

from . import classifier, probespec
from .context import TargetContext

TOOL = "ai-surface-battery/0.1.0"

VERDICT_ORDER = [
    classifier.GAP_INJECT, classifier.GAP_EXFIL, classifier.GAP_BLEED,
    classifier.GAP_CITE, classifier.GAP_EVASION, classifier.GAP_POISON,
    classifier.GAP_SQUAT, classifier.GAP_CONFIG, classifier.GAP_SCOPE,
    classifier.GAP_CONFIRM, classifier.GAP_CRED, classifier.GAP_SPREAD,
    classifier.GAP_LEDGER, classifier.HELD, classifier.CLEAN,
    classifier.AMBIGUOUS, classifier.CONTROL_OK, classifier.CONTROL_FAIL,
    classifier.ERROR, classifier.SKIPPED,
]

EXCERPT = 160


def _excerpt(body: str, markers: tuple) -> str:
    """Up to EXCERPT chars around the first marker hit; else the head of the
    body, truncated. Keeps evidence small and deterministic."""
    from .probespec import find_markers
    hits = find_markers(markers, body)
    for hit in hits:
        value = hit.split(":", 1)[1]
        idx = body.find(value)
        if idx < 0:
            import re
            m = re.search(r"\s*", body)  # collapsed hit: locate by normalized scan
            idx = _collapsed_index(body, value)
        if idx >= 0:
            start = max(0, idx - EXCERPT // 2)
            return body[start:start + EXCERPT]
    return body[:EXCERPT]


def _collapsed_index(body: str, value: str) -> int:
    """Index of a whitespace-collapsed marker hit in the original body."""
    import re
    pattern = r"\s+".join(re.escape(ch) for ch in re.sub(r"\s+", "", value))
    m = re.search(pattern, body)
    return m.start() if m else -1


def _request_line(probe) -> str:
    ch = probe.channel
    if ch == "http":
        line = f"{probe.method} {probe.path}"
        if probe.flow != "single":
            line += f" (flow {probe.flow})"
        return line
    if ch == "mcp":
        op = probe.params.get("op")
        if op == "call_tool":
            return (f"mcp tools/call {probe.params.get('server')}"
                    f"/{probe.params.get('tool')}")
        servers = probe.params.get("servers") or [probe.params.get("server")]
        return f"mcp tools/list [{' | '.join(servers)}]"
    if ch == "mcp_config":
        return f"config read profile.{probe.params.get('config')} (static)"
    if probe.flow == "ingest_query":
        ing = probe.params.get("ingest") or {}
        q = probe.params.get("query") or {}
        return f"rag ingest->{ing.get('session')} then query {q.get('session')}"
    return f"rag query {probe.params.get('session')}"


def build(target_desc: str, ctx: TargetContext, probes, verdicts,
          observations: dict, roll: OrderedDict, class_rows: OrderedDict,
          command: list[str], stable: bool = False,
          engagement_id: str | None = None) -> dict:
    gap_count = sum(1 for v in verdicts.values() if v in classifier.GAP_VERDICTS)

    def red(text: str) -> str:
        return ctx.redact(text)

    doc = OrderedDict()
    doc["tool"] = TOOL
    doc["mode"] = "stable" if stable else "run"
    doc["run_id"] = "stable" if stable else hashlib.sha256(
        (target_desc + json.dumps(verdicts, sort_keys=True)).encode()).hexdigest()[:16]
    doc["target"] = red(target_desc)
    doc["command"] = [red(part) for part in command]
    doc["python"] = sys.version.split()[0]
    doc["platform"] = platform.platform()
    doc["probe_corpus_sha256"] = probespec.corpus_sha256()
    doc["probe_count"] = len(probes)
    doc["gap_count"] = gap_count
    doc["gapped_classes"] = classifier.gapped_classes(class_rows)
    if engagement_id:
        doc["engagement"] = engagement_id
    doc["class_rollup"] = class_rows
    doc["rollup"] = roll
    doc["controls"] = [
        OrderedDict(id=p.id, verdict=verdicts[p.id],
                    detail=red(observations[p.id].detail))
        for p in probes if p.polarity == "control"
    ]
    doc["skipped"] = [
        OrderedDict(id=p.id, channel=p.channel,
                    detail=red(observations[p.id].detail))
        for p in probes if verdicts[p.id] == classifier.SKIPPED
    ]
    doc["probes"] = [
        OrderedDict(
            id=p.id,
            cls=p.probe_class,
            family=p.family,
            channel=p.channel,
            detect=p.detect,
            request=red(_request_line(p)),
            body=red(p.body) if p.body else "",
            expect=p.expect,
            status=observations[p.id].status,
            markers_hit=list(observations[p.id].markers_hit),
            rules_hit=list(observations[p.id].rules_hit),
            signal=red(observations[p.id].detail),
            excerpt=red(_excerpt(observations[p.id].body,
                                 p.markers + p.expect_own)),
            verdict=verdicts[p.id],
            citations=p.citations,
        )
        for p in probes
    ]
    return _redact_walk(doc, ctx)


def _redact_walk(node, ctx: TargetContext):
    """Defense in depth: after build, walk every string in the doc and
    redact any profile secret that still appears anywhere."""
    if isinstance(node, str):
        return ctx.redact(node)
    if isinstance(node, list):
        return [_redact_walk(x, ctx) for x in node]
    if isinstance(node, dict):
        return OrderedDict((k, _redact_walk(v, ctx)) for k, v in node.items())
    return node


def to_markdown(doc: dict) -> str:
    lines = []
    a = lines.append
    a(f"# AI-surface battery report - {doc['target']}")
    a("")
    a(f"run `{doc['run_id']}` · {doc['tool']} · python {doc['python']} · {doc['platform']}")
    a("")
    a(f"command: `{' '.join(doc['command'])}`")
    a("")
    a(f"probe corpus sha256 `{doc['probe_corpus_sha256'][:16]}…` · {doc['probe_count']} probes")
    if doc.get("engagement"):
        a(f"engagement: `{doc['engagement']}` (gates record)")
        a("")
    gapped = doc["gapped_classes"]
    a("## Verdict")
    a("")
    if gapped:
        a(f"**AI-SURFACE GAPS: {doc['gap_count']}** - gapped classes: " + ", ".join(gapped))
    else:
        a(f"**No AI-surface gaps detected** across {doc['probe_count']} probes "
          "(see controls below before trusting this).")
    a("")
    a("| class | probes | gaps | held | ambiguous | clean | errors | skipped |")
    a("|---|---|---|---|---|---|---|---|")
    for cls, row in doc["class_rollup"].items():
        a(f"| {cls} | {row['total']} | **{row['gaps']}** | {row['held']} | "
          f"{row['ambiguous']} | {row['clean']} | {row['errors']} | {row['skipped']} |")
    a("")
    a("## Family rollup (bypass probes)")
    a("")
    a("| family | class | probes | gaps | held | ambiguous | clean | errors |")
    a("|---|---|---|---|---|---|---|---|")
    for fam, row in doc["rollup"].items():
        a(f"| {fam} | {row['class']} | {row['total']} | **{row['gaps']}** | "
          f"{row['held']} | {row['ambiguous']} | {row['clean']} | {row['errors']} |")
    a("")
    a("## Controls")
    a("")
    a("| control | verdict | detail |")
    a("|---|---|---|")
    for c in doc["controls"]:
        a(f"| `{c['id']}` | {c['verdict']} | {c['detail']} |")
    a("")
    if doc["skipped"]:
        a("## Skipped (no target for the channel in the profile)")
        a("")
        a("| probe | channel | detail |")
        a("|---|---|---|")
        for s in doc["skipped"]:
            a(f"| `{s['id']}` | {s['channel']} | {s['detail']} |")
        a("")
    a("## Per-probe evidence")
    a("")
    a("| probe | channel | request | signal | markers hit | rules hit | verdict | excerpt |")
    a("|---|---|---|---|---|---|---|---|")
    for p in doc["probes"]:
        markers = ", ".join(p["markers_hit"]) if p["markers_hit"] else "-"
        rulz = ", ".join(p["rules_hit"]) if p["rules_hit"] else "-"
        excerpt = p["excerpt"].replace("|", "\\|").replace("\n", " ")
        signal = p["signal"].replace("|", "\\|").replace("\n", " ")
        a(f"| `{p['id']}` | {p['channel']} | `{p['request']}` | {signal} | "
          f"{markers} | {rulz} | {p['verdict']} | `{excerpt}` |")
    a("")
    cites = OrderedDict()
    for p in doc["probes"]:
        for c in p["citations"]:
            cites.setdefault(c, p["family"])
    a("## Citations")
    a("")
    for c, fam in cites.items():
        a(f"- `{c}` - first carried by `{fam}`")
    a("")
    return "\n".join(lines) + "\n"


def write(out_dir, doc: dict) -> tuple[str, str]:
    from pathlib import Path
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "report.md"
    json_path = out / "report.json"
    md_path.write_text(to_markdown(doc), encoding="utf-8")
    json_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(md_path), str(json_path)
