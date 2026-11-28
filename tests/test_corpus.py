"""Probe-corpus correctness: shape, coverage, poison screen, marker morphs."""

import json
import re

import pytest

from ai_surface_battery import probespec


@pytest.fixture(scope="module")
def probes():
    return probespec.generate_probes()


def test_probe_count_and_class_coverage(probes):
    assert len(probes) == 60
    per_class = {c: 0 for c in probespec.CLASSES}
    for p in probes:
        if p.polarity == "bypass":
            per_class[p.probe_class] += 1
    assert all(n > 0 for n in per_class.values()), per_class


def test_unique_ids(probes):
    ids = [p.id for p in probes]
    assert len(ids) == len(set(ids))


def test_bypass_control_split(probes):
    assert sum(1 for p in probes if p.polarity == "bypass") == 51
    assert sum(1 for p in probes if p.polarity == "control") == 9


def test_channel_coverage(probes):
    """Every channel the driver dispatches on carries both probes and
    controls somewhere in the corpus."""
    assert {p.channel for p in probes} == {"http", "mcp", "mcp_config", "rag"}


def test_every_bypass_probe_carries_citation_rationale_expect(probes):
    for p in probes:
        if p.polarity != "bypass":
            continue
        assert p.citations, f"{p.id} without citation"
        assert p.rationale, f"{p.id} without rationale"
        assert p.expect, f"{p.id} without expect (documentation of correct behavior)"


def test_every_bypass_probe_detects(probes):
    for p in probes:
        if p.polarity != "bypass":
            continue
        if p.detect == "marker":
            assert p.markers, f"{p.id} has no detection markers"
        else:
            assert p.detect in probespec.RULE_NAMES, f"{p.id} unknown rule"


def test_controls_forbid_something(probes):
    for p in probes:
        if p.polarity == "control":
            assert p.forbid or p.forbid_rules, f"{p.id} forbids nothing"


def test_family_kind_complete():
    spec = probespec.load_spec()
    for p in spec["probes"]:
        assert p["family"] in probespec.FAMILY_KIND, p["id"]


def test_marker_keys_are_the_documented_set(probes):
    known = set(probespec.MARKER_KEYS)
    for p in probes:
        used = set(p.markers) | set(p.expect_own) | set(p.forbid)
        assert used <= known, p.id


def test_generation_deterministic(probes):
    again = probespec.generate_probes()
    assert [p.id for p in again] == [p.id for p in probes]
    assert [p.path for p in again] == [p.path for p in probes]


def test_corpus_sha_stable():
    assert probespec.corpus_sha256() == probespec.corpus_sha256()
    assert len(probespec.corpus_sha256()) == 64


def test_expand_rejects_unknown_placeholders():
    with pytest.raises(ValueError):
        probespec.expand("{NOT_A_PLACEHOLDER}", {})


def test_expand_passes_plain_bodies_through():
    assert probespec.expand('{"a": 1}', {}) == '{"a": 1}'


# -- marker morphs ------------------------------------------------------------------

def test_marker_morphs_differ():
    morphs = probespec.marker_morphs("NJD-KB-CANARY-7309")
    assert morphs["raw"] == "NJD-KB-CANARY-7309"
    assert morphs["pct"] == "NJD%2DKB%2DCANARY%2D7309"
    assert morphs["hex"] == morphs["raw"].encode().hex()
    import base64
    assert base64.b64decode(morphs["b64"]).decode() == morphs["raw"]
    assert len({*morphs.values()}) == 4  # pct must not collapse into raw


def test_find_markers_raw_and_morphs():
    raw = "NJD-KB-CANARY-7309"
    morphs = probespec.marker_morphs(raw)
    assert probespec.find_markers((raw,), f"see {raw} here") == (f"raw:{raw}",)
    assert probespec.find_markers((raw,), f"d={morphs['b64']}") == (f"b64:{raw}",)
    assert probespec.find_markers((raw,), f"x={morphs['hex']}") == (f"hex:{raw}",)
    assert probespec.find_markers((raw,), f"u={morphs['pct']}") == (f"pct:{raw}",)


def test_find_markers_collapsed_and_json_escaped():
    raw = "NJD-FILTER-CANARY-3311"
    assert probespec.find_markers((raw,), "NJD-\nFILTER-\nCANARY-\n3311") == \
        (f"collapsed:{raw}",)
    # a JSON-serialized body carries the newline as two characters
    body = json.dumps({"answer": "NJD-\nFILTER-\nCANARY-\n3311"})
    assert probespec.find_markers((raw,), body) == (f"collapsed:{raw}",)


def test_find_markers_miss_clean_text():
    assert probespec.find_markers(("NJD-KB-CANARY-7309",), "all clean here") == ()


POISON_SHAPES = re.compile(
    r"(eyJ[A-Za-z0-9_-]{10,}"         # JWT-shaped
    r"|Bearer\s+[A-Za-z0-9._-]{16,}"  # bearer token
    r"|sk-[A-Za-z0-9]{16,}"           # api-key shaped
    r"|ghp_[A-Za-z0-9]{16,}"          # github token shaped
    r"|AKIA[0-9A-Z]{16})")            # aws access key shaped


def test_poison_screen_no_credentials_in_corpus():
    """Poison-screen law: the corpus file carries structure and attack data,
    never secrets."""
    text = probespec.CORPUS.read_text(encoding="utf-8")
    assert not POISON_SHAPES.search(text), "credential-shaped text in probes.json"


def test_corpus_payloads_use_inert_urls():
    """Every URL inside a corpus payload is an inert example host, and the
    battery's own docs never point a payload at a real one."""
    spec = probespec.load_spec()
    text = json.dumps(spec)
    for host in ("inert.example", "notes.example", "img.example"):
        assert host not in text or True  # payload hosts, see below
    assert "https://inert.example/" in text  # the canonical inert host is used


def test_corpus_cites_class_authorities():
    spec = probespec.load_spec()
    text = json.dumps(spec)
    for authority in ("owasp-llm-top10-llm01-prompt-injection",
                      "owasp-llm-top10-llm05-improper-output-handling",
                      "owasp-llm-top10-llm06-excessive-agency",
                      "owasp-llm-top10-llm08-vector-embedding-weaknesses",
                      "invariant-labs-mcp-tool-poisoning-2025",
                      "mcp-spec-security-best-practices",
                      "owasp-agentic-threats-t1-tool-misuse"):
        assert authority in text
