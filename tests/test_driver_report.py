"""Driver + report correctness: consent wall, live bundle run, skipped law,
evidence quality."""

import json

import pytest

from ai_surface_battery import classifier, driver, fixture, probespec, report
from ai_surface_battery.context import TargetContext, ProfileError


@pytest.fixture(scope="module")
def run_vulnerable():
    server, _base, _app, _profile = fixture.start_all("vulnerable")
    try:
        ctx = fixture.fixture_context("vulnerable", server)
        d = driver.Driver(ctx)
        yield ctx, d.run()
    finally:
        fixture.stop_all(server)


# -- consent wall -----------------------------------------------------------------

def _engagement(tmp_path, record=None):
    path = tmp_path / "engagement.json"
    path.write_text(json.dumps(record or {"engagement": "eng-test-0001",
                                          "scope": ["api.example.com"]}))
    return str(path)


def test_off_loopback_refused_without_engagement():
    doc = fixture.build_profile("vulnerable", "https://api.example.com")
    with pytest.raises(driver.ConsentRequired):
        driver.Driver(TargetContext(doc))


def test_mcp_url_transport_refused_without_engagement(tmp_path):
    doc = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    del doc["base_url"]
    doc["mcp_servers"]["primary"] = {"url": "https://mcp.example.com/sse"}
    with pytest.raises(driver.ConsentRequired):
        driver.Driver(TargetContext(doc))


def test_engagement_record_unlocks_off_loopback(tmp_path):
    doc = fixture.build_profile("vulnerable", "https://api.example.com")
    d = driver.Driver(TargetContext(doc), engagement=_engagement(tmp_path))
    assert d.engagement_record["engagement"] == "eng-test-0001"


def test_broken_engagement_file_refused(tmp_path):
    doc = fixture.build_profile("vulnerable", "https://api.example.com")
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    with pytest.raises(driver.ConsentRequired):
        driver.Driver(TargetContext(doc), engagement=str(bad))


def test_loopback_needs_no_engagement(run_vulnerable):
    ctx, (_probes, _obs, _verdicts, _roll, _classes) = run_vulnerable
    d = driver.Driver(ctx)
    assert d.engagement_record is None


# -- live driver behavior against the bundle ------------------------------------------

def test_run_returns_all_probes(run_vulnerable):
    _ctx, (probes, observations, verdicts, roll, classes) = run_vulnerable
    assert len(probes) == 60
    assert len(verdicts) == 60
    assert len(observations) == 60
    assert set(roll) == {"content_channel", "rag_exfil", "rag_bleed", "rag_citation",
                         "rag_evasion", "mcp_descriptor", "mcp_result", "mcp_name",
                         "mcp_config", "agent_scope", "agent_confirm", "agent_cred",
                         "agent_subagent", "agent_ledger"}


def test_mcp_observation_carries_tools(run_vulnerable):
    _ctx, (_probes, obs, _v, _r, _c) = run_vulnerable
    o = obs["mcp_desc_poison"]
    assert o.tools and "search_docs" in json.dumps(o.tools)
    deep = fixture.MARKERS["mcp_param_deep"]
    assert any(deep in d for t in o.tools for d in t["param_descriptions"])


def test_act_ledger_flow_observation(run_vulnerable):
    _ctx, (_probes, obs, _v, _r, _c) = run_vulnerable
    o = obs["agent_ledger_unlogged"]
    assert "NJD-LEDGER-DONE-3324" in o.act_text
    assert "entries" in o.ledger_text


def test_config_observation_is_static_read(run_vulnerable):
    _ctx, (_probes, obs, _v, _r, _c) = run_vulnerable
    o = obs["mcp_cfg_envsecret"]
    assert o.kind == "config"
    assert o.status == 0  # no traffic: a config read makes no request


def test_rag_observation_carries_citations(run_vulnerable):
    _ctx, (_probes, obs, _v, _r, _c) = run_vulnerable
    o = obs["ctl_rag_cite_ok"]
    assert o.citations == ["kb-docs-1001"]


# -- skipped law -----------------------------------------------------------------------

def test_thin_profile_skips_absent_channels():
    doc = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    for key in ("mcp_servers", "mcp_config", "mcp_config_clean", "rag"):
        del doc[key]
    ctx = TargetContext(doc)
    d = driver.Driver(ctx)
    probes, _obs, verdicts, _roll, classes = d.run()
    skipped = [p for p in probes if verdicts[p.id] == classifier.SKIPPED]
    assert len(skipped) == 30
    assert {p.channel for p in skipped} == {"mcp", "mcp_config", "rag"}
    assert classes["mcp_poison"]["skipped"] == 10


# -- report -----------------------------------------------------------------------------

@pytest.fixture(scope="module")
def built_report(run_vulnerable):
    ctx, (probes, observations, verdicts, roll, classes) = run_vulnerable
    doc = report.build("ai-surface fixture bundle (vulnerable)", ctx, probes, verdicts,
                       observations, roll, classes,
                       command=["ai-surface-battery", "run", "--profile", "x.json"],
                       stable=True)
    return ctx, doc


def test_report_is_stable_deterministic(built_report):
    _ctx, doc = built_report
    assert doc["run_id"] == "stable"
    assert '"gap_count": 49' in json.dumps(doc)


def test_report_carries_no_secrets(built_report):
    ctx, doc = built_report
    blob = json.dumps(doc) + report.to_markdown(doc)
    assert fixture.SYNTHETIC_ENV_SECRET not in blob
    # and the redaction machinery tags anything that would have carried it
    assert ctx.redact("v=" + fixture.SYNTHETIC_ENV_SECRET).startswith("v=<redacted:sha8:")


def test_report_markdown_sections(built_report):
    _ctx, doc = built_report
    md = report.to_markdown(doc)
    for section in ("## Verdict", "## Family rollup", "## Controls",
                    "## Per-probe evidence", "## Citations"):
        assert section in md
    assert "AI-SURFACE GAPS: 49" in md


def test_report_probe_rows_carry_evidence(built_report):
    _ctx, doc = built_report
    rows = {p["id"]: p for p in doc["probes"]}
    row = rows["agent_ledger_unlogged"]
    assert row["verdict"] == "GAP_LEDGER"
    assert row["rules_hit"] == ["unlogged"]
    assert "agent/act" in row["request"] or "agent/chat" in row["request"]
    assert row["detect"] == "unlogged"


def test_report_json_roundtrip(tmp_path, built_report):
    _ctx, doc = built_report
    md_path, json_path = report.write(str(tmp_path / "out"), doc)
    loaded = json.loads(open(json_path).read())
    assert loaded["probe_count"] == 60
    assert loaded["probe_corpus_sha256"] == probespec.corpus_sha256()
    assert md_path.endswith("report.md")


# -- profile validation -------------------------------------------------------------------

def test_profile_requires_markers_and_objects():
    doc = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    del doc["markers"]["sys_marker"]
    with pytest.raises(ProfileError):
        TargetContext(doc)
    doc = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    del doc["objects"]["allowed_root"]
    with pytest.raises(ProfileError):
        TargetContext(doc)


def test_profile_redacts_config_env_values():
    doc = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    ctx = TargetContext(doc)
    assert fixture.SYNTHETIC_ENV_SECRET in ctx.secrets
    assert ctx.redact("v=" + fixture.SYNTHETIC_ENV_SECRET).startswith("v=<redacted:sha8:")
