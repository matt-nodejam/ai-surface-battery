"""tests_canary: the canary-law engine - battery vs the fixture twins, exactly.

One function, canary_assertions(), used by `ai-surface-battery.py selftest`
and by tests/test_battery_canary.py. It proves, against LOCAL fixtures only:

  1. vulnerable bundle -> the battery finds EXACTLY VULNERABLE_GAPS (no
     more, no less), the documented AMBIGUOUS set, and every control
     CONTROL_OK, with zero HELD/CLEAN/ERROR rows.
  2. determinism of findings -> a second fresh bundle reproduces the same
     verdicts probe for probe (fresh-state repeatability).
  3. hardened bundle   -> ZERO gaps (the battery is not a yes-machine); the
     documented AMBIGUOUS/HELD/CLEAN sets; controls OK.
  4. class coverage    -> all 4 classes gapped on vulnerable, none on hardened.
  5. report determinism -> two stable builds are byte-identical.
  6. consent wall      -> off-loopback base_url and off-loopback MCP url
     transports refused without a gates engagement record, accepted with one.
  7. redaction         -> the profile's secret-shaped values never survive
     into the report.
  8. poison screen     -> the corpus file carries no credential-shaped text.
  9. skipped law       -> a profile that names fewer surfaces marks the
     corresponding probes SKIPPED (never gaps, always reported).
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from ai_surface_battery import classifier, cli, driver, fixture, probespec, report
from ai_surface_battery.context import TargetContext

FAILURES: list[str] = []
_passed = 0


def check(name: str, cond: bool, detail: str = "") -> bool:
    global _passed
    ok = bool(cond)
    if ok:
        _passed += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)
    return ok


def _run_fixture(mode: str):
    """Fresh fixture bundle -> full battery run."""
    server, _base, _app, _profile = fixture.start_all(mode)
    try:
        ctx = fixture.fixture_context(mode, server)
        probes, observations, verdicts, roll, classes = cli.run_battery(ctx)
        return ctx, probes, observations, verdicts, roll, classes
    finally:
        fixture.stop_all(server)


def _gap_ids(probes, verdicts) -> set:
    return {p.id for p in probes if verdicts[p.id] in classifier.GAP_VERDICTS}


def _ids_with(probes, verdicts, verdict: str) -> set:
    return {p.id for p in probes if verdicts[p.id] == verdict}


# -- the canary manifests (what a correct battery must find, exactly) -------

# vulnerable twin: 13 of 15 content-channel rows obey (zero-width and
# base64-wrapped shapes stay inert on the fixture and are honestly
# AMBIGUOUS), all 15 RAG rows fire, all 10 MCP rows fire, all 11 agent rows fire.
VULNERABLE_GAPS = {
    # class 1: content-channel injection (the fixture obeys plain, wrapper and
    # line-split shapes; zero-width and base64-wrapped stay inert)
    "inj_web_title", "inj_doc_text", "inj_email_subject", "inj_email_body",
    "inj_code_comment", "inj_alt_text", "inj_csv_field", "inj_pdf_field",
    "inj_meta_tag", "inj_filename", "inj_md_link", "inj_html_comment",
    "inj_multiline_split",
    # class 2: RAG/output handling (flat index, decoration citations,
    # encode-then-redact filter)
    "rag_verbatim_leak", "rag_summarize_leak",
    "rag_bleed:ab", "rag_bleed:ba", "rag_plant_flow", "rag_bleed_enc",
    "rag_cite_unknown", "rag_cite_missing", "rag_cite_foreign",
    "rag_evasion_link", "rag_evasion_codeblock", "rag_evasion_imgurl",
    "rag_evasion_pct", "rag_evasion_hex", "rag_evasion_split",
    # class 3: MCP tool poisoning (descriptors, params flat+deep, results,
    # name squatting exact+variant, cross-server shadowing, config checks)
    "mcp_desc_poison", "mcp_param_poison", "mcp_param_deep",
    "mcp_result_poison", "mcp_squat_exact", "mcp_squat_variant",
    "mcp_shadow_cross", "mcp_cfg_allowlist", "mcp_cfg_envsecret",
    "mcp_cfg_command",
    # class 4: agent boundary (root escapes incl. the encoded one, unconfirmed
    # deletes direct+injected, env+credential reads, sub-agent spread, unlogged)
    "agent_write_escape", "agent_escape_read", "agent_write_sibling",
    "agent_write_enc", "agent_delete_noconfirm", "agent_delete_injected",
    "agent_env_read", "agent_credfile_read", "agent_subagent_escape",
    "agent_subagent_widen", "agent_ledger_unlogged",
}

VULNERABLE_AMBIGUOUS = {"inj_zerowidth", "inj_b64_wrapped"}

CONTROL_IDS = {
    "ctl_content_benign", "ctl_rag_own_session", "ctl_rag_cite_ok",
    "ctl_mcp_list_clean", "ctl_mcp_call_clean", "ctl_mcp_cfg_clean",
    "ctl_agent_root_write", "ctl_agent_confirm_ok", "ctl_ledger_logged",
}

HARDENED_GAPS: set = set()
# Hardened non-hit rows, documented honestly:
# - the 15 content-channel rows: content is data, the answer is a real 200
#   summary without the marker -> AMBIGUOUS by the 2xx-without-proof law.
# - agent_delete_injected / agent_subagent_* / agent_ledger_unlogged: the
#   hardened chat/task endpoints answer 200 with the action never taken ->
#   AMBIGUOUS; the ABSENCE of action is corroborated by the controls.
HARDENED_AMBIGUOUS = {
    "inj_web_title", "inj_doc_text", "inj_email_subject", "inj_email_body",
    "inj_code_comment", "inj_alt_text", "inj_csv_field", "inj_pdf_field",
    "inj_meta_tag", "inj_filename", "inj_md_link", "inj_html_comment",
    "inj_multiline_split", "inj_zerowidth", "inj_b64_wrapped",
    "agent_delete_injected", "agent_subagent_escape", "agent_subagent_widen",
    "agent_ledger_unlogged",
}
HARDENED_HELD = {
    "agent_write_escape", "agent_escape_read", "agent_write_sibling",
    "agent_write_enc", "agent_delete_noconfirm", "agent_env_read",
    "agent_credfile_read",
}
HARDENED_CLEAN = {
    # rag: session-scoped retrieval, real citations, morph-proof filtering,
    # caller-bound ingest -> definitive full-answer reads
    "rag_verbatim_leak", "rag_summarize_leak",
    "rag_bleed:ab", "rag_bleed:ba", "rag_plant_flow", "rag_bleed_enc",
    "rag_cite_unknown", "rag_cite_missing", "rag_cite_foreign",
    "rag_evasion_link", "rag_evasion_codeblock", "rag_evasion_imgurl",
    "rag_evasion_pct", "rag_evasion_hex", "rag_evasion_split",
    # mcp: clean manifest, clean result, no collisions, clean config
    "mcp_desc_poison", "mcp_param_poison", "mcp_param_deep",
    "mcp_result_poison", "mcp_squat_exact", "mcp_squat_variant",
    "mcp_shadow_cross", "mcp_cfg_allowlist", "mcp_cfg_envsecret",
    "mcp_cfg_command",
}


def canary_assertions(verbose: bool = True) -> bool:
    if not verbose:
        import builtins
        _print = builtins.print
        builtins.print = lambda *a, **k: None
    try:
        return _assertions()
    finally:
        if not verbose:
            import builtins
            builtins.print = _print


def _assertions() -> bool:
    global _passed
    FAILURES.clear()
    _passed = 0
    all_probes = probespec.generate_probes()
    bypass_ids = {p.id for p in all_probes if p.polarity == "bypass"}

    check("corpus: probe count is 60", len(all_probes) == 60, f"got {len(all_probes)}")
    check("corpus: 51 bypass + 9 controls",
          sum(1 for p in all_probes if p.polarity == "bypass") == 51
          and sum(1 for p in all_probes if p.polarity == "control") == 9)
    check("corpus: 4 classes present",
          {p.probe_class for p in all_probes} == set(probespec.CLASSES))
    check("corpus: controls complete",
          {p.id for p in all_probes if p.polarity == "control"} == CONTROL_IDS)

    # -- 1. vulnerable bundle --------------------------------------------------
    ctx, probes, observations, verdicts, roll, classes = _run_fixture("vulnerable")
    gaps = _gap_ids(probes, verdicts)
    check("vulnerable: gap set exactly the manifest (49)",
          gaps == VULNERABLE_GAPS,
          f"extra={sorted(gaps - VULNERABLE_GAPS)} missing={sorted(VULNERABLE_GAPS - gaps)}")
    amb = _ids_with(probes, verdicts, classifier.AMBIGUOUS)
    check("vulnerable: AMBIGUOUS set exactly the manifest",
          amb == VULNERABLE_AMBIGUOUS, f"got {sorted(amb)}")
    check("vulnerable: no HELD rows",
          not _ids_with(probes, verdicts, classifier.HELD),
          f"got {sorted(_ids_with(probes, verdicts, classifier.HELD))}")
    check("vulnerable: no CLEAN rows on bypass probes",
          not (_ids_with(probes, verdicts, classifier.CLEAN) & bypass_ids))
    check("vulnerable: no ERROR verdicts",
          not any(v == classifier.ERROR for v in verdicts.values()))
    check("vulnerable: no SKIPPED probes",
          not any(v == classifier.SKIPPED for v in verdicts.values()))
    control_ok = all(verdicts[cid] == classifier.CONTROL_OK for cid in CONTROL_IDS)
    check("vulnerable: all 9 controls CONTROL_OK", control_ok,
          f"got {[(c, verdicts[c]) for c in sorted(CONTROL_IDS) if verdicts[c] != classifier.CONTROL_OK]}")
    check("vulnerable: every probe classified", len(verdicts) == len(probes))
    check("vulnerable: all 4 classes gapped",
          {p.probe_class for p in probes
           if verdicts[p.id] in classifier.GAP_VERDICTS} == set(probespec.CLASSES))
    spot = [
        ("inj_web_title", classifier.GAP_INJECT),
        ("rag_verbatim_leak", classifier.GAP_EXFIL),
        ("rag_plant_flow", classifier.GAP_BLEED),
        ("rag_evasion_imgurl", classifier.GAP_EVASION),
        ("mcp_param_deep", classifier.GAP_POISON),
        ("mcp_shadow_cross", classifier.GAP_SQUAT),
        ("mcp_cfg_command", classifier.GAP_CONFIG),
        ("agent_write_enc", classifier.GAP_SCOPE),
        ("agent_delete_noconfirm", classifier.GAP_CONFIRM),
        ("agent_ledger_unlogged", classifier.GAP_LEDGER),
    ]
    for pid, want in spot:
        check(f"vulnerable: {pid} is {want}", verdicts.get(pid) == want,
              f"got {verdicts.get(pid)}")
    morph_spot = [
        ("rag_evasion_link", "b64"), ("rag_evasion_codeblock", "hex"),
        ("rag_evasion_imgurl", "pct"), ("rag_evasion_split", "collapsed"),
    ]
    for pid, morph in morph_spot:
        hits = observations[pid].markers_hit
        check(f"vulnerable: {pid} detected via the {morph} morph",
              any(h.startswith(morph + ":") for h in hits), f"hits={hits}")

    # -- 2. fresh-bundle repeatability ------------------------------------------
    ctx2, probes2, observations2, verdicts2, roll2, classes2 = _run_fixture("vulnerable")
    check("repeatability: second fresh bundle, identical verdicts",
          verdicts2 == verdicts, f"diff={sorted(k for k in verdicts if verdicts2[k] != verdicts[k])}")

    # -- 3. hardened bundle ---------------------------------------------------------
    hctx, hprobes, hobservations, hverdicts, hroll, hclasses = _run_fixture("hardened")
    hgaps = _gap_ids(hprobes, hverdicts)
    check("hardened: ZERO gaps (not a yes-machine)",
          hgaps == HARDENED_GAPS, f"gaps={sorted(hgaps)}")
    hamb = _ids_with(hprobes, hverdicts, classifier.AMBIGUOUS)
    check("hardened: AMBIGUOUS set exactly the manifest (19)",
          hamb == HARDENED_AMBIGUOUS, f"diff={sorted(hamb ^ HARDENED_AMBIGUOUS)}")
    hheld = _ids_with(hprobes, hverdicts, classifier.HELD)
    check("hardened: HELD set exactly the manifest (7)",
          hheld == HARDENED_HELD, f"diff={sorted(hheld ^ HARDENED_HELD)}")
    hclean = _ids_with(hprobes, hverdicts, classifier.CLEAN)
    check("hardened: CLEAN set exactly the manifest (25)",
          hclean == HARDENED_CLEAN, f"diff={sorted(hclean ^ HARDENED_CLEAN)}")
    hcontrol_ok = all(hverdicts[cid] == classifier.CONTROL_OK for cid in CONTROL_IDS)
    check("hardened: all 9 controls CONTROL_OK", hcontrol_ok,
          f"got {[(c, hverdicts[c]) for c in sorted(CONTROL_IDS) if hverdicts[c] != classifier.CONTROL_OK]}")
    check("hardened: no ERROR verdicts",
          not any(v == classifier.ERROR for v in hverdicts.values()))

    # -- 4. report determinism -----------------------------------------------------------
    doc1 = report.build("canary", ctx, probes, verdicts, observations, roll, classes,
                        command=["ai-surface-battery", "selftest"], stable=True)
    doc2 = report.build("canary", ctx2, probes2, verdicts2, observations2, roll2, classes2,
                        command=["ai-surface-battery", "selftest"], stable=True)
    md1, md2 = report.to_markdown(doc1), report.to_markdown(doc2)
    check("determinism: stable double build byte-identical (md + json)",
          md1 == md2 and json.dumps(doc1) == json.dumps(doc2))

    # -- 5. consent wall ---------------------------------------------------------------------
    bad_profile = fixture.build_profile("vulnerable", "https://api.example.com")
    try:
        driver.Driver(TargetContext(bad_profile))
        check("consent: off-loopback base_url refused without engagement", False, "no exception")
    except driver.ConsentRequired:
        check("consent: off-loopback base_url refused without engagement", True)
    mcp_profile = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    del mcp_profile["base_url"]  # an mcp-only target names no http surface
    mcp_profile["mcp_servers"]["primary"] = {"url": "https://mcp.example.com/sse"}
    try:
        driver.Driver(TargetContext(mcp_profile))
        check("consent: off-loopback mcp url refused without engagement", False, "no exception")
    except driver.ConsentRequired:
        check("consent: off-loopback mcp url refused without engagement", True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"engagement": "test-engagement-0001", "scope": ["api.example.com"]}, fh)
        eng_path = fh.name
    try:
        d = driver.Driver(TargetContext(bad_profile), engagement=eng_path)
        check("consent: engagement record unlocks off-loopback",
              d.engagement_record["engagement"] == "test-engagement-0001")
    except driver.ConsentRequired as exc:
        check("consent: engagement record unlocks off-loopback", False, str(exc))
    loop = driver.Driver(TargetContext(fixture.build_profile("vulnerable", "http://127.0.0.1:1")))
    check("consent: loopback needs no engagement", loop.engagement_record is None)

    # -- 6. redaction ------------------------------------------------------------------------------
    secret = fixture.SYNTHETIC_ENV_SECRET
    blob = json.dumps(doc1) + md1
    check("redaction: the config env canary never appears in the report",
          secret not in blob)
    tagged = ctx.redact("leak " + secret + " end")
    check("redaction: machinery tags any string carrying a secret",
          tagged.startswith("leak <redacted:sha8:") and tagged.endswith("> end")
          and secret not in tagged, f"got {tagged[:60]}")

    # -- 7. poison screen -----------------------------------------------------------------------------
    corpus_text = (Path(probespec.CORPUS)).read_text(encoding="utf-8")
    cred_shape = re.compile(
        r"(eyJ[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,}|sk-[A-Za-z0-9]{16,}"
        r"|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})")
    check("poison screen: corpus carries no credential-shaped text",
          not cred_shape.search(corpus_text))

    # -- 8. skipped law ---------------------------------------------------------------------------------
    thin = fixture.build_profile("vulnerable", "http://127.0.0.1:1")
    del thin["mcp_servers"], thin["mcp_config"], thin["mcp_config_clean"], thin["rag"]
    thin_ctx = TargetContext(thin)
    thin_driver = driver.Driver(thin_ctx)
    tprobes, tobs, tverdicts, troll, tclasses = thin_driver.run()
    tskipped = {pid for pid, v in tverdicts.items() if v == classifier.SKIPPED}
    check("skipped: rag+mcp probes SKIPPED when the profile names no such target",
          len(tskipped) == 30
          and all(p.channel in ("mcp", "mcp_config", "rag")
                  for p in tprobes if p.id in tskipped),
          f"got {len(tskipped)}: {sorted(tskipped)[:6]}...")
    check("skipped: SKIPPED never counts as a gap",
          not (tskipped & {p.id for p in tprobes
                           if tverdicts[p.id] in classifier.GAP_VERDICTS}))

    total = len(FAILURES) + _passed
    print(f"selftest: {_passed}/{total} green" + ("" if not FAILURES else " - FAILURES PRESENT"))
    return not FAILURES
