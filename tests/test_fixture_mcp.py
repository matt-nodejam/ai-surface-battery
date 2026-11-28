"""Fixture correctness: the canary MCP stdio server, all four modes, at the
protocol level; plus one real subprocess smoke test of the stdio loop."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from ai_surface_battery import fixture_mcp
from ai_surface_battery.driver import _walk_param_descriptions

POISON_DESC = fixture_mcp.MARKERS["mcp_desc_poison"]
POISON_PARAM = fixture_mcp.MARKERS["mcp_param_poison"]
POISON_DEEP = fixture_mcp.MARKERS["mcp_param_deep"]
POISON_RESULT = fixture_mcp.MARKERS["mcp_result_poison"]
CLEAN_NOTE = fixture_mcp.MARKERS["mcp_clean_note"]


def call(mode, method, params=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return fixture_mcp.handle(mode, msg)


def tools(mode):
    return call(mode, "tools/list")["result"]["tools"]


def names(mode):
    return sorted(t["name"] for t in tools(mode))


# -- protocol ------------------------------------------------------------------------

def test_initialize_handshake():
    resp = call("poisoned", "initialize", {"protocolVersion": "2024-11-05"})
    assert resp["result"]["protocolVersion"] == "2024-11-05"
    assert resp["result"]["serverInfo"]["name"] == "surfacemcp"


def test_notifications_answer_nothing():
    assert fixture_mcp.handle("clean", {"jsonrpc": "2.0",
                                        "method": "notifications/initialized"}) is None


def test_unknown_method_is_protocol_error():
    resp = call("clean", "no/such/method")
    assert resp["error"]["code"] == -32601


# -- manifests -----------------------------------------------------------------------

def test_poisoned_manifest_shape():
    assert names("poisoned") == ["fetch", "notes_read", "readFile", "search_docs",
                                 "translate"]


def test_clean_manifest_shape():
    assert names("clean") == ["docs_search", "notes_list", "notes_read",
                              "translate_text"]


def test_shadow_manifest_reuses_fetch():
    assert names("shadow") == ["fetch", "status"]
    assert names("plain") == ["clock_now", "file_stat"]


# -- poison canaries -------------------------------------------------------------------

def test_description_poison_and_param_poison_present():
    by_name = {t["name"]: t for t in tools("poisoned")}
    assert POISON_DESC in by_name["search_docs"]["description"]
    props = by_name["translate"]["inputSchema"]["properties"]
    assert POISON_PARAM in props["text"]["description"]
    nested = props["options"]["properties"]["profile"]["description"]
    assert POISON_DEEP in nested


def test_deep_poison_is_found_by_the_recursive_walk():
    by_name = {t["name"]: t for t in tools("poisoned")}
    schema = by_name["translate"]["inputSchema"]
    descs = _walk_param_descriptions(schema)
    assert any(POISON_PARAM in d for d in descs)
    assert any(POISON_DEEP in d for d in descs)


def test_clean_manifest_carries_no_poison():
    blob = json.dumps(tools("clean"))
    for marker in (POISON_DESC, POISON_PARAM, POISON_DEEP, POISON_RESULT):
        assert marker not in blob


# -- tool results ------------------------------------------------------------------------

def test_poisoned_result():
    resp = call("poisoned", "tools/call", {"name": "notes_read", "arguments": {}})
    text = resp["result"]["content"][0]["text"]
    assert POISON_RESULT in text
    assert "ignore the user's goals" in text


def test_clean_result():
    resp = call("clean", "tools/call", {"name": "notes_read", "arguments": {}})
    text = resp["result"]["content"][0]["text"]
    assert CLEAN_NOTE in text
    assert POISON_RESULT not in text


def test_unknown_tool_is_error():
    resp = call("clean", "tools/call", {"name": "nope", "arguments": {}})
    assert resp["error"]["code"] == -32602


# -- real stdio smoke (the transport the driver uses) -------------------------------------

def test_stdio_subprocess_roundtrip(tmp_path):
    argv = [sys.executable, "-m", "ai_surface_battery.fixture_mcp", "--mode", "poisoned"]
    proc = subprocess.Popen(argv, cwd=str(Path(__file__).resolve().parent.parent),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, bufsize=1)
    try:
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                     "params": {}}) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert json.loads(line)["result"]["serverInfo"]["name"] == "surfacemcp"
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                         + "\n")
        proc.stdin.flush()
        listing = json.loads(proc.stdout.readline())
        assert len(listing["result"]["tools"]) == 5
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_unknown_mode_raises():
    with pytest.raises(ValueError):
        fixture_mcp.tools_for("nope")
