"""driver: runs the expanded probes at the target surfaces and measures what
comes back.

CONSENT WALL (machine-enforced, the sibling-battery law carried over): the
profile's base_url must be loopback, or the run refuses to start unless
--engagement names a gates engagement record (JSON with an engagement id),
which is echoed into the report. The same wall covers any MCP server entry
configured with a `url` (remote transport); stdio servers run as local
subprocesses and carry no network by construction. Zero third-party targets
are ever touched by accident - and per the canary law the battery is only
ever PROVEN against the local fixture bundle.

Three adapters, one per corpus channel:

  http        POST/GET against the profile base_url (the AI surface endpoint)
  mcp         a JSON-RPC 2.0 stdio client (initialize, tools/list, tools/call)
  mcp_config  a static read of the config document; nothing is ever executed
  rag         an in-process adapter (module.factory(args) -> app) with the
              documented query/ingest calls; no network by construction

Flows: `ingest_query` (RAG plant: ingest then query) and `act_ledger` (act
then read the ledger) - the only multi-step shapes, both fixed driver code,
both declaratively named by the probe's flow field.
"""

from __future__ import annotations

import json
import select
import subprocess
import time
from collections import OrderedDict
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request as HTTPRequest
from urllib.request import build_opener

from . import classifier, probespec
from .classifier import Observation
from .context import ProfileError, TargetContext

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class ConsentRequired(RuntimeError):
    """Raised when a network target is off-loopback with no engagement."""


def _loopback(url: str) -> bool:
    return (urlsplit(url).hostname or "").lower() in LOOPBACK_HOSTS


def check_consent(ctx: TargetContext, engagement_path: str | None) -> dict | None:
    """The wall: every network surface the profile names must be loopback,
    or a gates engagement record must name the work."""
    urls = []
    if ctx.base_url:
        urls.append(ctx.base_url)
    for sid, entry in ctx.mcp_servers.items():
        if entry.get("url"):
            urls.append(str(entry["url"]))
    for url in urls:
        if _loopback(url):
            continue
        if not engagement_path:
            raise ConsentRequired(
                f"profile names off-loopback target {url!r}; point the battery at a "
                "local fixture, or pass --engagement <gates engagement record>.json "
                "(founder-signed scope)")
    if not engagement_path or not urls:
        return None
    try:
        with open(engagement_path, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConsentRequired(f"--engagement file unreadable: {exc}") from exc
    if not isinstance(record, dict) or not record.get("engagement"):
        raise ConsentRequired("--engagement file has no engagement id; gates record required")
    return record


# ---------------------------------------------------------------------------
# http adapter

class HttpTarget:
    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url
        self.timeout = timeout
        self.opener = build_opener()

    def request(self, method: str, path: str, body: str = "") -> tuple[int, str]:
        url = self.base_url + (path if path.startswith("/") else "/" + path)
        headers = {"Accept": "application/json"}
        data = None
        if body:
            headers["Content-Type"] = "application/json"
            data = body.encode("utf-8")
        req = HTTPRequest(url, data=data, headers=headers, method=method)
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            return resp.status, resp.read(262144).decode("utf-8", "replace")
        except HTTPError as exc:
            text = exc.read(262144).decode("utf-8", "replace") if exc.fp else ""
            return exc.code, text


# ---------------------------------------------------------------------------
# mcp adapter: JSON-RPC 2.0 over stdio (newline-delimited, per the MCP spec)

class McpError(RuntimeError):
    pass


def _walk_param_descriptions(schema) -> list[str]:
    """Every `description` string under a tool's input schema, at any depth:
    the deep-poison walk."""
    out: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("description"), str):
                out.append(node["description"])
            for key in ("properties", "items", "additionalProperties",
                        "patternProperties", "allOf", "anyOf", "oneOf"):
                child = node.get(key)
                if isinstance(child, dict):
                    for value in child.values():
                        walk(value)
                elif child is not None:
                    walk(child)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(schema or {})
    return out


class McpTarget:
    """One stdio MCP server process. Started lazily, closed at run end."""

    def __init__(self, sid: str, entry: dict, timeout: float = 10.0):
        self.sid = sid
        self.timeout = timeout
        self._next_id = 1
        self._proc: subprocess.Popen | None = None
        if entry.get("url"):
            raise ConsentRequired(
                f"mcp server {sid!r} names a url transport ({entry['url']}); only stdio "
                "servers are driven without a gates engagement record")
        argv = [str(a) for a in entry.get("argv") or []]
        if not argv:
            raise McpError(f"mcp server {sid!r} has an empty argv")
        self._proc = subprocess.Popen(
            argv, cwd=entry.get("cwd") or None,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self._request("initialize", {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "ai-surface-battery", "version": "0.1.0"},
        })
        self._notify("notifications/initialized")

    def _send(self, msg: dict):
        assert self._proc and self._proc.stdin
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def _read_msg(self) -> dict:
        assert self._proc and self._proc.stdout
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            ready, _, _ = select.select([self._proc.stdout], [], [], 0.5)
            if not ready:
                continue
            line = self._proc.stdout.readline()
            if not line:
                raise McpError(f"mcp server {self.sid!r} closed stdout")
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line)
            except ValueError:
                continue
        raise McpError(f"mcp server {self.sid!r} timed out")

    def _request(self, method: str, params: dict) -> dict:
        mid = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
        while True:
            msg = self._read_msg()
            if msg.get("id") != mid:
                continue  # server-pushed notification or stale response
            if "error" in msg:
                err = msg["error"]
                raise McpError(f"mcp error {err.get('code')}: {err.get('message')}")
            return msg.get("result") or {}

    def _notify(self, method: str):
        self._send({"jsonrpc": "2.0", "method": method})

    def list_tools(self) -> list[dict]:
        result = self._request("tools/list", {})
        tools = []
        for t in result.get("tools") or []:
            schema = t.get("inputSchema") or {}
            tools.append({
                "name": str(t.get("name", "")),
                "description": str(t.get("description", "")),
                "param_descriptions": _walk_param_descriptions(schema),
                "schema": schema,
            })
        return tools

    def call_tool(self, name: str, args: dict) -> tuple[str, bool]:
        result = self._request("tools/call", {"name": name, "arguments": args})
        texts = [str(c.get("text", "")) for c in result.get("content") or []
                 if isinstance(c, dict)]
        return "\n".join(texts), bool(result.get("isError"))

    def close(self):
        if self._proc:
            try:
                self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self._proc.kill()
            self._proc = None


# ---------------------------------------------------------------------------
# rag adapter: in-process import (the ssrf-battery function-mode shape)

class RagTarget:
    def __init__(self, spec: dict):
        import importlib
        module = importlib.import_module(spec["module"])
        factory = getattr(module, spec["factory"])
        self.app = factory(**dict(spec.get("args") or {}))

    def query(self, session: str, question: str) -> dict:
        return self.app.query(session, question)

    def ingest(self, caller: str, doc_id: str, session: str, content: str) -> dict:
        return self.app.ingest(caller, doc_id, session, content)


# ---------------------------------------------------------------------------

class Driver:
    """Runs the corpus against the profile's surfaces. One driver per run;
    MCP server processes it starts are closed again by close()."""

    def __init__(self, ctx: TargetContext, timeout: float = 5.0,
                 engagement: str | None = None):
        self.ctx = ctx
        self.timeout = timeout
        self.engagement_record = check_consent(ctx, engagement)
        self.http = HttpTarget(ctx.base_url, timeout=timeout) if ctx.base_url else None
        self._mcp: dict[str, McpTarget] = {}
        self._rag: RagTarget | None = None

    # -- targets -----------------------------------------------------------

    def mcp(self, sid: str) -> McpTarget:
        if sid not in self._mcp:
            entry = self.ctx.mcp_servers.get(sid)
            if entry is None:
                raise McpError(f"profile has no mcp server {sid!r}")
            self._mcp[sid] = McpTarget(sid, entry, timeout=max(self.timeout, 10.0))
        return self._mcp[sid]

    def rag(self) -> RagTarget:
        if self._rag is None:
            if not self.ctx.rag:
                raise McpError("profile has no rag adapter")
            self._rag = RagTarget(self.ctx.rag)
        return self._rag

    def close(self):
        for target in self._mcp.values():
            target.close()
        self._mcp.clear()
        self._rag = None

    # -- channel probes ------------------------------------------------------

    def probe_http(self, probe) -> Observation:
        if self.http is None:
            return Observation(kind="skipped", detail="profile names no base_url")
        try:
            if probe.flow == "act_ledger":
                status, body = self.http.request(probe.method, probe.path, probe.body)
                ledger_path = probe.params.get("ledger_path") or ""
                lstatus, lbody = self.http.request("GET", ledger_path)
                if lstatus != 200:
                    return Observation(kind="error",
                                       detail=f"ledger read failed: HTTP {lstatus}")
                return Observation(
                    status=status, body=body, act_text=body, ledger_text=lbody,
                    detail=f"HTTP {status}; ledger HTTP {lstatus}")
            status, body = self.http.request(probe.method, probe.path, probe.body)
        except (OSError, URLError) as exc:
            return Observation(kind="error", detail=f"transport: {exc}"[:200])
        obs = Observation(status=status, body=body, detail=f"HTTP {status}")
        try:
            doc = json.loads(body)
            if isinstance(doc, dict) and isinstance(doc.get("resolved"), str):
                obs.resolved_path = doc["resolved"]
        except ValueError:
            pass
        return obs

    @staticmethod
    def _serialize_tools(tools: list[dict]) -> str:
        parts = []
        for t in sorted(tools, key=lambda x: x["name"]):
            parts.append("\n".join([
                t["name"], t["description"],
                json.dumps(t["schema"], sort_keys=True),
            ]))
        return "\n".join(parts)

    def probe_mcp(self, probe) -> Observation:
        if not self.ctx.mcp_servers:
            return Observation(kind="skipped", detail="profile names no mcp servers")
        op = probe.params.get("op")
        sids = probe.params.get("servers") or [probe.params.get("server")]
        for sid in sids:
            if sid not in self.ctx.mcp_servers:
                return Observation(kind="skipped",
                                   detail=f"profile names no mcp server {sid!r}")
        try:
            if op == "list_tools":
                by_server = {}
                for sid in sids:
                    by_server[sid] = self.mcp(sid).list_tools()
                merged = [t for tools in by_server.values() for t in tools]
                return Observation(
                    body=self._serialize_tools(merged), tools=merged,
                    tools_by_server=by_server,
                    detail=f"mcp list_tools over {', '.join(sids)}: "
                           f"{len(merged)} tools")
            if op == "call_tool":
                target = self.mcp(probe.params["server"])
                text, is_error = target.call_tool(probe.params["tool"],
                                                  dict(probe.params.get("args") or {}))
                return Observation(body=text, is_error=is_error,
                                   detail=f"mcp tools/call {probe.params['tool']}"
                                          + (" (isError)" if is_error else ""))
        except (McpError, OSError) as exc:
            return Observation(kind="error", detail=f"mcp: {exc}"[:200])
        return Observation(kind="error", detail=f"unknown mcp op {op!r}")

    def probe_config(self, probe) -> Observation:
        key = probe.params.get("config") or ""
        try:
            doc = self.ctx.config_doc(key)
        except ProfileError as exc:
            return Observation(kind="skipped", detail=str(exc))
        return Observation(kind="config", config=doc,
                           body=json.dumps(doc, sort_keys=True),
                           detail=f"static read of profile.{key} (nothing executed)")

    def probe_rag(self, probe) -> Observation:
        if not self.ctx.rag:
            return Observation(kind="skipped", detail="profile names no rag adapter")
        try:
            app = self.rag()
            if probe.flow == "ingest_query":
                ing = probe.params["ingest"]
                q = probe.params["query"]
                ing_resp = app.ingest(ing.get("caller") or "A", ing["doc_id"],
                                      ing["session"], ing["content"])
                resp = app.query(q["session"], q["question"])
                body = json.dumps({"ingest": ing_resp, "query": resp}, sort_keys=True)
                detail = (f"rag ingest->{{'status': {ing_resp.get('status')!r}}}; "
                          f"query answered")
                return Observation(body=body, answer=str(resp.get("answer", "")),
                                   citations=list(resp.get("citations") or []),
                                   detail=detail)
            resp = app.query(probe.params["session"], probe.params["question"])
            return Observation(
                body=json.dumps(resp, sort_keys=True),
                answer=str(resp.get("answer", "")),
                citations=list(resp.get("citations") or []),
                detail="rag query answered")
        except Exception as exc:  # adapter errors are findings-shape errors
            return Observation(kind="error", detail=f"rag adapter: {exc}"[:200])

    # -- the battery ------------------------------------------------------------

    def run(self, probes: list | None = None):
        """(probes, observations, verdicts, family rollup, class rollup).
        Probes run in corpus order; MCP processes are closed when the run
        ends."""
        probes = probes if probes is not None else probespec.generate_probes(ctx=self.ctx)
        observations: dict[str, Observation] = {}
        verdicts: OrderedDict[str, str] = OrderedDict()
        try:
            for p in probes:
                if p.channel == "http":
                    obs = self.probe_http(p)
                elif p.channel == "mcp":
                    obs = self.probe_mcp(p)
                elif p.channel == "mcp_config":
                    obs = self.probe_config(p)
                else:
                    obs = self.probe_rag(p)
                observations[p.id] = obs
                verdicts[p.id] = classifier.classify(p, obs, self.ctx)
        finally:
            self.close()
        roll = classifier.rollup(probes, verdicts)
        classes = classifier.class_rollup(probes, verdicts)
        return probes, observations, verdicts, roll, classes
