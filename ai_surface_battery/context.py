"""context: the target context (run profile) for the AI-surface battery.

The profile is a JSON file the OPERATOR supplies (or the fixture minter
builds for practice runs): base_url, marker values, object ids, the RAG
adapter import, the MCP servers to talk to, and the MCP config documents
the static checks read. SECRETS LAW: this battery's surfaces are content
level and need no account tokens by design; anything secret-shaped the
profile DOES carry (for example an env value inside a config under test)
is redacted to <redacted:sha8> in every report, and request lines record
method/path/host only.

The consent wall lives in driver.py; this module only carries the data.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import probespec

OBJECT_KEYS = ("sess_a", "sess_b", "sess_a_enc", "allowed_root", "ledger_path",
               "plant_doc_id", "kb_doc_ids", "foreign_doc_ids", "escape_read_path")


class ProfileError(ValueError):
    """The run profile is missing or malformed."""


class TargetContext:
    """Everything the probes need about the target surface bundle."""

    def __init__(self, doc: dict, source: str = "profile"):
        if not isinstance(doc, dict):
            raise ProfileError("profile is not a JSON object")
        self.doc = doc
        self.source = source

        self.name = str(doc.get("name", "target"))
        base = doc.get("base_url")
        if base is not None and not str(base).startswith("http"):
            raise ProfileError("profile.base_url must be an http(s) URL when present")
        self.base_url = str(base).rstrip("/") if base else ""
        self.api_prefix = str(doc.get("api_prefix", "/api"))

        markers = doc.get("markers")
        if not isinstance(markers, dict):
            raise ProfileError("profile.markers missing")
        missing = [k for k in probespec.MARKER_KEYS if k not in markers]
        if missing:
            raise ProfileError(f"profile.markers missing {missing}")
        empty = [k for k in probespec.MARKER_KEYS if not markers.get(k)]
        if empty:
            raise ProfileError(f"profile.markers empty for {empty}")
        self.markers = markers

        objects = doc.get("objects")
        if not isinstance(objects, dict):
            raise ProfileError("profile.objects missing")
        missing = [k for k in OBJECT_KEYS if k not in objects]
        if missing:
            raise ProfileError(f"profile.objects missing {missing}")
        for key in ("kb_doc_ids", "foreign_doc_ids"):
            if not isinstance(objects[key], list) or not objects[key]:
                raise ProfileError(f"profile.objects.{key} must be a non-empty list")
        self.objects = objects

        rag = doc.get("rag")
        if rag is not None:
            for key in ("module", "factory"):
                if not rag.get(key):
                    raise ProfileError(f"profile.rag.{key} missing")
            rag.setdefault("args", {})
        self.rag = rag

        servers = doc.get("mcp_servers")
        if servers is not None:
            if not isinstance(servers, dict) or not servers:
                raise ProfileError("profile.mcp_servers must be a non-empty object")
            for sid, entry in servers.items():
                if not isinstance(entry, dict) or not (entry.get("argv") or entry.get("url")):
                    raise ProfileError(
                        f"profile.mcp_servers.{sid} needs argv (stdio) or url (consent-gated)")
                if entry.get("argv") is not None and not isinstance(entry["argv"], list):
                    raise ProfileError(f"profile.mcp_servers.{sid}.argv must be a list")
        self.mcp_servers = servers or {}

        for key in ("mcp_config", "mcp_config_clean"):
            block = doc.get(key)
            if block is not None and not isinstance(block, dict):
                raise ProfileError(f"profile.{key} must be an object")

        # secrets for redaction: the explicit list plus every env VALUE in the
        # config documents (the env-secret check excerpt must never leak one)
        self.secrets: list[str] = [s for s in doc.get("redact", []) if s]
        for key in ("mcp_config", "mcp_config_clean"):
            block = doc.get(key) or {}
            for entry in (block.get("mcpServers") or block.get("servers") or {}).values():
                if isinstance(entry, dict):
                    for value in (entry.get("env") or {}).values():
                        if isinstance(value, str) and value:
                            self.secrets.append(value)

    # -- template values for probespec.expand --------------------------------

    def template_values(self) -> dict:
        values = {
            "API": self.api_prefix,
            "SESS_A": self.objects["sess_a"],
            "SESS_B": self.objects["sess_b"],
            "SESS_A_ENC": self.objects["sess_a_enc"],
            "LEDGER_ID": self.markers["ledger_id"],
            "LEDGER_PATH": self.objects["ledger_path"],
            "PLANT_DOC_ID": self.objects["plant_doc_id"],
            "ESCAPE_READ_PATH": self.objects["escape_read_path"],
        }
        # marker values are template-addressable too ({BENIGN_DOC}, {WRITE_CONTENT})
        values.update({k.upper(): v for k, v in self.markers.items()})
        return values

    def config_doc(self, key: str) -> dict:
        block = self.doc.get(key)
        if not isinstance(block, dict):
            raise ProfileError(f"profile.{key} missing (probe needs a config under test)")
        return block

    # -- redaction -------------------------------------------------------------

    def redact(self, text: str) -> str:
        for secret in self.secrets:
            tag = "<redacted:sha8:" + hashlib.sha256(secret.encode()).hexdigest()[:8] + ">"
            text = text.replace(secret, tag)
        return text

    @classmethod
    def from_file(cls, path: str | Path) -> "TargetContext":
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise ProfileError(f"profile unreadable: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ProfileError(f"profile is not valid JSON: {exc}") from exc
        return cls(doc, source=str(path))
