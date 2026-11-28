#!/usr/bin/env python3
"""ai-surface-battery: an AI-surface probe battery for LLM apps, agents,
MCP servers and RAG pipelines.

Usage:
    ./ai-surface-battery.py selftest            # canary law: battery vs local fixtures, all green
    ./ai-surface-battery.py list                # eyeball the probe corpus
    ./ai-surface-battery.py serve --mode vulnerable --write-profile out/profile.json
    ./ai-surface-battery.py run --profile out/profile.json --out out/demo
    ./ai-surface-battery.py evidence            # regenerate the hash-locked fixture evidence

Stdlib-only; python >= 3.12. Profiles carry marker values and configs (never
commit them). Endpoint traffic goes to the profile base_url only - loopback
unless a gates engagement record is named. Docs: README.md.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ai_surface_battery.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
