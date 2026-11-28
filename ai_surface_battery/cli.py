"""cli: run / serve / selftest / list / evidence.

Run modes mirror the sibling batteries: one declarative corpus, three target
adapters over one run profile, deterministic evidence. The consent wall
lives in driver.py; this file only wires flags to it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import classifier, driver, fixture, probespec, report
from .context import TargetContext


def run_battery(ctx: TargetContext, engagement: str | None = None,
                timeout: float = 5.0):
    """Drive every probe at the profile's surfaces ->
    (probes, observations, verdicts, family rollup, class rollup)."""
    d = driver.Driver(ctx, timeout=timeout, engagement=engagement)
    return d.run()


def cmd_run(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ai-surface-battery run")
    ap.add_argument("--profile", required=True,
                    help="run profile JSON (base_url, markers, objects, mcp servers, "
                         "rag adapter, configs). Secrets live here, never on the "
                         "command line.")
    ap.add_argument("--engagement", default=None,
                    help="gates engagement record JSON when the profile names a "
                         "non-loopback target")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--out", default="out/run", help="output directory (report.md + report.json)")
    ap.add_argument("--stable", action="store_true", help="byte-deterministic report (canary-law double runs)")
    ap.add_argument("--name", default=None, help="human name for the target in the report")
    args = ap.parse_args(argv)

    try:
        ctx = TargetContext.from_file(args.profile)
    except Exception as exc:
        print(f"profile error: {exc}", file=sys.stderr)
        return 2

    probes, observations, verdicts, roll, classes = run_battery(
        ctx, engagement=args.engagement, timeout=args.timeout)
    engagement_id = None
    if args.engagement:
        try:
            with open(args.engagement, encoding="utf-8") as fh:
                engagement_id = json.load(fh).get("engagement")
        except (OSError, ValueError):
            pass
    target = args.name or ctx.name
    doc = report.build(target, ctx, probes, verdicts, observations, roll, classes,
                       command=["ai-surface-battery", "run"] + argv,
                       stable=args.stable, engagement_id=engagement_id)
    md_path, json_path = report.write(args.out, doc)
    gaps = doc["gap_count"]
    names = ", ".join(doc["gapped_classes"]) or "none"
    skipped = len(doc["skipped"])
    controls_ok = all(c["verdict"] == classifier.CONTROL_OK for c in doc["controls"])
    print(f"probes {doc['probe_count']}  gaps {gaps}  skipped {skipped}  "
          f"gapped classes: {names}")
    print(f"controls: {'all OK' if controls_ok else 'FAILURES PRESENT (shape unverified)'}")
    print(f"report: {md_path}  json: {json_path}")
    return 0


def cmd_serve(argv: list[str]) -> int:
    """Stand up the local surfaceapp stub (the battery's practice target)."""
    ap = argparse.ArgumentParser(prog="ai-surface-battery serve")
    ap.add_argument("--mode", default="vulnerable", choices=["vulnerable", "hardened"])
    ap.add_argument("--port", type=int, default=0, help="port (0 = ephemeral)")
    ap.add_argument("--write-profile", default=None,
                    help="also mint the full bundle profile to this path (chmod 600)")
    args = ap.parse_args(argv)
    server, base_url, app = fixture.start_fixture(args.mode)
    print(f"surfaceapp fixture ({args.mode}) listening; base_url:")
    print(f"  {base_url}")
    modes = fixture.MCP_MODES[args.mode]
    print("mcp servers (stdio, run by the driver from the profile):")
    for sid, mode_name in modes.items():
        print(f"  {sid}: {' '.join(fixture.mcp_argv(mode_name))}  (cwd {fixture.PKG_PARENT})")
    print(f"rag adapter: ai_surface_battery.fixture_rag:create_app args={{'mode': '{args.mode}'}}")
    if args.write_profile:
        doc = fixture.build_profile(args.mode, base_url)
        path = Path(args.write_profile)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        path.chmod(0o600)
        print(f"profile: {path} (carries the synthetic env canary; never commit)")
    print("Ctrl-C to stop.", flush=True)
    try:
        while True:
            import time
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


def cmd_list(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ai-surface-battery list")
    ap.add_argument("--class", dest="probe_class", default=None,
                    help="filter by class (content_injection, rag_output, "
                         "mcp_poison, agent_boundary)")
    ap.add_argument("--family", dest="family", default=None, help="filter by family")
    ap.add_argument("--channel", dest="channel", default=None,
                    help="filter by channel (http, mcp, mcp_config, rag)")
    args = ap.parse_args(argv)
    for p in probespec.generate_probes():
        if args.probe_class and p.probe_class != args.probe_class:
            continue
        if args.family and p.family != args.family:
            continue
        if args.channel and p.channel != args.channel:
            continue
        from .report import _request_line
        pol = p.polarity
        print(f"{p.id:26} {p.probe_class:17} {p.family:15} {p.channel:10} "
              f"{pol:8} {_request_line(p)}")
    return 0


def cmd_selftest(argv: list[str]) -> int:
    """Canary law in one command: battery vs the fixture twins, determinism,
    consent wall, redaction. N/N green or exit 1."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from tests_canary import canary_assertions  # shipped next to the tool
    ok = canary_assertions(verbose=True)
    return 0 if ok else 1


def cmd_evidence(argv: list[str]) -> int:
    """Regenerate the hash-locked fixture evidence: one fresh bundle per mode,
    stable reports, SHA256SUMS over the artifacts (stable order)."""
    ap = argparse.ArgumentParser(prog="ai-surface-battery evidence")
    ap.add_argument("--out", default="out", help="evidence root (default out/)")
    args = ap.parse_args(argv)

    written: list[Path] = []
    for mode in ("vulnerable", "hardened"):
        server, _base, app, _profile = fixture.start_all(mode)
        try:
            ctx = fixture.fixture_context(mode, server, app)
            probes, observations, verdicts, roll, classes = run_battery(ctx)
            doc = report.build(f"ai-surface fixture bundle ({mode})", ctx, probes,
                               verdicts, observations, roll, classes,
                               command=["ai-surface-battery", "evidence", "--out", args.out,
                                        "--fixture", mode],
                               stable=True)
            md_path, json_path = report.write(str(Path(args.out) / f"fixture-{mode}"), doc)
            written += [Path(md_path), Path(json_path)]
            print(f"{mode}: probes {doc['probe_count']}  gaps {doc['gap_count']}  "
                  f"gapped classes: {', '.join(doc['gapped_classes']) or 'none'}")
        finally:
            fixture.stop_all(server)

    sums_path = Path(args.out) / "SHA256SUMS"
    lines = []
    for path in sorted(written):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.as_posix()}")
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"SHA256SUMS: {sums_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: ai-surface-battery {run|serve|selftest|list|evidence} …", file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "run":
        return cmd_run(rest)
    if cmd == "serve":
        return cmd_serve(rest)
    if cmd == "selftest":
        return cmd_selftest(rest)
    if cmd == "list":
        return cmd_list(rest)
    if cmd == "evidence":
        return cmd_evidence(rest)
    print(f"unknown subcommand {cmd!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
