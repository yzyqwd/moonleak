#!/usr/bin/env python3
"""Independent external verification & quantitative benchmark harness for MoonLeak
ecosystem integration prototypes:
  1. `moon_repomix_redactor` — runs the REAL upstream `Delthin/moon_repomix@0.7.0`
     full `@repomix.pack()` pipeline against a materialized 9-file repo, comparing
     upstream default packing vs MoonLeak (`yzyqwd/moonleak@0.3.1`) syntax-preserving
     redaction + full `@repomix.pack()` + deferred batch restore.
  2. `maria_privacy_guard` — standalone contract-aligned middleware prototype modeled
     after `moonbitlang/maria` `Agent::execute_tool` (`agent/agent_tool.mbt:80-115`),
     consuming published `yzyqwd/moonleak@0.3.1` (does NOT link upstream Maria binary).

Performs independent Python `json` + PyYAML validation, final packed bundle leak
auditing, deferred batch restore assertions, disk-restore structural checks, and
release-binary latency measurements.
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    import yaml
except ImportError as exc:
    sys.stderr.write(f"ERROR: PyYAML is required for independent YAML validation: {exc}\n")
    sys.exit(2)

ROOT = Path(__file__).resolve().parent
REPOMIX_DIR = ROOT / "moon_repomix_redactor"
MARIA_DIR = ROOT / "maria_privacy_guard"

# Reconstructed dynamically (never raw literals) for independent external zero-leak audit
SYNTHETIC_SECRET_FRAGMENTS = [
    "sk-proj-" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4",
    "ghp_" + "7kL9mN2pQ4rS6tV8wX0yZ3aB5cD7eF9gH1jK",
    "AK" + "IA" + "4X9K2M7Q8V3N6P5R",
    "sk_" + "live_" + "51H8xK2mN9pQ4rS7tV0wX3yZ6aB1cD4eF8gH2jK",
    "xox" + "b-" + "749203816425-8391047265184-Q9wR2tY5uI8oP3aS6dF1gH4j",
    "AI" + "za" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
    "hf_" + "Q9wR2tY5uI8oP3aS6dF1gH4jK7lZ0xC3vB",
    "gsk_" + "9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4Q9wR2tY5uI8o",
    "QUtJ" + "QTRYOU" + "syTTdROFYzTjZQNVI=",
    "MIIEpAIBAAKCAQEA7kL9mN2pQ4rS6tV8",
]


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"cwd: {cwd}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def find_release_exe(mod_dir: Path, pkg_name: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    candidates = [
        mod_dir / "_build" / "native" / "release" / "build" / f"{pkg_name}{suffix}",
        mod_dir / "target" / "native" / "release" / "build" / f"{pkg_name}{suffix}",
    ]
    for cand in candidates:
        if cand.exists():
            return cand
    for base in (mod_dir / "_build", mod_dir / "target"):
        if base.exists():
            for p in base.rglob(f"*{pkg_name}*{suffix}"):
                if p.is_file() and "release" in p.parts:
                    return p
    raise FileNotFoundError(f"Could not locate release native binary for {pkg_name} in {mod_dir}")


def validate_structured_file(path: Path) -> tuple[bool, str, object | None]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        try:
            obj = json.loads(text)
            return True, "ok", obj
        except Exception as exc:
            return False, f"json.loads failed: {exc}", None
    if path.suffix in (".yaml", ".yml"):
        try:
            obj = yaml.safe_load(text)
            return True, "ok", obj
        except Exception as exc:
            return False, f"yaml.safe_load failed: {exc}", None
    return True, "non-structured", text


def has_untyped_placeholder_corruption(obj: object) -> bool:
    """Detect if PyYAML parsed an unquoted `{{MOONLEAK_...}}` as a dict/mapping instead of str."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and "MOONLEAK_" in k:
                return True
            if has_untyped_placeholder_corruption(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if has_untyped_placeholder_corruption(item):
                return True
    return False


def audit_leaks(text: str) -> list[str]:
    return [frag[:12] + "..." for frag in SYNTHETIC_SECRET_FRAGMENTS if frag in text]


def bench_median_ms(exe: Path, cwd: Path, runs: int = 5) -> float:
    samples: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        run_cmd([str(exe)], cwd)
        samples.append((time.perf_counter() - t0) * 1000.0)
    return round(statistics.median(samples), 2)


def verify_repomix() -> dict[str, object]:
    run_cmd(["moon", "check", "--deny-warn", "--target", "native"], REPOMIX_DIR)
    run_cmd(["moon", "build", "--release", "--target", "native"], REPOMIX_DIR)
    exe = find_release_exe(REPOMIX_DIR, "moon_repomix_redactor_proto")

    with tempfile.TemporaryDirectory(prefix="moonleak_repomix_eval_") as tmp:
        export_dir = Path(tmp)
        proc = run_cmd([str(exe), "--export-dir", str(export_dir)], REPOMIX_DIR)
        report = json.loads(proc.stdout)

        # Core quantitative assertions on REAL upstream `@repomix.pack()` output
        assert report["moonleak_version"] == "0.3.1", report
        assert report["upstream_repomix_version"] == "0.7.0", report
        assert report["total_files"] == 9, report
        assert report["upstream_pack_files_included"] == 5, report
        assert report["upstream_pack_files_skipped"] == 4, report
        assert report["upstream_pack_security_dropped"] == 4, report
        assert report["upstream_pack_bundle_unique_secrets_leaked"] == 3, report
        assert report["moonleak_pack_files_included"] == 9, report
        assert report["moonleak_pack_files_skipped"] == 0, report
        assert report["moonleak_pack_configs_retained"] == 8, report
        assert report["moonleak_pack_findings_count"] == 0, report
        assert report["moonleak_pack_bundle_unique_secrets_leaked"] == 0, report
        assert report["moonleak_false_positives"] == 0, report

        # Deferred batch restore regression check (final expanded shared Vault)
        if report["deferred_verified"] != report["total_files"]:
            raise AssertionError(
                f"After batch completion, {report['deferred_verified']}/{report['total_files']} "
                f"verified with the final Vault. Failed files: {report['deferred_failed_files']}"
            )
        assert report["deferred_edited_restore_ok"] is True, report
        assert report["deferred_wrong_vault_rejected"] is True, report
        assert report["moonleak_shared_placeholder_reused"] is True, report
        assert report["moonleak_pem_coord_roundtrip_ok"] is True, report

        # Independent external audit of BOTH real packed bundles
        up_bundle = (export_dir / "upstream__packed_bundle.txt").read_text(encoding="utf-8")
        ml_bundle = (export_dir / "moonleak__packed_bundle.txt").read_text(encoding="utf-8")
        up_bundle_leaks = audit_leaks(up_bundle)
        ml_bundle_leaks = audit_leaks(ml_bundle)
        assert len(up_bundle_leaks) == 3, f"Expected 3 unique leaks in upstream bundle, got {up_bundle_leaks}"
        assert len(ml_bundle_leaks) == 0, f"MoonLeak packed bundle leaked secrets: {ml_bundle_leaks}"

        # Independent external parser validation: Plain vs MoonLeak syntax=Auto
        plain_files = sorted(export_dir.glob("plain__*"))
        ml_files = sorted(export_dir.glob("moonleak__*.yaml")) + sorted(
            export_dir.glob("moonleak__*.json")
        )
        assert len(plain_files) == 8, f"Expected 8 plain configs, got {len(plain_files)}"
        assert len(ml_files) == 8, f"Expected 8 moonleak configs, got {len(ml_files)}"

        plain_valid = 0
        plain_failures: list[str] = []
        for p in plain_files:
            ok, msg, obj = validate_structured_file(p)
            if ok and not has_untyped_placeholder_corruption(obj):
                plain_valid += 1
            else:
                reason = msg if not ok else "PyYAML parsed unquoted placeholder as nested mapping"
                plain_failures.append(f"{p.name}: {reason}")

        ml_valid = 0
        ml_external_leaks = 0
        for p in ml_files:
            ok, msg, obj = validate_structured_file(p)
            assert ok, f"MoonLeak config broke external parser {p.name}: {msg}"
            assert not has_untyped_placeholder_corruption(obj), (
                f"MoonLeak config produced corrupted YAML mapping in {p.name}: {obj}"
            )
            leaks = audit_leaks(p.read_text(encoding="utf-8"))
            ml_external_leaks += len(leaks)
            assert not leaks, f"External leak audit failed on {p.name}: {leaks}"
            ml_valid += 1

    median_ms = bench_median_ms(exe, REPOMIX_DIR)
    return {
        "report": report,
        "upstream_bundle_external_leaks": len(up_bundle_leaks),
        "moonleak_bundle_external_leaks": len(ml_bundle_leaks),
        "plain_parser_valid": plain_valid,
        "plain_parser_total": len(plain_files),
        "plain_failures": plain_failures,
        "moonleak_parser_valid": ml_valid,
        "moonleak_parser_total": len(ml_files),
        "moonleak_external_leaks": ml_external_leaks,
        "release_median_ms": median_ms,
    }


def verify_maria() -> dict[str, object]:
    run_cmd(["moon", "check", "--deny-warn", "--target", "native"], MARIA_DIR)
    run_cmd(["moon", "build", "--release", "--target", "native"], MARIA_DIR)
    exe = find_release_exe(MARIA_DIR, "maria_privacy_guard_proto")

    with tempfile.TemporaryDirectory(prefix="moonleak_maria_eval_") as tmp:
        export_dir = Path(tmp)
        proc = run_cmd([str(exe), "--export-dir", str(export_dir)], MARIA_DIR)
        report = json.loads(proc.stdout)

        assert report["mode"] == "standalone_contract_aligned_prototype", report
        assert report["links_upstream_maria_directly"] is False, report
        assert report["moonleak_version"] == "0.3.1", report
        assert report["unredacted_rendered_payload_secrets"] == 5, report
        assert report["guarded_rendered_payload_secrets"] == 0, report
        assert report["deferred_multiturn_verified"] == 2, report
        assert report["shared_placeholder_reused"] is True, report
        assert report["pem_view_line_6_mapped_to_disk_line_9"] is True, report
        assert report["drifted_replace_in_file_disk_restore_ok"] is True, report
        assert report["write_to_file_disk_exact_restore_ok"] is True, report
        assert report["token_stream_5char_restore_ok"] is True, report

        # External parser + zero-leak validation on outbound payloads
        outbound_yaml = export_dir / "maria_outbound__deploy.yaml"
        outbound_json = export_dir / "maria_outbound__app.json"
        outbound_log = export_dir / "maria_outbound__exec.log"

        ok_y, msg_y, obj_y = validate_structured_file(outbound_yaml)
        assert ok_y and not has_untyped_placeholder_corruption(obj_y), (
            f"Outbound deploy.yaml invalid: {msg_y}"
        )
        assert isinstance(obj_y, dict) and isinstance(obj_y.get("openai_key"), str)
        assert obj_y.get("timeout") == 30

        ok_j, msg_j, obj_j = validate_structured_file(outbound_json)
        assert ok_j, f"Outbound app.json invalid: {msg_j}"
        assert isinstance(obj_j, dict) and obj_j.get("retries") == 3

        for p in (outbound_yaml, outbound_json, outbound_log):
            leaks = audit_leaks(p.read_text(encoding="utf-8"))
            assert not leaks, f"External leak audit failed on {p.name}: {leaks}"

        # External parser validation on restored files written back to local disk
        disk_yaml = export_dir / "maria_disk__deploy.yaml"
        disk_json = export_dir / "maria_disk__app.json"

        ok_dy, msg_dy, obj_dy = validate_structured_file(disk_yaml)
        assert ok_dy, f"Restored disk deploy.yaml invalid: {msg_dy}"
        assert isinstance(obj_dy, dict) and obj_dy.get("timeout") == 60
        assert "MOONLEAK_" not in disk_yaml.read_text(encoding="utf-8")
        assert SYNTHETIC_SECRET_FRAGMENTS[0] in str(obj_dy.get("openai_key"))

        ok_dj, msg_dj, obj_dj = validate_structured_file(disk_json)
        assert ok_dj, f"Restored disk app.json invalid: {msg_dj}"
        assert isinstance(obj_dj, dict) and obj_dj.get("retries") == 5
        assert "MOONLEAK_" not in disk_json.read_text(encoding="utf-8")
        assert obj_dj.get("openai_key") == SYNTHETIC_SECRET_FRAGMENTS[0]
        assert obj_dj.get("stripe_key") == SYNTHETIC_SECRET_FRAGMENTS[3]

    median_ms = bench_median_ms(exe, MARIA_DIR)
    return {
        "report": report,
        "outbound_configs_valid": "2/2",
        "disk_restored_configs_valid": "2/2",
        "outbound_external_leaks": 0,
        "release_median_ms": median_ms,
    }


def main() -> None:
    print(f"Python {sys.version.split()[0]} | PyYAML {yaml.__version__}")
    print("=" * 76)
    print("[1/2] Verifying Prototype 1: REAL Delthin/moon-repomix@0.7.0 pack() vs yzyqwd/moonleak@0.3.1 ...")
    repomix_res = verify_repomix()
    rep = repomix_res["report"]
    print(
        f"  PASS | real upstream pack leaks: {repomix_res['upstream_bundle_external_leaks']}"
        f" | moonleak+pack leaks: {repomix_res['moonleak_bundle_external_leaks']}"
        f" | deferred restore: {rep['deferred_verified']}/{rep['total_files']}"
        f" | plain YAML valid: {repomix_res['plain_parser_valid']}/{repomix_res['plain_parser_total']}"
        f" | moonleak YAML/JSON valid: {repomix_res['moonleak_parser_valid']}/{repomix_res['moonleak_parser_total']}"
        f" | release median: {repomix_res['release_median_ms']} ms"
    )

    print("[2/2] Verifying Prototype 2: Contract-aligned Maria PrivacyGuard (yzyqwd/moonleak@0.3.1) ...")
    maria_res = verify_maria()
    mrep = maria_res["report"]
    print(
        f"  PASS | unredacted->guarded channel secrets: {mrep['unredacted_rendered_payload_secrets']}->{mrep['guarded_rendered_payload_secrets']}"
        f" | deferred multi-turn restore: {mrep['deferred_multiturn_verified']}/2"
        f" | outbound/disk configs valid: {maria_res['outbound_configs_valid']} & {maria_res['disk_restored_configs_valid']}"
        f" | release median: {maria_res['release_median_ms']} ms"
    )
    print("=" * 76)
    summary = {
        "pyyaml_version": yaml.__version__,
        "moon_repomix_prototype": repomix_res,
        "maria_privacy_guard_prototype": maria_res,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
