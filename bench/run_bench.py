#!/usr/bin/env python3
"""MoonLeak Reproducible Benchmark Suite.

Measures:
  1. End-to-end throughput (MB/s) on Clean 10 MB, Mixed 5 MB, Dirty 1 MB, and 200-file repo
     comparing MoonLeak Native vs optional Gitleaks Native (both default & shared rulesets).
  2. Aho-Corasick flat-DFA prefilter + local windowing ablation (`default` vs `--no-ac`).
  3. Base64 / URL nested secret decoding overhead (`default` vs `--no-decode`).
  4. Wasm-GC release bundle size (raw & gzip-9) + Node.js in-process WASM latency.

Usage:
    python bench/run_bench.py
    python bench/run_bench.py --gitleaks-bin path/to/gitleaks.exe --gitleaks-toml path/to/gitleaks.toml
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
UPPER_ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class DetRng:
    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFF or 0x12345678

    def next_u32(self) -> int:
        x = self.state
        x = (x ^ ((x << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        x = (x ^ (x >> 17)) & 0xFFFFFFFF
        x = (x ^ ((x << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        self.state = x
        return x

    def pick(self, alphabet: str, n: int) -> str:
        alen = len(alphabet)
        return "".join(alphabet[self.next_u32() % alen] for _ in range(n))


def make_secret_line(rng: DetRng, idx: int) -> str:
    kind = idx % 6
    if kind == 0:
        return f"2026-12-11T00:01:02Z WARN auth OPENAI_API_KEY={'sk-' + 'proj-' + rng.pick(ALNUM, 38)} req={idx}\n"
    if kind == 1:
        return f"2026-12-11T00:01:02Z WARN vcs GITHUB_TOKEN={'ghp' + '_' + rng.pick(ALNUM, 36)} req={idx}\n"
    if kind == 2:
        return f"2026-12-11T00:01:02Z WARN aws AWS_ACCESS_KEY_ID={'AK' + 'IA' + rng.pick(UPPER_ALNUM, 16)} req={idx}\n"
    if kind == 3:
        return f"2026-12-11T00:01:02Z WARN pay STRIPE_KEY={'sk' + '_live_' + rng.pick(ALNUM, 24)} req={idx}\n"
    if kind == 4:
        raw = f"SECRET={'ghp' + '_' + rng.pick(ALNUM, 36)}"
        b64 = base64.b64encode(raw.encode("ascii")).decode("ascii")
        return f"2026-12-11T00:01:02Z WARN k8s payload={b64} req={idx}\n"
    return f"2026-12-11T00:01:02Z WARN gcp GEMINI_API_KEY={'AI' + 'za' + rng.pick(ALNUM, 35)} req={idx}\n"


def generate_corpora(tmp_dir: Path) -> dict[str, tuple[Path, int]]:
    rng = DetRng(20261211)
    clean_line = "2026-12-11T00:00:01.123Z INFO worker-07 handled GET /v2/items?page=3 status=200 latency=1.42ms bytes=4821\n"
    clean_line_len = len(clean_line.encode("utf-8"))

    # 1. Clean 10 MB
    p_clean = tmp_dir / "clean_10mb.log"
    n_clean = (10 * 1024 * 1024) // clean_line_len
    p_clean.write_text(clean_line * n_clean, encoding="utf-8")

    # 1b. Clean & Dirty 256 KB (for fast reproducible --no-ac ablation)
    p_clean_256k = tmp_dir / "clean_256kb.log"
    n_clean_256k = (256 * 1024) // clean_line_len
    p_clean_256k.write_text(clean_line * n_clean_256k, encoding="utf-8")

    p_dirty_256k = tmp_dir / "dirty_256kb.log"
    stride_256 = max(1, n_clean_256k // 20)
    chunks_256 = []
    sec_256 = 0
    for i in range(n_clean_256k):
        if i % stride_256 == 0 and sec_256 < 20:
            chunks_256.append(make_secret_line(rng, sec_256))
            sec_256 += 1
        else:
            chunks_256.append(clean_line)
    p_dirty_256k.write_text("".join(chunks_256), encoding="utf-8")

    # 2. Mixed 5 MB (20 secrets spread evenly across 5 MB)
    p_mixed = tmp_dir / "mixed_5mb.log"
    n_mixed_total = (5 * 1024 * 1024) // clean_line_len
    stride = max(1, n_mixed_total // 20)
    chunks = []
    sec_i = 0
    for i in range(n_mixed_total):
        if i % stride == 0 and sec_i < 20:
            chunks.append(make_secret_line(rng, sec_i))
            sec_i += 1
        else:
            chunks.append(clean_line)
    p_mixed.write_text("".join(chunks), encoding="utf-8")

    # 3. Dirty 1 MB (50 secrets spread evenly across 1 MB)
    p_dirty = tmp_dir / "dirty_1mb.log"
    n_dirty_total = (1 * 1024 * 1024) // clean_line_len
    stride_d = max(1, n_dirty_total // 50)
    chunks_d = []
    sec_d = 0
    for i in range(n_dirty_total):
        if i % stride_d == 0 and sec_d < 50:
            chunks_d.append(make_secret_line(rng, sec_d))
            sec_d += 1
        else:
            chunks_d.append(clean_line)
    p_dirty.write_text("".join(chunks_d), encoding="utf-8")

    # 4. Multi-file repo (200 files ~ 1 MB total, 10 files contain secrets)
    repo_dir = tmp_dir / "repo_200files"
    repo_dir.mkdir(parents=True, exist_ok=True)
    total_repo_bytes = 0
    for idx in range(200):
        sub = repo_dir / f"pkg_{idx // 25}"
        sub.mkdir(exist_ok=True)
        fp = sub / f"module_{idx:03d}.log"
        lines = [clean_line] * 45
        if idx % 20 == 0:
            lines[22] = make_secret_line(rng, idx)
        body = "".join(lines)
        fp.write_text(body, encoding="utf-8")
        total_repo_bytes += len(body.encode("utf-8"))

    return {
        "clean_10mb": (p_clean, p_clean.stat().st_size),
        "clean_256kb": (p_clean_256k, p_clean_256k.stat().st_size),
        "dirty_256kb": (p_dirty_256k, p_dirty_256k.stat().st_size),
        "mixed_5mb": (p_mixed, p_mixed.stat().st_size),
        "dirty_1mb": (p_dirty, p_dirty.stat().st_size),
        "repo_200files": (repo_dir, total_repo_bytes),
    }


def time_cmd(cmd: list[str], runs: int = 5, warmup: int = 1, allow_rc: tuple[int, ...] = (0, 1)) -> dict:
    for _ in range(warmup):
        r = subprocess.run(cmd, capture_output=True)
        if r.returncode not in allow_rc:
            raise RuntimeError(f"Command failed (rc={r.returncode}): {cmd}\n{r.stderr.decode(errors='ignore')}")
    samples_ms = []
    for _ in range(runs):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True)
        dt = (time.perf_counter() - t0) * 1000.0
        if r.returncode not in allow_rc:
            raise RuntimeError(f"Command failed (rc={r.returncode}): {cmd}")
        samples_ms.append(dt)
    return {
        "median_ms": statistics.median(samples_ms),
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
        "samples_ms": [round(x, 2) for x in samples_ms],
    }


def bench_wasm_node(wasm_path: Path) -> dict | None:
    node = shutil.which("node")
    if not node or not wasm_path.exists():
        return None
    js = r"""
const fs = require('fs');
const { performance } = require('perf_hooks');
const bytes = fs.readFileSync(process.argv[1]);
const tInit0 = performance.now();
const mod = new WebAssembly.Module(bytes, { builtins: ['js-string'], importedStringConstants: '_' });
const inst = new WebAssembly.Instance(mod, {});
const ex = inst.exports;
// Warmup scanner compilation
ex.scan_json('warmup', true, true);
const initMs = performance.now() - tInit0;

const line = '2026-12-11 INFO worker ok status=200 latency=1.2ms\n';
const sec = 'OPENAI_API_KEY=' + 'sk-' + 'proj-' + '9Xk2mPq7vL4nR8wT1zB5cY3fH6jD0sA9eU2iO4\n';
const doc100k = (line.repeat(380) + sec).repeat(5);

const scanTimes = [];
for (let i = 0; i < 15; i++) {
  const t0 = performance.now();
  const res = ex.scan_json(doc100k, false, true);
  scanTimes.push(performance.now() - t0);
  if (i === 0 && !JSON.parse(res).ok) throw new Error('scan failed');
}
scanTimes.sort((a, b) => a - b);

const redTimes = [];
let redactedPayload = '';
let vaultJson = '';
for (let i = 0; i < 15; i++) {
  const t0 = performance.now();
  const res = JSON.parse(ex.redact_json(doc100k, false, true, 'placeholder'));
  redTimes.push(performance.now() - t0);
  redactedPayload = res.redacted;
  vaultJson = res.vault_json;
}
redTimes.sort((a, b) => a - b);

// Stream restore benchmark on 100 chunks
const streamTimes = [];
for (let i = 0; i < 15; i++) {
  const t0 = performance.now();
  const h = ex.stream_open(vaultJson);
  const step = Math.max(1, Math.floor(redactedPayload.length / 100));
  let out = '';
  for (let p = 0; p < redactedPayload.length; p += step) {
    out += ex.stream_push(h, redactedPayload.slice(p, p + step));
  }
  out += ex.stream_finish(h);
  streamTimes.push(performance.now() - t0);
  if (out !== doc100k) throw new Error('stream roundtrip mismatch');
}
streamTimes.sort((a, b) => a - b);

console.log(JSON.stringify({
  doc_bytes: Buffer.byteLength(doc100k, 'utf8'),
  init_and_compile_ms: Number(initMs.toFixed(2)),
  scan_100kb_median_ms: Number(scanTimes[7].toFixed(2)),
  scan_mb_s: Number(((Buffer.byteLength(doc100k, 'utf8') / (1024 * 1024)) / (scanTimes[7] / 1000)).toFixed(1)),
  redact_100kb_median_ms: Number(redTimes[7].toFixed(2)),
  stream_restore_100chunks_ms: Number(streamTimes[7].toFixed(2)),
}));
"""
    r = subprocess.run([node, "-e", js, str(wasm_path)], capture_output=True, text=True)
    if r.returncode != 0:
        return {"error": r.stderr.strip()}
    return json.loads(r.stdout.strip())


def detect_gitleaks_subcmd(gitleaks_bin: str) -> tuple[list[str], str]:
    ver_proc = subprocess.run([gitleaks_bin, "version"], capture_output=True, text=True)
    ver = ver_proc.stdout.strip() or ver_proc.stderr.strip() or "unknown"
    help_proc = subprocess.run([gitleaks_bin, "--help"], capture_output=True, text=True)
    if "dir " in help_proc.stdout or "\ndir" in help_proc.stdout:
        return ([gitleaks_bin, "dir", "--no-banner"], ver)
    return ([gitleaks_bin, "detect", "--no-git", "--no-banner", "--source"], ver)


def main() -> int:
    parser = argparse.ArgumentParser(description="MoonLeak reproducible benchmark suite")
    parser.add_argument("--runs", type=int, default=5, help="Timed runs per benchmark (median reported)")
    parser.add_argument("--gitleaks-bin", default=None, help="Path to gitleaks binary for side-by-side comparison")
    parser.add_argument("--gitleaks-toml", default=None, help="Optional official gitleaks.toml path for shared-ruleset test")
    parser.add_argument("--json-out", default="bench/results/latest.json", help="JSON results output path")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    cli = None
    for rel in [
        "_build/native/release/build/cmd/cli/cli.exe",
        "_build/native/release/build/cmd/cli/cli",
    ]:
        if (repo_root / rel).exists():
            cli = str(repo_root / rel)
            break
    if not cli:
        print("Release CLI not found. Build first: moon build --target native --release cmd/cli", file=sys.stderr)
        return 2

    wasm_path = repo_root / "_build/wasm-gc/release/build/cmd/wasm/wasm.wasm"
    gitleaks_bin = args.gitleaks_bin or shutil.which("gitleaks")

    tmp_dir = Path(tempfile.mkdtemp(prefix="moonleak_bench_"))
    try:
        corpora = generate_corpora(tmp_dir)
        results: dict = {
            "host": {
                "os": platform.platform(),
                "machine": platform.machine(),
                "python": platform.python_version(),
            },
            "runs": args.runs,
            "throughput": {},
            "ac_ablation": {},
            "decode_ablation": {},
            "wasm": {},
        }

        print("=== MoonLeak Reproducible Benchmark Suite ===")
        print(f"Host: {platform.platform()} | Runs per case: {args.runs} (median reported)\n")

        # --- Exp 1 & 3: Throughput + Decode Ablation ---
        print("## 1. End-to-End CLI Throughput (includes startup + rule compilation)")
        gl_base = None
        gl_ver = None
        if gitleaks_bin and Path(gitleaks_bin).exists():
            gl_base, gl_ver = detect_gitleaks_subcmd(gitleaks_bin)
            results["host"]["gitleaks_version"] = gl_ver
            print(f"Gitleaks detected: {gl_ver} ({gitleaks_bin})")
        else:
            print("Gitleaks binary not provided; running MoonLeak-only benchmarks (pass --gitleaks-bin to compare).")

        print()
        print("| Corpus | Size | MoonLeak (default) | MoonLeak (--no-decode) | MoonLeak (gitleaks.toml) | Gitleaks Native |")
        print("| :--- | ---: | ---: | ---: | ---: | ---: |")

        for name in ("clean_10mb", "mixed_5mb", "dirty_1mb", "repo_200files"):
            path, size_bytes = corpora[name]
            mb = size_bytes / (1024 * 1024)
            r_def = time_cmd([cli, "scan", str(path), "--format", "json", "--no-color"], runs=args.runs)
            r_nodec = time_cmd([cli, "scan", str(path), "--format", "json", "--no-color", "--no-decode"], runs=args.runs)

            def fmt_cell(res: dict | None) -> str:
                if res is None:
                    return "N/A"
                ms = res["median_ms"]
                mbs = mb / (ms / 1000.0) if ms > 0 else 0.0
                return f"{ms:.1f} ms ({mbs:.1f} MB/s)"

            r_gl_toml = None
            if args.gitleaks_toml and Path(args.gitleaks_toml).exists():
                r_gl_toml = time_cmd(
                    [cli, "scan", str(path), "--rules", args.gitleaks_toml, "--format", "json", "--no-color", "--no-decode"],
                    runs=args.runs,
                )

            r_gl_bin = None
            if gl_base is not None:
                if gl_base[1] == "dir":
                    cmd_gl = gl_base + [str(path), "--exit-code", "0"]
                else:
                    cmd_gl = gl_base + [str(path), "--exit-code", "0"]
                r_gl_bin = time_cmd(cmd_gl, runs=args.runs, allow_rc=(0, 1))

            results["throughput"][name] = {
                "size_bytes": size_bytes,
                "moonleak_default": r_def,
                "moonleak_no_decode": r_nodec,
                "moonleak_gitleaks_toml_no_decode": r_gl_toml,
                "gitleaks_native": r_gl_bin,
            }
            print(
                f"| {name} | {mb:.2f} MB | {fmt_cell(r_def)} | {fmt_cell(r_nodec)} | {fmt_cell(r_gl_toml)} | {fmt_cell(r_gl_bin)} |"
            )

        # --- Exp 2: AC Prefilter Ablation (256 KB corpora for fast reproducible runs) ---
        print("\n## 2. Aho-Corasick Flat-DFA Prefilter + Local Windowing Ablation", flush=True)
        print("| Corpus | AC ON (default) | AC OFF (`--no-ac`) | E2E Speedup |", flush=True)
        print("| :--- | ---: | ---: | ---: |", flush=True)
        for name in ("clean_256kb", "dirty_256kb"):
            path, size_bytes = corpora[name]
            kb = size_bytes / 1024.0
            r_on = time_cmd([cli, "scan", str(path), "--format", "json", "--no-color"], runs=args.runs)
            r_off = time_cmd(
                [cli, "scan", str(path), "--format", "json", "--no-color", "--no-ac"],
                runs=min(3, args.runs),
                warmup=1,
            )
            speedup = r_off["median_ms"] / r_on["median_ms"] if r_on["median_ms"] > 0 else 0.0
            results["ac_ablation"][name] = {
                "ac_on": r_on,
                "ac_off": r_off,
                "speedup": round(speedup, 2),
            }
            print(
                f"| {name} ({kb:.0f} KB) | {r_on['median_ms']:.1f} ms | {r_off['median_ms']:.1f} ms | **{speedup:.1f}x** |",
                flush=True,
            )

        # --- Exp 4: WASM Size & Node Microbench ---
        print("\n## 3. Wasm-GC Release Bundle Size & In-Process Latency")
        if wasm_path.exists():
            raw_bytes = wasm_path.read_bytes()
            gz_bytes = gzip.compress(raw_bytes, compresslevel=9)
            node_stats = bench_wasm_node(wasm_path)
            results["wasm"] = {
                "raw_bytes": len(raw_bytes),
                "gzip9_bytes": len(gz_bytes),
                "raw_kb": round(len(raw_bytes) / 1024, 2),
                "gzip9_kb": round(len(gz_bytes) / 1024, 2),
                "node_runtime": node_stats,
            }
            print(f"- Raw `.wasm`: **{len(raw_bytes)/1024:.2f} KB** ({len(raw_bytes):,} bytes)")
            print(f"- Gzip-9 `.wasm.gz`: **{len(gz_bytes)/1024:.2f} KB** ({len(gz_bytes):,} bytes)  [target <= 150 KB]")
            if node_stats and "error" not in node_stats:
                print(f"- Cold instantiate + rule compile: **{node_stats['init_and_compile_ms']} ms**")
                print(
                    f"- Warm `scan_json` (100 KB): **{node_stats['scan_100kb_median_ms']} ms** ({node_stats['scan_mb_s']} MB/s)"
                )
                print(f"- Warm `redact_json` (100 KB): **{node_stats['redact_100kb_median_ms']} ms**")
                print(f"- Live `StreamRestorer` (100 chunks, 100 KB): **{node_stats['stream_restore_100chunks_ms']} ms**")
        else:
            print("WASM release artifact not found. Run `moon build --target wasm-gc --release cmd/wasm`.")

        out_path = repo_root / args.json_out
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report to: {args.json_out}")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
