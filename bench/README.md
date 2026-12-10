# MoonLeak Reproducible Benchmarks

Reproducible same-host benchmark harness comparing **MoonLeak Native** against **Gitleaks Native**, measuring **Aho-Corasick flat-DFA prefilter ablation**, **nested decoding overhead**, and **Wasm-GC release bundle size & runtime latency**.

## Quick Run

```bash
# 1. Build MoonLeak Native & Wasm-GC release artifacts
moon build --target native --release cmd/cli
moon build --target wasm-gc --release cmd/wasm

# 2. Run MoonLeak-only benchmarks (throughput, AC ablation, decode ablation, WASM size + Node latency)
python bench/run_bench.py

# 3. Run side-by-side comparison against Gitleaks Native (with optional shared official gitleaks.toml)
python bench/run_bench.py \
  --runs 5 \
  --gitleaks-bin /path/to/gitleaks \
  --gitleaks-toml /path/to/gitleaks.toml
```

All synthetic benchmark corpora (`clean_10mb`, `mixed_5mb`, `dirty_1mb`, `repo_200files`, `clean_256kb`, `dirty_256kb`) are generated deterministically inside a temporary directory and removed on exit. Raw JSON results are saved to `bench/results/latest.json` (gitignored).

## Reference Measurements

Measured on Windows 11 (`x86_64`), MoonBit `v1.0.0-rc2` (`--release`), Gitleaks `v8.30.1` (`dir --no-banner --exit-code 0`), 5 timed runs after 1 warmup (median reported, end-to-end CLI wall time including process startup and rule compilation):

### 1. End-to-End CLI Throughput

| Corpus | Size | MoonLeak (default, 40 rules) | MoonLeak (`--no-decode`) | MoonLeak (`gitleaks.toml`, 222 rules) | Gitleaks v8.30.1 (222 rules) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `clean_10mb` (0 secrets) | 10.09 MB | **85.5 ms (118.0 MB/s)** | **58.3 ms (173.1 MB/s)** | **108.7 ms (92.9 MB/s)** | 406.9 ms (24.8 MB/s) |
| `mixed_5mb` (20 secrets) | 5.05 MB | **71.6 ms (70.4 MB/s)** | **56.5 ms (89.3 MB/s)** | **166.9 ms (30.2 MB/s)** | 372.8 ms (13.5 MB/s) |
| `dirty_1mb` (50 secrets) | 1.01 MB | **57.1 ms (17.7 MB/s)** | **53.9 ms (18.7 MB/s)** | **258.9 ms (3.9 MB/s)** | 372.5 ms (2.7 MB/s) |
| `repo_200files` (200 files) | 0.91 MB | **126.8 ms (7.2 MB/s)** | **95.3 ms (9.5 MB/s)** | **277.5 ms (3.3 MB/s)** | 320.7 ms (2.8 MB/s) |

### 2. Aho-Corasick Flat-DFA Prefilter + Local Windowing Ablation

| Corpus | AC ON (default) | AC OFF (`--no-ac`) | E2E Speedup |
| :--- | ---: | ---: | ---: |
| `clean_256kb` (258 KB) | **24.4 ms** | 2,607.1 ms | **106.7x** |
| `dirty_256kb` (258 KB, 20 secrets) | **38.2 ms** | 2,702.6 ms | **70.7x** |

### 3. Wasm-GC Core Bundle & In-Process Latency

- Raw `wasm.wasm`: **334.39 KB** (`342,419` bytes), **0** non-string host imports
- Gzip-9 `wasm.wasm.gz`: **126.21 KB** (`129,243` bytes, target `<= 150 KB`)
- Cold instantiate + rule compilation (Node.js V8): **41.7 ms**
- Warm `scan_json` (100 KB): **2.0 ms** (**46.3 MB/s**)
- Warm `redact_json` (100 KB): **2.7 ms**
- Live `StreamRestorer` (100 chunks, 100 KB): **0.32 ms**
