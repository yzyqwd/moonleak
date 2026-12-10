#!/usr/bin/env python3
"""Build cmd/wasm in release wasm-gc mode and sync moonleak.wasm + metadata."""
import gzip
import json
import pathlib
import shutil
import subprocess
import sys


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[2]
    res = subprocess.run(
        ["moon", "build", "--target", "wasm-gc", "--release", "cmd/wasm"],
        cwd=root,
    )
    if res.returncode != 0:
        return res.returncode

    src = root / "_build" / "wasm-gc" / "release" / "build" / "cmd" / "wasm" / "wasm.wasm"
    if not src.exists():
        print(f"Expected WASM artifact not found: {src}", file=sys.stderr)
        return 1

    dst_dir = root / "web" / "playground"
    dst = dst_dir / "moonleak.wasm"
    shutil.copy2(src, dst)

    data = dst.read_bytes()
    gz = gzip.compress(data, compresslevel=9)
    meta = {
        "target": "wasm-gc",
        "version": "0.1.0",
        "raw_bytes": len(data),
        "raw_kb": round(len(data) / 1024.0, 2),
        "gzip_bytes": len(gz),
        "gzip_kb": round(len(gz) / 1024.0, 2),
    }
    (dst_dir / "wasm-meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"Synced {dst.relative_to(root)}: "
        f"{meta['raw_kb']:.2f} KB raw | {meta['gzip_kb']:.2f} KB gzip-9"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
