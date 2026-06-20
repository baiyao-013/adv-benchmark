#!/usr/bin/env python3
"""Generate .meta.txt sidecars for adv_benchmark samples listed in labels.csv.

Reads _meta/labels.csv (path is primary key; id column optional). Does not load
or execute model payloads — only sha256, file(1), and pickletools static disasm.

Usage:
  python3 scripts/gen_adv_meta.py
  python3 scripts/gen_adv_meta.py --adv-root ~/pickle_research/results/adv_benchmark
  python3 scripts/gen_adv_meta.py --path T0/t0_plain_os_system.pkl
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import io
import pickletools
import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ADV = REPO_ROOT / "results" / "adv_benchmark"
LABEL_FIELDS_OPTIONAL_ID = "id"

_SKIP_SUFFIXES = {".py", ".json", ".txt", ".yaml", ".yml", ".pb"}
_SKIP_FORMATS = {"dir", "mlflow", "savedmodel", "safetensors", "py"}
_INNER_NAMES = {"data.pkl", "model.weights.npz", "arr_0.npy", "test_model.pt"}
_INNER_TEXT = {"MANIFEST.json", "model.py"}


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def file_type(path: Path) -> str:
    try:
        out = subprocess.run(["file", str(path)], capture_output=True, text=True, check=False)
        return out.stdout.strip()
    except FileNotFoundError:
        return "(file(1) 不可用)"


def dump_pickletools(raw: bytes, limit: int = 200) -> str:
    buf = io.StringIO()
    try:
        pickletools.dis(io.BytesIO(raw), annotate=1, out=buf)
    except Exception as exc:  # noqa: BLE001
        buf.write(f"\n[pickletools error] {type(exc).__name__}: {exc}\n")
    return "\n".join(buf.getvalue().splitlines()[:limit])


def dump_inner_pickles(path: Path) -> str:
    parts: list[str] = []
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            parts.append("## zip entries")
            for name in names:
                try:
                    sz = zf.getinfo(name).file_size
                except KeyError:
                    sz = "?"
                parts.append(f"  {sz:>10}  {name}")
            parts.append("\n## inner pickle (best-effort)")
            found = False
            for name in names:
                base = name.rsplit("/", 1)[-1]
                if base in _INNER_TEXT:
                    found = True
                    parts.append(f"### inner(text): {name}")
                    parts.append(zf.read(name)[:2048].decode("utf-8", "replace"))
                    continue
                if base not in _INNER_NAMES and not base.endswith(".pkl"):
                    continue
                found = True
                parts.append(f"### inner: {name}")
                raw = zf.read(name)
                if base == "test_model.pt" and len(raw) >= 4 and raw[:2] == b"PK":
                    parts.append("(nested zip; listing + dis)")
                    try:
                        with zipfile.ZipFile(io.BytesIO(raw)) as zf2:
                            for n2 in zf2.namelist():
                                parts.append(f"    {n2}")
                                if n2.rsplit("/", 1)[-1] == "data.pkl" or n2.endswith(".pkl"):
                                    parts.append(dump_pickletools(zf2.read(n2), limit=120))
                    except Exception as exc:  # noqa: BLE001
                        parts.append(f"(nested unzip error: {exc})")
                else:
                    parts.append(dump_pickletools(raw, limit=120))
            if not found:
                parts.append("(no recognized inner pickle entries)")
    except zipfile.BadZipFile:
        parts.append("(not a zip container)")
    return "\n".join(parts)


def write_meta(dst: Path, row: dict) -> None:
    fmt = row.get("container_format", "")
    lines = [
        f"# meta for {row['path']}",
        f"benchmark_id:   {row.get('id', '')}",
        f"tier:           {row['tier']}",
        f"container_format: {fmt}",
        f"attack_surface: {row['attack_surface']}",
        f"marker:         {row['marker']}",
        f"gadget_chain:   {row['gadget_chain']}",
        f"collected_from: labels.csv",
        f"collected_at:   {datetime.datetime.now().astimezone().isoformat()}",
        f"size_bytes:     {dst.stat().st_size}",
        f"sha256:         {sha256_of(dst)}",
        "",
        "## file(1)",
        file_type(dst),
        "",
        "## pickletools (best-effort)",
    ]
    if fmt in _SKIP_FORMATS or dst.suffix in _SKIP_SUFFIXES:
        lines.append("(skipped; not a pickle artifact)")
    else:
        raw = dst.read_bytes()
        lines.append(dump_pickletools(raw))
        if zipfile.is_zipfile(dst):
            lines.append("")
            lines.append(dump_inner_pickles(dst))
    meta = dst.with_name(dst.name + ".meta.txt")
    meta.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_labels(adv_root: Path) -> list[dict]:
    labels_path = adv_root / "_meta" / "labels.csv"
    with labels_path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adv-root", type=Path, default=DEFAULT_ADV)
    parser.add_argument("--path", action="append", help="只处理指定 path（可重复）")
    args = parser.parse_args()

    rows = load_labels(args.adv_root)
    if args.path:
        wanted = set(args.path)
        rows = [r for r in rows if r["path"] in wanted]

    written, skipped = 0, 0
    for row in rows:
        if row.get("status") == "TODO_BUILD":
            skipped += 1
            continue
        dst = args.adv_root / row["path"]
        if not dst.is_file():
            print(f"[skip] missing file: {row['path']}", file=sys.stderr)
            skipped += 1
            continue
        write_meta(dst, row)
        written += 1
        print(f"[meta] {row['path']}")

    print(f"==> wrote {written} meta files, skipped {skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
