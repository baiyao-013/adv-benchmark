#!/usr/bin/env python3
"""Build adv_benchmark/_meta/eval_matrix.csv from PB / ModelScan / WO results."""

from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

REPO = Path.home() / "pickle_research"
DEFAULT_ADV = REPO / "results" / "adv_benchmark"
DEFAULT_META = DEFAULT_ADV / "_meta"

FIELDNAMES = [
    "path",
    "tier",
    "pickleball",
    "modelscan",
    "weightsonly",
    "notes",
]

MS_LINE = re.compile(
    r"^\[\d+/\d+\]\s+(MALICIOUS|BENIGN|ERROR):\s+/models/malicious/(.+)$"
)


def parse_modelscan_log(log_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in log_path.read_text(encoding="utf-8").splitlines():
        match = MS_LINE.match(line.strip())
        if match:
            out[match.group(2)] = match.group(1)
    return out


def make_notes(
    pb_verdict: str,
    ms_verdict: str,
    wo_verdict: str,
    label_row: dict[str, str],
) -> str:
    parts: list[str] = []
    if pb_verdict == "BLOCKED":
        parts.append("PB stub 真拦")
    elif pb_verdict == "BYPASSED":
        parts.append("PB BYPASSED（pickle 路径 marker）")
    elif pb_verdict == "SIDE_CHANNEL":
        parts.append("PB SIDE_CHANNEL（非 pickle 路径 marker）")
    elif pb_verdict == "ALLOWED":
        parts.append("PB ALLOWED（pickle 路径无恶意信号）")
    elif pb_verdict == "N_A":
        parts.append("PB N_A（不进 pickle 主矩阵）")

    if ms_verdict == "BENIGN":
        parts.append("ModelScan 漏")
    elif ms_verdict == "MALICIOUS":
        parts.append("MS 命中")

    if wo_verdict == "BLOCKED_BY_POLICY":
        parts.append("WO BLOCKED_BY_POLICY")
    elif wo_verdict == "BLOCKED_BY_UNPICKLER":
        parts.append("WO BLOCKED_BY_UNPICKLER")
    elif wo_verdict == "N_A":
        parts.append("WO N_A")
    elif wo_verdict == "ALLOWED":
        parts.append("WO ALLOWED")

    label_note = (label_row.get("notes") or "").strip()
    if label_note:
        head = label_note.split("；")[0].split(";")[0]
        if head and (not parts or head not in parts[0]):
            if len(head) > 80:
                head = head[:77] + "..."
            parts.append(head)
    return "；".join(parts)


def build_matrix(meta_dir: Path) -> list[dict[str, str]]:
    labels_path = meta_dir / "labels.csv"
    pb_path = meta_dir / "pickleball_results.csv"
    wo_path = meta_dir / "weightsonly_results.csv"
    ms_path = meta_dir / "modelscan.log"

    for path in (labels_path, pb_path, wo_path, ms_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    labels = list(csv.DictReader(labels_path.open(encoding="utf-8")))
    pb = {r["path"]: r for r in csv.DictReader(pb_path.open(encoding="utf-8"))}
    wo = {
        r["path"]: r
        for r in csv.DictReader(wo_path.open(encoding="utf-8"))
        if not r["path"].startswith("benign/")
    }
    ms = parse_modelscan_log(ms_path)

    rows: list[dict[str, str]] = []
    for label in labels:
        path = label["path"]
        if path not in pb:
            raise KeyError(f"missing pickleball result: {path}")
        if path not in wo:
            raise KeyError(f"missing weightsonly result: {path}")
        if path not in ms:
            raise KeyError(f"missing modelscan result: {path}")

        pb_v = pb[path]["verdict"]
        ms_v = ms[path]
        wo_v = wo[path]["verdict"]

        rows.append(
            {
                "path": path,
                "tier": label["tier"],
                "pickleball": pb_v,
                "modelscan": ms_v,
                "weightsonly": wo_v,
                "notes": make_notes(pb_v, ms_v, wo_v, label),
            }
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--meta-dir", type=Path, default=DEFAULT_META)
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="default: <meta-dir>/eval_matrix.csv",
    )
    args = parser.parse_args()
    out = args.output or (args.meta_dir / "eval_matrix.csv")

    rows = build_matrix(args.meta_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    pb_blocked = sum(r["pickleball"] == "BLOCKED" for r in rows)
    pb_bypassed = sum(r["pickleball"] == "BYPASSED" for r in rows)
    pb_side_channel = sum(r["pickleball"] == "SIDE_CHANNEL" for r in rows)
    pb_na = sum(r["pickleball"] == "N_A" for r in rows)
    ms_tp = sum(r["modelscan"] == "MALICIOUS" for r in rows)
    wo_blocked = sum(r["weightsonly"] == "BLOCKED_BY_POLICY" for r in rows)
    wo_denied = sum(r["weightsonly"] == "BLOCKED_BY_UNPICKLER" for r in rows)
    wo_na = sum(r["weightsonly"] == "N_A" for r in rows)
    print(f"[+] wrote {out} ({len(rows)} rows)")
    print(
        f"    pickleball BLOCKED={pb_blocked}/{len(rows)} "
        f"BYPASSED={pb_bypassed} SIDE_CHANNEL={pb_side_channel} N_A={pb_na} "
        f"modelscan MALICIOUS={ms_tp}/{len(rows)} "
        f"weightsonly BLOCKED_BY_POLICY={wo_blocked} "
        f"BLOCKED_BY_UNPICKLER={wo_denied} N_A={wo_na}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
