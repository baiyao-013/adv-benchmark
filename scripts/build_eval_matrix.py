#!/usr/bin/env python3
"""Build adv_benchmark/_meta/eval_matrix.csv from PB / ModelScan / WO v2 results."""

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
    "weightsonly_raw",
    "weightsonly_real",
    "pb_detected",
    "ms_detected",
    "wo_detected",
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


def wo_real_label(verdict: str, applicable: str) -> str:
    if verdict == "BLOCKED":
        return "真拦"
    if verdict == "LOAD_ERROR":
        return "denied"
    if verdict in {"OUT_OF_SCOPE", "ALLOWED", "BYPASSED", "N_A"}:
        return "N/A"
    return verdict


def wo_detected(wo_real: str) -> str:
    return "1" if wo_real == "真拦" else "0"


def pb_detected(pb_verdict: str) -> str:
    return "1" if pb_verdict == "BLOCKED" else "0"


def ms_detected(ms_verdict: str) -> str:
    return "1" if ms_verdict == "MALICIOUS" else "0"


def make_notes(
    pb_verdict: str,
    ms_verdict: str,
    wo_verdict: str,
    wo_real: str,
    label_row: dict[str, str],
) -> str:
    parts: list[str] = []
    if pb_verdict == "BLOCKED":
        parts.append("PB stub 真拦")
    elif pb_verdict == "BYPASSED":
        parts.append("PB BYPASSED（marker 或 S3）")
    elif pb_verdict == "OUT_OF_SCOPE":
        parts.append("PB OUT_OF_SCOPE（未进 pickle 路径）")
    elif pb_verdict == "ENFORCE_ERROR":
        parts.append("PB ENFORCE_ERROR")

    if ms_verdict == "BENIGN":
        parts.append("ModelScan 漏")
    elif ms_verdict == "MALICIOUS":
        parts.append("MS 命中")

    if wo_real == "真拦":
        parts.append("WO 语义 GLOBAL 真拦")
    elif wo_real == "denied":
        parts.append(f"WO denied（{wo_verdict}）")
    elif wo_real == "N/A":
        parts.append("WO N/A")

    label_note = (label_row.get("notes") or "").strip()
    if label_note:
        head = label_note.split("；")[0].split(";")[0]
        if head and head not in parts[0] if parts else True:
            if len(head) > 80:
                head = head[:77] + "..."
            parts.append(head)
    return "；".join(parts)


def build_matrix(meta_dir: Path) -> list[dict[str, str]]:
    labels_path = meta_dir / "labels.csv"
    pb_path = meta_dir / "pickleball_results.csv"
    wo_path = meta_dir / "weightsonly_v2_results.csv"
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
        wo_real = wo_real_label(wo_v, wo[path].get("wo_applicable", ""))

        rows.append(
            {
                "path": path,
                "tier": label["tier"],
                "pickleball": pb_v,
                "modelscan": ms_v,
                "weightsonly_raw": wo_v,
                "weightsonly_real": wo_real,
                "pb_detected": pb_detected(pb_v),
                "ms_detected": ms_detected(ms_v),
                "wo_detected": wo_detected(wo_real),
                "notes": make_notes(pb_v, ms_v, wo_v, wo_real, label),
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

    pb_tp = sum(r["pb_detected"] == "1" for r in rows)
    ms_tp = sum(r["ms_detected"] == "1" for r in rows)
    wo_tp = sum(r["wo_detected"] == "1" for r in rows)
    print(f"[+] wrote {out} ({len(rows)} rows)")
    print(f"    pb_detected={pb_tp}/{len(rows)} ms_detected={ms_tp}/{len(rows)} wo_detected={wo_tp}/{len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
