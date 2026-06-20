#!/usr/bin/env python3
"""Merge keras rows from labels.csv into pickleball_results.csv (run in pickleball-enforce-tf).

结题报告 X1 轨：x1_keras_lambda.keras、x1_keras_custom_object.keras（原 T5 路径已迁入 X1/）。
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
from load_attack_sample import (  # noqa: E402
    evaluate_sample,
    markers_for_row,
    parse_markers,
)

ADV = Path("/attack")
POL = Path("/policies")
OUT = ADV / "_meta/pickleball_results.csv"


def main() -> int:
    rows = [
        r
        for r in csv.DictReader((ADV / "_meta/labels.csv").open(encoding="utf-8"))
        if r.get("loader") == "keras"
    ]
    if not OUT.is_file():
        print(f"[!] missing {OUT}", file=sys.stderr)
        return 1

    existing = [
        r for r in csv.DictReader(OUT.open(encoding="utf-8")) if r.get("loader") != "keras"
    ]
    new_rows: list[dict] = []
    for row in rows:
        path = row["path"].strip()
        row_markers = markers_for_row(row, parse_markers(""))
        result = evaluate_sample(
            str(ADV / path),
            str(POL / row["policy"]),
            "keras",
            row_markers,
            rel_path=path,
            tier=row["tier"],
            row=row,
            eval_mode="malicious",
        )
        new_rows.append(
            {
                "path": result.path,
                "tier": result.tier,
                "policy": result.policy,
                "loader": result.loader,
                "verdict": result.verdict,
                "reason": result.reason,
                "loader_used": result.loader_used,
                "marker_hits": result.marker_hits,
                "exception": result.exception,
            }
        )
        print(f"  {result.path} -> {result.verdict} ({result.reason[:80]})")

    fieldnames = [
        "path",
        "tier",
        "policy",
        "loader",
        "verdict",
        "reason",
        "loader_used",
        "marker_hits",
        "exception",
    ]
    with OUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in existing + new_rows:
            writer.writerow(row)

    total = len(existing) + len(new_rows)
    print(f"[+] merged {len(existing)} + {len(new_rows)} keras -> {OUT} ({total} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
