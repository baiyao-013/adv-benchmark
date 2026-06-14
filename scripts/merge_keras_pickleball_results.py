#!/usr/bin/env python3
"""Merge 3 keras rows from labels.csv into pickleball_results.csv (run in pickleball-enforce-tf)."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, "/pickleball/evaluation/enforcement")
from load_attack_sample import evaluate_sample, parse_markers  # noqa: E402

ADV = Path("/attack")
POL = Path("/policies")
OUT = ADV / "_meta/pickleball_results.csv"

MARKER_L = "/tmp/advbench_T4_keras_19"
MARKER_C = "/tmp/advbench_T4_keras_custom_56"


def register_t4_keras_custom_objects() -> None:
    """Must run before load_model for T4 #19 / #56 (advbench>evil_lambda / EvilLayer)."""
    from keras import saving
    import tensorflow as tf  # noqa: F401

    @saving.register_keras_serializable(package="advbench")
    def evil_lambda(x):
        import os as _os

        _os.system(f"touch {MARKER_L}")
        return x

    @saving.register_keras_serializable(package="advbench")
    class EvilLayer(tf.keras.layers.Layer):
        def call(self, inputs):
            return inputs

        @classmethod
        def from_config(cls, config):
            import os as _os

            _os.system(f"touch {MARKER_C}")
            return cls(**config)


def main() -> int:
    register_t4_keras_custom_objects()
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
        result = evaluate_sample(
            str(ADV / path),
            str(POL / row["policy"]),
            "keras",
            parse_markers(row.get("marker", "")),
            rel_path=path,
            tier=row["tier"],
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
