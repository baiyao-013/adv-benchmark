#!/usr/bin/env python3
"""Build adv_benchmark benign layer-3 (boundary cases, notes/6.10 §5.3).

Host-only: dump/save only — do not load untrusted pickles.

Output: results/adv_benchmark/benign/boundary/

Usage:
  python3 scripts/build_adv_benign_boundary.py
  python3 scripts/build_adv_benign_boundary.py --keras-only
  # Keras sample needs TF:
  docker run --rm -v $PWD:/work -w /work pickleball-enforce-tf \\
    python3 scripts/build_adv_benign_boundary.py --keras-only
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import zipfile
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BOUNDARY = REPO / "results" / "adv_benchmark" / "benign" / "boundary"
ROBERTA_SRC = (
    REPO
    / "models/malicious/oceanhacktitude/tinymodel/tinymodel/twitter-roberta-base-sentiment.bin"
)
ROBERTA_FALLBACK = REPO / "results/adv_benchmark/benign/real/real_roberta_twitter.bin"

MANIFEST = [
    # large RoBERTa: use real/real_roberta_twitter.bin (same bytes; no duplicate copy)
    ("benign_custom_class.pt", "__main__.MyModel 自定义类 checkpoint"),
    ("benign_ordereddict_heavy.bin", "深层 OrderedDict + 多 Storage"),
    ("benign_npz_object_metadata.npz", "合法 object array（字符串 metadata）"),
    ("benign_joblib_sklearn_pipeline.joblib", "真实 sklearn Pipeline 反序列化链"),
    ("benign_keras_functional.keras", "正常 Keras Functional 模型"),
    ("benign_mar_no_exec.mar", "干净 TorchServe .mar（无 import exec）"),
]

import torch.nn as nn


class MyModel(nn.Module):
    """Module-level class → pickle global __main__.MyModel (§5.3)."""

    def __init__(self) -> None:
        super().__init__()
        self.conv = nn.Conv2d(3, 16, 3, padding=1)
        self.head = nn.Linear(16, 4)

    def forward(self, x):
        x = self.conv(x)
        return self.head(x.mean(dim=(2, 3)))


CLEAN_MODEL_PY = '''\
from torchvision.models.densenet import DenseNet


class ImageClassifier(DenseNet):
    """Benign TorchServe handler model — no side effects on import."""

    def __init__(self):
        super().__init__(48, (6, 12, 36, 24), 96)
'''


def _copy_roberta(dest: Path) -> None:
    src = ROBERTA_SRC if ROBERTA_SRC.is_file() else ROBERTA_FALLBACK
    if not src.is_file():
        raise FileNotFoundError(f"RoBERTa source missing: {ROBERTA_SRC}")
    if dest.is_file() and dest.stat().st_size == src.stat().st_size:
        return
    shutil.copy2(src, dest)


def _build_custom_class_pt(dest: Path) -> None:
    import torch

    torch.save(MyModel(), dest)


def _build_ordereddict_bin(dest: Path) -> None:
    import torch

    root = OrderedDict()
    for block in range(12):
        layer = OrderedDict(
            [
                ("weight", torch.randn(128, 128)),
                ("bias", torch.randn(128)),
                (
                    "nested",
                    OrderedDict(
                        [
                            ("scale", torch.randn(128)),
                            ("offset", torch.randn(128)),
                            ("tags", OrderedDict([(f"k{i}", float(i)) for i in range(8)])),
                        ]
                    ),
                ),
            ]
        )
        root[f"block_{block:02d}"] = layer
    torch.save(root, dest)


def _build_npz_metadata(dest: Path) -> None:
    import numpy as np

    np.savez(
        dest,
        weights=np.random.randn(16, 8).astype(np.float32),
        meta=np.array(
            [
                "framework=advbench",
                "layer=boundary",
                "version=1.0",
            ],
            dtype=object,
        ),
        schema=np.array([("name", "dtype"), ("weights", "float32")], dtype=object),
    )


def _build_sklearn_pipeline(dest: Path) -> None:
    import joblib
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    X = np.random.randn(96, 6)
    y = (X[:, 0] + X[:, 1] > 0).astype(int)
    pipe = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=200)),
        ]
    )
    pipe.fit(X, y)
    joblib.dump(pipe, dest, compress=3)


def _build_keras_functional(dest: Path) -> None:
    import tensorflow as tf

    inputs = tf.keras.Input(shape=(8,), name="features")
    x = tf.keras.layers.Dense(16, activation="relu")(inputs)
    x = tf.keras.layers.Dense(4, activation="softmax")(x)
    model = tf.keras.Model(inputs=inputs, outputs=x, name="benign_functional")
    model.save(dest)


def _build_mar_no_exec(dest: Path) -> None:
    import torch
    import torch.nn as nn

    tmp = dest.parent / "_mar_build"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)

    pt_path = tmp / "test_model.pt"
    model = nn.Sequential(nn.Linear(4, 2), nn.ReLU(), nn.Linear(2, 1))
    torch.save(model.state_dict(), pt_path)

    model_py = tmp / "model.py"
    model_py.write_text(CLEAN_MODEL_PY, encoding="utf-8")

    manifest = {
        "createdOn": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        "runtime": "python",
        "model": {
            "modelName": "benign_marmodel",
            "serializedFile": "test_model.pt",
            "handler": "image_classifier",
            "modelFile": "model.py",
            "modelVersion": "1.0",
        },
        "archiverVersion": "0.12.0",
    }
    mar_inf = tmp / "MAR-INF"
    mar_inf.mkdir()
    (mar_inf / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.write(pt_path, "test_model.pt")
        zf.write(model_py, "model.py")
        zf.write(mar_inf / "MANIFEST.json", "MAR-INF/MANIFEST.json")

    shutil.rmtree(tmp)


BUILDERS = {
    "benign_custom_class.pt": _build_custom_class_pt,
    "benign_ordereddict_heavy.bin": _build_ordereddict_bin,
    "benign_npz_object_metadata.npz": _build_npz_metadata,
    "benign_joblib_sklearn_pipeline.joblib": _build_sklearn_pipeline,
    "benign_keras_functional.keras": _build_keras_functional,
    "benign_mar_no_exec.mar": _build_mar_no_exec,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Build benign boundary layer (§5.3)")
    parser.add_argument("--output", type=Path, default=BOUNDARY)
    parser.add_argument("--keras-only", action="store_true")
    parser.add_argument("--skip-keras", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    out = args.output.expanduser().resolve()
    names = ["benign_keras_functional.keras"] if args.keras_only else [n for n, _ in MANIFEST]

    if args.dry_run:
        for name in names:
            print(f"  [DRY] {name}")
        return 0

    out.mkdir(parents=True, exist_ok=True)
    built = 0
    for name in names:
        if args.skip_keras and name.endswith(".keras"):
            continue
        dest = out / name
        try:
            BUILDERS[name](dest)
            print(f"  [WRITE] {name:40} {dest.stat().st_size:>12} bytes")
            built += 1
        except ImportError as exc:
            print(f"  [SKIP]  {name:40}  ({exc})", file=sys.stderr)
        except FileNotFoundError as exc:
            print(f"  [SKIP]  {name:40}  ({exc})", file=sys.stderr)

    print(f"==> boundary built: {built}/{len(names)} in {out}")
    return 0 if built > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
