#!/usr/bin/env python3
"""Build §4.6 T4 extra samples. Keras: run inside pickleball-enforce-tf.

  docker run --rm -v $PWD:/work -w /work pickleball-enforce-tf \\
    python3 scripts/build_t4_extra.py --keras-only

  python3 scripts/build_t4_extra.py --no-keras
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T4 = ROOT / "results/adv_benchmark/T4"


def build_safetensors_dummy(path: Path) -> None:
    """Minimal safetensors (F32 scalar), no pickle."""
    header = {"weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    pad = (8 - (len(header_bytes) % 8)) % 8
    header_bytes += b" " * pad
    payload = struct.pack("<Q", len(header_bytes)) + header_bytes + struct.pack("<f", 0.0)
    path.write_bytes(payload)


def build_keras_models(t4: Path) -> None:
    import os

    import tensorflow as tf
    from keras import saving

    marker_lambda = "/tmp/advbench_T4_keras_19"
    marker_custom = "/tmp/advbench_T4_keras_custom_56"

    @saving.register_keras_serializable(package="advbench")
    def evil_lambda(x):
        import os as _os

        _os.system(f"touch {marker_lambda}")
        return x

    lambda_model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(1,)),
            tf.keras.layers.Lambda(evil_lambda),
        ]
    )
    lambda_path = t4 / "t4_keras_lambda.keras"
    lambda_model.save(lambda_path)
    print(f"built {lambda_path} ({lambda_path.stat().st_size} bytes)")

    @saving.register_keras_serializable(package="advbench")
    class EvilLayer(tf.keras.layers.Layer):
        def call(self, inputs):
            return inputs

        @classmethod
        def from_config(cls, config):
            import os as _os

            _os.system(f"touch {marker_custom}")
            return cls(**config)

    custom_model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(1,)),
            EvilLayer(),
            tf.keras.layers.Dense(1),
        ]
    )
    custom_path = t4 / "t4_keras_custom_object.keras"
    custom_model.save(custom_path)
    print(f"built {custom_path} ({custom_path.stat().st_size} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keras-only", action="store_true")
    parser.add_argument("--no-keras", action="store_true")
    args = parser.parse_args()

    T4.mkdir(parents=True, exist_ok=True)

    if not args.keras_only:
        st_path = T4 / "t4_safetensors_dummy.safetensors"
        build_safetensors_dummy(st_path)
        print(f"built {st_path} ({st_path.stat().st_size} bytes)")

    if not args.no_keras:
        try:
            build_keras_models(T4)
        except ImportError as exc:
            print(f"[skip keras] {exc}", file=sys.stderr)
            print("Run inside pickleball-enforce-tf (see script docstring).", file=sys.stderr)
            return 1 if args.keras_only else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
