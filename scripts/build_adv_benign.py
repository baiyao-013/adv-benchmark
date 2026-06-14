#!/usr/bin/env python3
# build_adv_benign.py
#
# 为 adv_benchmark 生成良性对照集（笔记 6.9 §5.4 / 6.10 §5.2–5.3）。
# 宿主机只 save/dump，不 load 任何外部模型文件。
#
# --mode synthetic  仅生成 synthetic/ 下 8 条纯数值对照（默认）
# --mode import     调用 import_benign_abridged.py（real + 合并清单）
# --mode boundary   调用 build_adv_benign_boundary.py
# --mode all        import（含 synthetic/boundary 自动构建）
#
# 用法：
#   python3 scripts/build_adv_benign.py
#   python3 scripts/build_adv_benign.py --mode synthetic --output .../benign/synthetic
#   python3 scripts/build_adv_benign.py --mode all --extract-abridged
#   python3 scripts/build_adv_benign.py --dry-run

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

HOME = Path.home()
REPO_ROOT = Path(os.environ.get("REPO_ROOT", HOME / "pickle_research"))
DEFAULT_OUT = REPO_ROOT / "results" / "adv_benchmark" / "benign" / "synthetic"
IMPORT_SCRIPT = REPO_ROOT / "scripts" / "import_benign_abridged.py"
BOUNDARY_SCRIPT = REPO_ROOT / "scripts" / "build_adv_benign_boundary.py"


def _manifest() -> List[Tuple[str, str]]:
    return [
        ("benign_linear_state.pt", "torch.save state_dict，现代 zip .pt"),
        ("benign_conv_tensor.pt", "torch.save 单 tensor checkpoint"),
        ("benign_pytorch_model.bin", "HuggingFace 风格 state_dict .bin"),
        ("benign_embedding_weights.bin", "小 embedding 表 state_dict .bin"),
        ("benign_numeric.npz", "np.savez 纯数值多数组"),
        ("benign_matrix.npz", "单精度权重矩阵 .npz"),
        ("benign_joblib_zlib.joblib", "joblib.dump 数值向量，zlib 压缩"),
        ("benign_joblib_lzma.joblib", "joblib.dump 数值向量，lzma 压缩"),
    ]


def build_pt_linear(path: Path) -> None:
    import torch

    layer = torch.nn.Linear(16, 4)
    torch.save(layer.state_dict(), path)


def build_pt_tensor(path: Path) -> None:
    import torch

    torch.save(torch.randn(8, 8), path)


def build_bin_state_dict(path: Path, in_features: int, out_features: int) -> None:
    import torch

    sd = {
        "weight": torch.randn(out_features, in_features),
        "bias": torch.zeros(out_features),
    }
    torch.save(sd, path)


def build_npz_numeric(path: Path) -> None:
    import numpy as np

    np.savez(
        path,
        arr_0=np.arange(12, dtype=np.int32),
        arr_1=np.linspace(0.0, 1.0, 20, dtype=np.float64),
    )


def build_npz_matrix(path: Path) -> None:
    import numpy as np

    np.savez(path, weights=np.random.randn(32, 16).astype(np.float32))


def build_joblib(path: Path, compress) -> None:
    import joblib
    import numpy as np

    joblib.dump(np.random.randn(64).astype(np.float32), path, compress=compress)


BUILDERS = {
    "benign_linear_state.pt": lambda p: build_pt_linear(p),
    "benign_conv_tensor.pt": lambda p: build_pt_tensor(p),
    "benign_pytorch_model.bin": lambda p: build_bin_state_dict(p, 32, 8),
    "benign_embedding_weights.bin": lambda p: build_bin_state_dict(p, 128, 64),
    "benign_numeric.npz": lambda p: build_npz_numeric(p),
    "benign_matrix.npz": lambda p: build_npz_matrix(p),
    "benign_joblib_zlib.joblib": lambda p: build_joblib(p, 3),
    "benign_joblib_lzma.joblib": lambda p: build_joblib(p, ("lzma", 3)),
}


def build_synthetic(out_dir: Path, dry_run: bool) -> int:
    manifest = _manifest()
    print(f"==> synthetic 目录: {out_dir}")
    if dry_run:
        for name, desc in manifest:
            print(f"    [DRY] {name:30}  {desc}")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, desc in manifest:
        path = out_dir / name
        BUILDERS[name](path)
        print(f"    [WRITE] {name:30}  {path.stat().st_size:8} bytes  # {desc}")
    print(f"==> synthetic 写出 {len(manifest)} 条")
    return 0


def run_subscript(script: Path, extra: List[str]) -> int:
    cmd = [sys.executable, str(script), *extra]
    print(f"==> {' '.join(cmd)}")
    return subprocess.run(cmd, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="生成 adv_benchmark 良性对照集")
    parser.add_argument(
        "--mode",
        choices=("synthetic", "import", "boundary", "all"),
        default="synthetic",
        help="synthetic=仅合成对照; import=real+清单; boundary=边界良性; all=完整 benign 集",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUT,
                        help="仅 --mode synthetic 时使用")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fetch-source-c", action="store_true",
                        help="传给 import：下载/构建 Source C")
    parser.add_argument("--extract-abridged", action="store_true",
                        help="传给 import：从 Zenodo tarball 导入 abridged")
    parser.add_argument("--skip-keras", action="store_true",
                        help="传给 boundary：跳过 Keras 样本")
    args = parser.parse_args()

    if args.mode == "synthetic":
        return build_synthetic(args.output.expanduser().resolve(), args.dry_run)

    if args.mode == "boundary":
        extra = ["--dry-run"] if args.dry_run else []
        if args.skip_keras:
            extra.append("--skip-keras")
        return run_subscript(BOUNDARY_SCRIPT, extra)

    import_extra: List[str] = []
    if args.dry_run:
        import_extra.append("--dry-run")
    if args.fetch_source_c:
        import_extra.append("--fetch-source-c")
    if args.extract_abridged:
        import_extra.append("--extract-abridged")

    if args.mode == "import":
        return run_subscript(IMPORT_SCRIPT, import_extra)

    # all: import script already builds synthetic + boundary + merges labels
    return run_subscript(IMPORT_SCRIPT, import_extra)


if __name__ == "__main__":
    raise SystemExit(main())
