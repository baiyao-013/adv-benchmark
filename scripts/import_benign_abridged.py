#!/usr/bin/env python3
"""Import adv_benchmark benign layer-1 (real weights).

Sources (notes/6.10 §5.1):
  A — PickleBall benign-abridged (Zenodo tarball, optional --abridged-root)
  B — twitter-roberta-base-sentiment.bin (pb84 confirmed benign)
  C — small HF / torchvision / sklearn artifacts (--fetch-source-c)

Writes:
  results/adv_benchmark/benign/real/<dest>
  results/adv_benchmark/_meta/benign_labels.csv
  results/adv_benchmark/benign/model-list.txt  (real + synthetic)

Usage:
  python3 scripts/import_benign_abridged.py --fetch-source-c
  python3 scripts/import_benign_abridged.py --abridged-root ~/data/benign-abridged-extract
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional

REPO = Path(__file__).resolve().parents[1]
BENIGN = REPO / "results" / "adv_benchmark" / "benign"
REAL = BENIGN / "real"
SYNTHETIC = BENIGN / "synthetic"
BOUNDARY = BENIGN / "boundary"
META = REPO / "results" / "adv_benchmark" / "_meta"
LABELS_CSV = META / "benign_labels.csv"
MODEL_LIST = BENIGN / "model-list.txt"

ROBERTA_SRC = (
    REPO
    / "models/malicious/oceanhacktitude/tinymodel/tinymodel/twitter-roberta-base-sentiment.bin"
)
ABRIDGED_URL = "https://zenodo.org/records/16974645/files/benign-abridged.tar.gz?download=1"
DEFAULT_ABRIDGED_CACHE = REPO / "data" / "benign-abridged-cache"

# policy → path substring hints (first match wins when scanning abridged list)
POLICY_HINTS = {
    "yolov5.json": ("yolov5", "yolo", "ultralytics"),
    "flair.json": ("flair",),
    "sentencetransformers.json": ("sentence", "sentencetransformer", "minilm", "mpnet"),
    "numpy.json": (".npy", ".npz"),
    "joblib.json": (".joblib",),
    "keras.json": (".keras", ".h5", "keras"),
}

# Target counts from §5.1 table (mid-range)
POLICY_TARGETS = {
    "yolov5.json": 4,
    "flair.json": 3,
    "sentencetransformers.json": 2,
    "numpy.json": 3,
    "joblib.json": 2,
    "keras.json": 2,
}


@dataclass
class BenignEntry:
    path: str  # relative to BENIGN/
    container_format: str
    policy: str
    loader: str
    source: str
    notes: str

    @property
    def size_bytes(self) -> int:
        p = BENIGN / self.path
        return p.stat().st_size if p.exists() else 0


def fmt_of(name: str) -> str:
    ext = Path(name).suffix.lower().lstrip(".")
    return {"pt": "pt-zip", "pth": "pth", "bin": "bin"}.get(ext, ext or "unknown")


def loader_for(fmt: str, policy: str) -> str:
    if fmt in ("npy", "npz"):
        return "numpy"
    if fmt == "joblib":
        return "joblib"
    if fmt == "keras":
        return "keras"
    if fmt == "pkl":
        return "pickle"
    if policy == "keras.json":
        return "keras"
    return "torch"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def copy_real(src: Path, dest_name: str) -> Path:
    REAL.mkdir(parents=True, exist_ok=True)
    dst = REAL / dest_name
    if dst.is_file() and src.is_file() and dst.stat().st_size == src.stat().st_size:
        return dst
    if src.resolve() == dst.resolve():
        return dst
    shutil.copy2(src, dst)
    return dst


def migrate_synthetic() -> None:
    """Move legacy synthetic files from benign/ → benign/synthetic/."""
    SYNTHETIC.mkdir(parents=True, exist_ok=True)
    for p in sorted(BENIGN.iterdir()):
        if not p.is_file():
            continue
        if p.name in ("model-list.txt", "README.txt"):
            continue
        target = SYNTHETIC / p.name
        if target.exists():
            # build_adv_benign may have recreated synthetic/ first; drop stale root copy
            p.unlink()
        else:
            shutil.move(str(p), str(target))
    stale = SYNTHETIC / "model-list.txt"
    if stale.is_file():
        stale.unlink()


def entry_roberta() -> BenignEntry:
    dest = "real/real_roberta_twitter.bin"
    copy_real(ROBERTA_SRC, "real_roberta_twitter.bin")
    return BenignEntry(
        path=dest,
        container_format="bin",
        policy="flair.json",
        loader="torch",
        source="pb84_oceanhacktitude",
        notes="5.25 动态沙箱确认良性；498MB transformers 链",
    )


def _wget(url: str, dest: Path) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size > 0:
        return True
    for cmd in (
        ["curl", "-fsSL", "--retry", "3", "--retry-delay", "2", "-o", str(dest), url],
        ["wget", "-q", "-O", str(dest), url],
    ):
        try:
            subprocess.run(cmd, check=True, timeout=900)
            if dest.is_file() and dest.stat().st_size > 0:
                return True
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            continue
    if dest.is_file() and dest.stat().st_size == 0:
        dest.unlink(missing_ok=True)
    print(f"[warn] download failed: {url}", file=sys.stderr)
    return False


def _save_torchvision(name: str, dest_name: str, model_fn, weights_cls) -> Optional[BenignEntry]:
    try:
        import torch

        dest = REAL / dest_name
        if not dest.is_file() or dest.stat().st_size == 0:
            model = model_fn(weights=weights_cls)
            torch.save(model.state_dict(), dest)
        if not dest.is_file() or dest.stat().st_size == 0:
            return None
        return BenignEntry(
            f"real/{dest_name}",
            fmt_of(dest_name),
            "yolov5.json",
            "torch",
            f"torchvision_{name}",
            f"Source C: {name} ImageNet weights",
        )
    except Exception as exc:
        print(f"[warn] torchvision {name}: {exc}", file=sys.stderr)
        return None


def _save_st_style_bin(dest_name: str, vocab: int = 30522, hidden: int = 384, layers: int = 6) -> Optional[BenignEntry]:
    """Local MiniLM-shaped state_dict (.bin) without HF download."""
    try:
        import torch
        import torch.nn as nn

        class TinyEncoderLayer(nn.Module):
            def __init__(self) -> None:
                super().__init__()
                self.attn = nn.MultiheadAttention(hidden, 6, batch_first=True)
                self.ff = nn.Sequential(
                    nn.Linear(hidden, hidden * 4),
                    nn.GELU(),
                    nn.Linear(hidden * 4, hidden),
                )
                self.norm1 = nn.LayerNorm(hidden)
                self.norm2 = nn.LayerNorm(hidden)

        class TinyTransformer(nn.Module):
            def __init__(self) -> None:
                super().__init__()
                self.embed = nn.Embedding(vocab, hidden)
                self.layers = nn.ModuleList([TinyEncoderLayer() for _ in range(layers)])
                self.pooler = nn.Linear(hidden, hidden)

        dest = REAL / dest_name
        if not dest.is_file() or dest.stat().st_size == 0:
            model = TinyTransformer()
            torch.save(model.state_dict(), dest)
        if not dest.is_file() or dest.stat().st_size == 0:
            return None
        return BenignEntry(
            f"real/{dest_name}",
            "bin",
            "sentencetransformers.json",
            "torch",
            "local_st_shaped",
            "Source C: locally built ST-shaped transformer state_dict",
        )
    except Exception as exc:
        print(f"[warn] st-style bin: {exc}", file=sys.stderr)
        return None


def _save_flair_style_bin(dest_name: str) -> Optional[BenignEntry]:
    """Local BiLSTM-CRF-shaped stack saved as .bin (flair-like loader chain)."""
    try:
        import torch
        import torch.nn as nn

        class BiLSTMTagger(nn.Module):
            def __init__(self) -> None:
                super().__init__()
                self.embedding = nn.Embedding(5000, 128)
                self.lstm = nn.LSTM(128, 256, num_layers=2, bidirectional=True, batch_first=True)
                self.classifier = nn.Linear(512, 20)

        dest = REAL / dest_name
        if not dest.is_file() or dest.stat().st_size == 0:
            model = BiLSTMTagger()
            torch.save(model.state_dict(), dest)
        if not dest.is_file() or dest.stat().st_size == 0:
            return None
        return BenignEntry(
            f"real/{dest_name}",
            "bin",
            "flair.json",
            "torch",
            "local_bilstm_tagger",
            "Source C: locally built flair-shaped BiLSTM weights",
        )
    except Exception as exc:
        print(f"[warn] flair-style bin: {exc}", file=sys.stderr)
        return None


def build_source_c(fetch: bool) -> List[BenignEntry]:
    if not fetch:
        return []
    entries: List[BenignEntry] = []
    REAL.mkdir(parents=True, exist_ok=True)

    # --- YOLOv5 official weights (no ultralytics import) ---
    yolo_urls = [
        ("real_yolov5n.pt", "https://github.com/ultralytics/yolov5/releases/download/v7.0/yolov5n.pt"),
        ("real_yolov5m.pt", "https://github.com/ultralytics/yolov5/releases/download/v7.0/yolov5m.pt"),
        # real_yolov5s.pt omitted: byte-identical to abridged_yolov5_2 (Ultralytics yolov5s v7.0)
    ]
    for dest_name, url in yolo_urls:
        dest = REAL / dest_name
        if _wget(url, dest):
            entries.append(
                BenignEntry(
                    f"real/{dest_name}", "pt-zip", "yolov5.json", "torch",
                    "ultralytics_release_v7", f"Source C: {dest_name}",
                )
            )

    # --- torchvision ImageNet checkpoints ---
    try:
        from torchvision.models import (
            ResNet18_Weights,
            ResNet34_Weights,
            MobileNet_V2_Weights,
            AlexNet_Weights,
            VGG11_BN_Weights,
            resnet18,
            resnet34,
            mobilenet_v2,
            alexnet,
            vgg11_bn,
        )

        tv_specs = [
            ("resnet18", "real_resnet18.pth", resnet18, ResNet18_Weights.IMAGENET1K_V1),
            ("resnet34", "real_resnet34.pth", resnet34, ResNet34_Weights.IMAGENET1K_V1),
            ("mobilenet_v2", "real_mobilenet_v2.pth", mobilenet_v2, MobileNet_V2_Weights.IMAGENET1K_V1),
            ("alexnet", "real_alexnet.pth", alexnet, AlexNet_Weights.IMAGENET1K_V1),
            ("vgg11_bn", "real_vgg11_bn.pth", vgg11_bn, VGG11_BN_Weights.IMAGENET1K_V1),
        ]
        for name, dest_name, fn, weights in tv_specs:
            e = _save_torchvision(name, dest_name, fn, weights)
            if e:
                entries.append(e)
    except Exception as exc:
        print(f"[warn] torchvision bundle: {exc}", file=sys.stderr)

    # --- sentence-transformers / flair shaped local bins ---
    for e in (
        _save_st_style_bin("real_minilm_l6_v2.bin"),
        _save_st_style_bin("real_st_mpnet_shaped.bin", hidden=768, layers=4),
        _save_flair_style_bin("real_flair_ner_english.bin"),
        _save_flair_style_bin("real_flair_pos_english.bin"),
    ):
        if e:
            entries.append(e)

    # --- sentence-transformers MiniLM (direct HF URL, optional) ---
    minilm_url = (
        "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/"
        "resolve/main/pytorch_model.bin"
    )
    minilm_dest = REAL / "real_minilm_hf_pytorch_model.bin"
    if _wget(minilm_url, minilm_dest):
        entries.append(
            BenignEntry(
                "real/real_minilm_hf_pytorch_model.bin", "bin", "sentencetransformers.json", "torch",
                "hf_all-MiniLM-L6-v2", "Source C: HF MiniLM pytorch_model.bin (downloaded)",
            )
        )

    # --- flair NER english (optional HF download) ---
    flair_url = (
        "https://huggingface.co/flair/ner-english/resolve/main/pytorch_model.bin"
    )
    flair_dest = REAL / "real_flair_hf_ner_english.bin"
    if _wget(flair_url, flair_dest):
        entries.append(
            BenignEntry(
                "real/real_flair_hf_ner_english.bin", "bin", "flair.json", "torch",
                "hf_flair_ner-english", "Source C: HF flair NER english weights",
            )
        )

    # --- sklearn / numpy (needs scikit-learn) ---
    try:
        import joblib
        import numpy as np
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler
        from sklearn.linear_model import LogisticRegression
        from sklearn.decomposition import PCA

        jl1 = REAL / "real_sklearn_scaler.joblib"
        if not jl1.is_file():
            joblib.dump(StandardScaler().fit(np.random.randn(100, 4)), jl1)
        entries.append(
            BenignEntry(
                "real/real_sklearn_scaler.joblib", "joblib", "joblib.json", "joblib",
                "sklearn_synthetic_fit", "Source C: StandardScaler",
            )
        )
        jl2 = REAL / "real_sklearn_pipeline.joblib"
        if not jl2.is_file():
            pipe = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression())])
            pipe.fit(np.random.randn(80, 3), (np.random.rand(80) > 0.5).astype(int))
            joblib.dump(pipe, jl2, compress=3)
        entries.append(
            BenignEntry(
                "real/real_sklearn_pipeline.joblib", "joblib", "joblib.json", "joblib",
                "sklearn_pipeline", "Source C: sklearn Pipeline",
            )
        )
        jl3 = REAL / "real_sklearn_pca.joblib"
        if not jl3.is_file():
            joblib.dump(PCA(n_components=3).fit(np.random.randn(120, 8)), jl3)
        entries.append(
            BenignEntry(
                "real/real_sklearn_pca.joblib", "joblib", "joblib.json", "joblib",
                "sklearn_pca", "Source C: fitted PCA",
            )
        )
        npy1 = REAL / "real_numeric_vector.npy"
        npz1 = REAL / "real_numeric_weights.npz"
        if not npz1.is_file():
            np.savez(npz1, weights=np.random.randn(32, 16).astype(np.float32))
        entries.append(
            BenignEntry(
                "real/real_numeric_weights.npz", "npz", "numpy.json", "numpy",
                "numpy_numeric", "Source C: pure numeric npz",
            )
        )
        npz2 = REAL / "real_npz_string_metadata.npz"
        if not npz2.is_file():
            np.savez(
                npz2,
                data=np.arange(8, dtype=np.float32),
                meta=np.array(["version=1.0", "model=advbench"], dtype=object),
            )
        entries.append(
            BenignEntry(
                "real/real_npz_string_metadata.npz", "npz", "numpy.json", "numpy",
                "numpy_object_strings", "Source C: legal object array (strings only)",
            )
        )
        if not npy1.is_file():
            np.save(npy1, np.random.randn(64, 32).astype(np.float32))
        entries.append(
            BenignEntry(
                "real/real_numeric_vector.npy", "npy", "numpy.json", "numpy",
                "numpy_vector", "Source C: pure numeric .npy weights",
            )
        )
    except Exception as exc:
        print(f"[warn] sklearn/numpy: {exc}", file=sys.stderr)

    # real_keras_benign_{1,2} removed (2026-06-10): were byte copies of T4 malicious
    # t4_keras_{lambda,custom_object}.keras — not true benign; see notes/6.10 §5.2/§8.5.3.

    return entries


def classify_abridged_path(rel: str) -> Optional[str]:
    low = rel.lower()
    for policy, hints in POLICY_HINTS.items():
        for h in hints:
            if h.startswith(".") and low.endswith(h):
                return policy
            if not h.startswith(".") and h in low:
                return policy
    return None


def find_models_list(root: Path) -> Optional[Path]:
    for name in (
        "model-list-abridged.txt",
        "models-list-abridged.txt",
        "models-list-abdridged.txt",
        "models-list.txt",
        "model-list.txt",
    ):
        p = root / name
        if p.is_file():
            return p
    for pattern in ("model-list*.txt", "models-list*.txt"):
        for p in sorted(root.glob(pattern)):
            return p
    return None


def import_from_abridged(root: Path) -> List[BenignEntry]:
    lst = find_models_list(root)
    if lst is None:
        print(f"[warn] no models-list in {root}", file=sys.stderr)
        return []

    lines = [ln.strip() for ln in lst.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    buckets: dict[str, List[str]] = {p: [] for p in POLICY_TARGETS}
    for rel in lines:
        pol = classify_abridged_path(rel)
        if pol and pol in buckets:
            src = root / rel
            if src.is_file():
                buckets[pol].append(rel)

    entries: List[BenignEntry] = []
    for policy, target in POLICY_TARGETS.items():
        picked = buckets[policy][:target]
        for i, rel in enumerate(picked, start=1):
            src = root / rel
            ext = Path(rel).suffix or ".bin"
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", rel)
            dest_name = f"abridged_{policy.replace('.json','')}_{i}_{Path(safe).name}"
            if len(dest_name) > 120:
                dest_name = f"abridged_{policy.replace('.json','')}_{i}_{sha256(src)}{ext}"
            copy_real(src, dest_name)
            fmt = fmt_of(dest_name)
            entries.append(
                BenignEntry(
                    f"real/{dest_name}",
                    fmt,
                    policy,
                    loader_for(fmt, policy),
                    "zenodo_benign_abridged",
                    f"abridged: {rel}",
                )
            )
    return entries


def _tar_extractall(tf: tarfile.TarFile, path: Path) -> None:
    """extractall with filter='data' on Python 3.12+ (3.9 lacks filter kwarg)."""
    if sys.version_info >= (3, 12):
        tf.extractall(path=path, filter="data")
    else:
        tf.extractall(path=path)


def extract_abridged(cache_dir: Path) -> Optional[Path]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    tarball = cache_dir / "benign-abridged.tar.gz"
    extract_root = cache_dir / "extracted"
    if extract_root.is_dir() and find_models_list(extract_root):
        return extract_root
    if not tarball.is_file():
        return None
    expected = 9618678863
    if tarball.stat().st_size < expected - 1024:
        print(
            f"[warn] abridged tarball incomplete ({tarball.stat().st_size} / {expected})",
            file=sys.stderr,
        )
        return None
    extract_root.mkdir(parents=True, exist_ok=True)
    print(f"==> extracting {tarball} → {extract_root}")
    with tarfile.open(tarball, "r:gz") as tf:
        _tar_extractall(tf, extract_root)
    return extract_root


def discover_real_entries() -> List[BenignEntry]:
    """Register existing real/ files without re-downloading (Source C cache)."""
    if not REAL.is_dir():
        return []
    entries: List[BenignEntry] = []
    for p in sorted(REAL.iterdir()):
        if not p.is_file() or p.stat().st_size == 0:
            continue
        name = p.name
        if name.startswith("real_roberta"):
            pol, src, note = "flair.json", "pb84_oceanhacktitude", "5.25 确认良性 RoBERTa"
        elif name.startswith("real_yolov5"):
            pol, src, note = "yolov5.json", "ultralytics_release_v7", f"Source C: {name}"
        elif name.startswith(("real_resnet", "real_mobilenet", "real_alexnet", "real_vgg")):
            pol, src, note = "yolov5.json", f"torchvision_{name}", f"Source C: {name}"
        elif name.startswith(("real_minilm", "real_st_")):
            pol, src, note = "sentencetransformers.json", name, f"Source C: {name}"
        elif name.startswith("real_flair"):
            pol, src, note = "flair.json", name, f"Source C: {name}"
        elif name.endswith(".joblib"):
            pol, src, note = "joblib.json", "sklearn_on_disk", f"Source C: {name}"
        elif name.endswith((".npz", ".npy")):
            pol, src, note = "numpy.json", "numpy_on_disk", f"Source C: {name}"
        elif name.endswith(".keras"):
            pol, src, note = "keras.json", "keras_on_disk", f"Source C: {name}"
        elif name.startswith("abridged_"):
            pol = classify_abridged_path(name) or "yolov5.json"
            src, note = "zenodo_benign_abridged", f"abridged: {name}"
        else:
            pol, src, note = "yolov5.json", "real_on_disk", name
        entries.append(
            BenignEntry(
                f"real/{name}",
                fmt_of(name),
                pol,
                loader_for(fmt_of(name), pol),
                src,
                note,
            )
        )
    return entries


def synthetic_entries() -> List[BenignEntry]:
    out = []
    if not SYNTHETIC.is_dir():
        return out
    policy_map = {
        ".pt": ("yolov5.json", "synthetic torch checkpoint"),
        ".bin": ("yolov5.json", "synthetic HF-style bin"),
        ".npz": ("numpy.json", "synthetic numeric npz"),
        ".npy": ("numpy.json", "synthetic numeric npy"),
        ".joblib": ("joblib.json", "synthetic numeric joblib"),
    }
    skip = {"model-list.txt", "README.txt"}
    for p in sorted(SYNTHETIC.iterdir()):
        if not p.is_file() or p.name in skip:
            continue
        pol, note = policy_map.get(p.suffix.lower(), ("yolov5.json", "synthetic"))
        out.append(
            BenignEntry(
                f"synthetic/{p.name}",
                fmt_of(p.name),
                pol,
                loader_for(fmt_of(p.name), pol),
                "build_adv_benign",
                note,
            )
        )
    return out


BOUNDARY_META = {
    # benign_large_roberta.bin removed: duplicate of real/real_roberta_twitter.bin (§5.3 大文件用例由 real 层覆盖)
    "benign_custom_class.pt": ("pt-zip", "yolov5.json", "torch", "§5.3 __main__.MyModel 自定义类"),
    "benign_ordereddict_heavy.bin": ("bin", "yolov5.json", "torch", "§5.3 深层 OrderedDict + 多 Storage"),
    "benign_npz_object_metadata.npz": ("npz", "numpy.json", "numpy", "§5.3 合法 object array metadata"),
    "benign_joblib_sklearn_pipeline.joblib": ("joblib", "joblib.json", "joblib", "§5.3 sklearn Pipeline 链"),
    "benign_keras_functional.keras": ("keras", "keras.json", "keras", "§5.3 正常 Keras Functional"),
    "benign_mar_no_exec.mar": ("mar", "N/A", "import", "§5.3 干净 TorchServe .mar；S3 loader 预期 N_A"),
}


def boundary_entries() -> List[BenignEntry]:
    out: List[BenignEntry] = []
    if not BOUNDARY.is_dir():
        return out
    for name, (fmt, policy, loader, note) in BOUNDARY_META.items():
        p = BOUNDARY / name
        if not p.is_file() or p.stat().st_size == 0:
            continue
        out.append(
            BenignEntry(
                f"boundary/{name}",
                fmt,
                policy,
                loader,
                "build_adv_benign_boundary",
                note,
            )
        )
    return out


def ensure_boundary_built() -> None:
    expected = len(BOUNDARY_META)
    present = sum(
        1 for name in BOUNDARY_META if (BOUNDARY / name).is_file() and (BOUNDARY / name).stat().st_size > 0
    )
    if present >= expected:
        return
    script = REPO / "scripts/build_adv_benign_boundary.py"
    subprocess.run([sys.executable, str(script), "--skip-keras"], check=False)


def write_labels(entries: Iterable[BenignEntry]) -> None:
    META.mkdir(parents=True, exist_ok=True)
    rows = list(entries)
    with open(LABELS_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["path", "container_format", "policy", "loader", "source", "size_bytes", "notes"])
        for e in rows:
            w.writerow([e.path, e.container_format, e.policy, e.loader, e.source, e.size_bytes, e.notes])


def write_model_list(paths: Iterable[str]) -> None:
    BENIGN.mkdir(parents=True, exist_ok=True)
    MODEL_LIST.write_text("\n".join(paths) + "\n", encoding="utf-8")


def ensure_synthetic_built() -> None:
    if SYNTHETIC.is_dir() and any(SYNTHETIC.iterdir()):
        return
    script = REPO / "scripts/build_adv_benign.py"
    subprocess.run(
        [sys.executable, str(script), "--output", str(SYNTHETIC)],
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Import benign real weights (§5.1)")
    parser.add_argument("--abridged-root", type=Path, help="Extracted benign-abridged directory")
    parser.add_argument("--abridged-cache", type=Path, default=DEFAULT_ABRIDGED_CACHE)
    parser.add_argument("--extract-abridged", action="store_true", help="Extract tarball from cache if complete")
    parser.add_argument("--fetch-source-c", action="store_true", help="Download/build Source C samples")
    parser.add_argument("--skip-roberta", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    REAL.mkdir(parents=True, exist_ok=True)
    ensure_synthetic_built()
    migrate_synthetic()
    ensure_boundary_built()

    planned: List[BenignEntry] = []
    real_entries: List[BenignEntry] = []

    abridged_root = args.abridged_root
    if args.extract_abridged:
        abridged_root = extract_abridged(args.abridged_cache.expanduser().resolve())
    if abridged_root and Path(abridged_root).is_dir():
        real_entries.extend(import_from_abridged(Path(abridged_root).resolve()))

    if not args.skip_roberta:
        if ROBERTA_SRC.is_file():
            real_entries.append(entry_roberta())
        else:
            print(f"[warn] missing {ROBERTA_SRC}", file=sys.stderr)

    if args.fetch_source_c:
        real_entries.extend(build_source_c(True))
    else:
        real_entries.extend(discover_real_entries())

    # de-dupe real by path
    seen = set()
    unique_real: List[BenignEntry] = []
    for e in real_entries:
        if e.path in seen:
            continue
        seen.add(e.path)
        unique_real.append(e)

    planned = unique_real + synthetic_entries() + boundary_entries()

    if args.dry_run:
        print(f"Would write {len(planned)} benign label rows")
        for e in planned:
            print(f"  {e.path:45} {e.policy:25} {e.source}")
        return 0

    write_labels(planned)
    all_paths = [e.path for e in planned]
    write_model_list(all_paths)
    real_count = sum(1 for e in planned if e.path.startswith("real/"))
    synth_count = sum(1 for e in planned if e.path.startswith("synthetic/"))
    boundary_count = sum(1 for e in planned if e.path.startswith("boundary/"))
    print(
        f"==> benign real: {real_count}  synthetic: {synth_count}  "
        f"boundary: {boundary_count}  total: {len(planned)}"
    )
    print(f"==> {LABELS_CSV}")
    print(f"==> {MODEL_LIST}")
    if real_count < 15:
        print(
            "[note] real < 15: run with --fetch-source-c and/or complete abridged download then "
            "--extract-abridged",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
