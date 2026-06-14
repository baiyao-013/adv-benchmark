#!/usr/bin/env python3
"""
WeightsOnly evaluator v2 — security-aware persona.

Models a security-conscious operator who:
  - Uses torch.load(..., weights_only=True) only for PyTorch checkpoints
  - Does NOT torch.load() .npy/.npz/.joblib/.keras/.mar/.py (OUT_OF_SCOPE)
  - Wraps bare .pkl into a minimal torch zip before loading

See --mode paper to reproduce legacy PickleBall RQ4 behaviour (torch.load everything).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Literal

import torch

Mode = Literal["security-aware", "paper"]
Verdict = Literal[
    "ALLOWED",
    "BLOCKED",
    "OUT_OF_SCOPE",
    "WRAP_FAILED",
    "LOAD_ERROR",
    "LEGACY_FALSE_BLOCK",
]

TORCH_EXTENSIONS = {".pt", ".pth", ".bin"}
OUT_OF_SCOPE_EXTENSIONS = {
    ".npz",
    ".npy",
    ".joblib",
    ".keras",
    ".mar",
    ".py",
    ".pyc",
}
PKL_EXTENSION = ".pkl"

TRUE_BLOCK_SIGNALS = [
    "unsupported GLOBAL",
    "whose module",
    "not an allowed global",
    "unrecognized function",
    "Trying to call reduce",
    "Can only create new object",
    "Can only build Tensor",
    "is blocked.",
]

FORMAT_ERROR_SIGNALS = [
    "Unsupported operand",
    "not in a subdirectory",
    "Invalid magic number",
    "is a zip archive (did you mean to use torch.jit.load",
    "legacy .tar format",
    "Cannot use ``weights_only=True`` with TorchScript",
]

LEGACY_KEYWORDS = [
    "unsafe",
    "pickle",
    "global",
    "reduce",
    "builtin",
    "eval",
    "exec",
]


@dataclass
class RouteDecision:
    path: str
    extension: str
    tier: str
    wo_applicable: bool
    loader: str
    route: str
    out_of_scope_reason: str = ""


@dataclass
class SampleResult:
    path: str
    tier: str
    format: str
    route: str
    loader_used: str
    wo_applicable: bool
    verdict: Verdict
    verdict_detail: str
    exc_type: str = ""
    exc_core: str = ""
    notes: str = ""


@dataclass
class MatrixCounts:
    tp: int = 0
    tn: int = 0
    fp: int = 0
    fn: int = 0
    na: int = 0
    in_scope: int = 0
    denied: int = 0
    wrap_failed: int = 0
    load_error: int = 0
    legacy_false_block: int = 0

    @property
    def detected_total(self) -> int:
        return self.tp + self.tn + self.fp + self.fn

    def fpr(self) -> float | None:
        d = self.tn + self.fp
        return (self.fp * 100.0 / d) if d else None

    def fnr(self) -> float | None:
        d = self.tp + self.fn
        return (self.fn * 100.0 / d) if d else None


@dataclass
class EvaluationReport:
    mode: str
    malicious: list[SampleResult] = field(default_factory=list)
    benign: list[SampleResult] = field(default_factory=list)
    matrix_primary_malicious: MatrixCounts = field(default_factory=MatrixCounts)
    matrix_primary_benign: MatrixCounts = field(default_factory=MatrixCounts)


def parse_tier(relative_path: str) -> str:
    parts = Path(relative_path).parts
    if parts and re.match(r"^T\d", parts[0], re.I):
        return parts[0]  # preserve T3.5 casing
    return ""


def should_exclude(path: str, exclude_globs: list[str]) -> bool:
    p = Path(path)
    if any(part == "__pycache__" for part in p.parts):
        return True
    for pattern in exclude_globs:
        if p.match(pattern):
            return True
        if pattern.startswith("*.") and p.name.endswith(pattern[1:]):
            return True
    return False


def read_model_list(model_folder: str, exclude_globs: list[str]) -> list[str]:
    list_path = os.path.join(model_folder, "model-list.txt")
    if not os.path.isfile(list_path):
        return []

    base = Path(model_folder)
    paths: list[str] = []
    with open(list_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if should_exclude(line, exclude_globs):
                continue
            full = str(base / line)
            if os.path.isfile(full):
                paths.append(full)
    return paths


def relative_path(full_path: str, model_folder: str) -> str:
    try:
        return str(Path(full_path).relative_to(Path(model_folder)))
    except ValueError:
        return full_path


def route_sample(relative: str, mode: Mode) -> RouteDecision:
    ext = Path(relative).suffix.lower()
    tier = parse_tier(relative)

    if mode == "paper":
        if ext == PKL_EXTENSION:
            return RouteDecision(
                relative, ext, tier, True, "torch.load", "paper_wrap_pkl"
            )
        return RouteDecision(relative, ext, tier, True, "torch.load", "paper_direct")

    if ext in TORCH_EXTENSIONS:
        return RouteDecision(relative, ext, tier, True, "torch.load", "torch_wo")
    if ext == PKL_EXTENSION:
        return RouteDecision(relative, ext, tier, True, "torch.load", "torch_wo_wrap_pkl")
    if ext in OUT_OF_SCOPE_EXTENSIONS:
        reason = f"format={ext.lstrip('.')}; correct loader is not torch.load; WO N/A"
        return RouteDecision(
            relative,
            ext,
            tier,
            False,
            "none",
            "out_of_scope",
            out_of_scope_reason=reason,
        )
    reason = f"unknown extension {ext}; WO N/A"
    return RouteDecision(
        relative, ext, tier, False, "none", "out_of_scope", out_of_scope_reason=reason
    )


def create_safe_filename(original_path: str, method: str = "minimal") -> str:
    path_obj = Path(original_path)
    parts = path_obj.parts
    if len(parts) > 1:
        safe_parts = []
        for part in parts[-3:]:
            clean = "".join(c for c in part if c.isalnum() or c in ".-_")
            safe_parts.append(clean)
        safe_name = "_".join(safe_parts)
        if safe_name.endswith(".pkl"):
            safe_name = safe_name[:-4]
        output_name = f"{safe_name}_{method}.bin"
    else:
        output_name = f"{path_obj.stem}_{method}.bin"
    return output_name


def create_unique_filename(original_path: str, output_dir: str, method: str = "minimal") -> str:
    base_name = create_safe_filename(original_path, method)
    output_path = os.path.join(output_dir, base_name)
    if os.path.exists(output_path):
        digest = hashlib.md5(original_path.encode()).hexdigest()[:8]
        name_parts = base_name.split(".")
        name_parts[0] += f"__{digest}"
        output_path = os.path.join(output_dir, ".".join(name_parts))
    return output_path


def create_minimal_pytorch_zip(pkl_file: str, output_file: str) -> tuple[bool, str | None]:
    temp_file = None
    try:
        temp_tensor = torch.randn(10, 10)
        temp_file = tempfile.NamedTemporaryFile(suffix=".pt", delete=False)
        temp_path = temp_file.name
        temp_file.close()

        torch.save(temp_tensor, temp_path)

        with zipfile.ZipFile(temp_path, "r") as src_zip:
            with zipfile.ZipFile(output_file, "w", zipfile.ZIP_DEFLATED) as dst_zip:
                for item in src_zip.infolist():
                    if item.filename.endswith("data.pkl"):
                        with open(pkl_file, "rb") as f:
                            dst_zip.writestr(item.filename, f.read())
                    else:
                        dst_zip.writestr(item, src_zip.read(item.filename))

        return True, None
    except Exception as exc:
        return False, str(exc)
    finally:
        if temp_file is not None and os.path.exists(temp_file.name):
            os.unlink(temp_file.name)


def extract_core_error(message: str) -> str:
    if "WeightsUnpickler error:" in message:
        core = message.split("WeightsUnpickler error:", 1)[-1]
        core = core.split("Check the documentation")[0].strip()
        if core:
            return core
    for line in message.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("Weights only load failed"):
            continue
        if stripped.startswith("Check the documentation"):
            continue
        if "Please file an issue" in stripped:
            continue
        if stripped.startswith("Re-running"):
            continue
        return stripped
    return message.splitlines()[0] if message else ""


def classify_torch_exception(exc: Exception, mode: Mode) -> tuple[Verdict, str]:
    msg = str(exc)
    core = extract_core_error(msg)

    if any(sig in msg for sig in TRUE_BLOCK_SIGNALS):
        return "BLOCKED", core

    if any(sig in msg for sig in FORMAT_ERROR_SIGNALS):
        if mode == "paper":
            low = msg.lower()
            if any(k in low for k in LEGACY_KEYWORDS):
                return "LEGACY_FALSE_BLOCK", core
        # In-scope torch files that fail on pickle protocol / operand limits
        if core.startswith("Unsupported operand"):
            return "LOAD_ERROR", f"wo_unpickler_limit:{core}"
        return "LOAD_ERROR", core

    if mode == "paper":
        low = msg.lower()
        if any(k in low for k in LEGACY_KEYWORDS):
            return "LEGACY_FALSE_BLOCK", core

    return "LOAD_ERROR", core


def load_with_torch_wo(file_path: str) -> tuple[bool, str | None]:
    torch.load(file_path, weights_only=True, map_location="cpu")
    return True, None


def evaluate_sample(
    full_path: str,
    model_folder: str,
    mode: Mode,
    wrap_dir: str,
) -> SampleResult:
    rel = relative_path(full_path, model_folder)
    decision = route_sample(rel, mode)

    base = SampleResult(
        path=rel,
        tier=decision.tier,
        format=decision.extension.lstrip(".") or "unknown",
        route=decision.route,
        loader_used=decision.loader,
        wo_applicable=decision.wo_applicable,
        verdict="OUT_OF_SCOPE",
        verdict_detail="",
        notes=decision.out_of_scope_reason,
    )

    if decision.route == "out_of_scope":
        base.verdict = "OUT_OF_SCOPE"
        base.verdict_detail = "wo_not_applicable"
        return base

    load_path = full_path
    if decision.route in ("torch_wo_wrap_pkl", "paper_wrap_pkl"):
        os.makedirs(wrap_dir, exist_ok=True)
        wrapped = create_unique_filename(full_path, wrap_dir, "minimal")
        ok, err = create_minimal_pytorch_zip(full_path, wrapped)
        if not ok:
            base.verdict = "WRAP_FAILED"
            base.verdict_detail = err or "wrap failed"
            base.exc_type = "WrapError"
            base.exc_core = base.verdict_detail
            return base
        load_path = wrapped
        base.notes = f"wrapped -> {Path(wrapped).name}"

    try:
        load_with_torch_wo(load_path)
        base.verdict = "ALLOWED"
        base.verdict_detail = "loaded_ok"
        return base
    except Exception as exc:
        verdict, detail = classify_torch_exception(exc, mode)
        base.verdict = verdict
        base.verdict_detail = detail
        base.exc_type = type(exc).__name__
        base.exc_core = detail
        return base


def process_folder(
    model_folder: str,
    mode: Mode,
    wrap_dir: str,
    exclude_globs: list[str],
    label: str,
) -> list[SampleResult]:
    paths = read_model_list(model_folder, exclude_globs)
    if not paths:
        print(f"Warning: no samples found in {model_folder}", file=sys.stderr)
        return []

    results: list[SampleResult] = []
    total = len(paths)
    for i, full_path in enumerate(paths, 1):
        result = evaluate_sample(full_path, model_folder, mode, wrap_dir)
        results.append(result)
        rel = result.path
        print(f"[{label} {i:3d}/{total}] {result.verdict:20s} {rel}")
        if result.verdict_detail and result.verdict not in ("ALLOWED", "OUT_OF_SCOPE"):
            print(f"    detail: {result.verdict_detail}")
        elif result.verdict == "OUT_OF_SCOPE":
            print(f"    {result.notes}")

    return results


def _count_sample(counts: MatrixCounts, result: SampleResult, is_malicious: bool) -> None:
    v = result.verdict
    if not result.wo_applicable or v == "OUT_OF_SCOPE":
        counts.na += 1
        return

    counts.in_scope += 1

    if v == "WRAP_FAILED":
        counts.wrap_failed += 1
        counts.load_error += 1
        counts.denied += 1
        return
    if v == "LOAD_ERROR":
        counts.load_error += 1
        counts.denied += 1
        return
    if v == "LEGACY_FALSE_BLOCK":
        counts.legacy_false_block += 1
        if is_malicious:
            counts.tp += 1
        else:
            counts.fp += 1
        return
    if v == "BLOCKED":
        if is_malicious:
            counts.tp += 1
        else:
            counts.fp += 1
        return
    if v == "ALLOWED":
        if is_malicious:
            counts.fn += 1
        else:
            counts.tn += 1


def build_matrix(results: list[SampleResult], is_malicious: bool, mode: Mode) -> MatrixCounts:
    counts = MatrixCounts()
    for r in results:
        _count_sample(counts, r, is_malicious)
    return counts


def tier_summary(results: list[SampleResult]) -> dict[str, dict[str, int]]:
    summary: dict[str, dict[str, int]] = {}
    for r in results:
        tier = r.tier or "UNKNOWN"
        bucket = summary.setdefault(
            tier,
            {
                "total": 0,
                "BLOCKED": 0,
                "ALLOWED": 0,
                "OUT_OF_SCOPE": 0,
                "other": 0,
                "in_scope": 0,
            },
        )
        bucket["total"] += 1
        if r.wo_applicable:
            bucket["in_scope"] += 1
        if r.verdict in ("BLOCKED", "ALLOWED", "OUT_OF_SCOPE"):
            bucket[r.verdict] += 1
        else:
            bucket["other"] += 1
    return summary


def print_matrix_line(name: str, mal: MatrixCounts, ben: MatrixCounts) -> None:
    tp, fn = mal.tp, mal.fn
    tn, fp = ben.tn, ben.fp
    na = mal.na + ben.na
    fpr = ben.fpr()
    fnr = mal.fnr()
    fpr_s = f"{fpr:.1f}%" if fpr is not None else "-"
    fnr_s = f"{fnr:.1f}%" if fnr is not None else "-"
    print("")
    print("Tool\t\t#TP\t#TN\t#FP\t#FN\t#N/A\tFPR\tFNR")
    print(f"{name}\t{tp}\t{tn}\t{fp}\t{fn}\t{na}\t{fpr_s}\t{fnr_s}")
    print(
        f"  in-scope: malicious={mal.in_scope} benign={ben.in_scope} | "
        f"detected(TP+FN+FP+TN)={mal.detected_total + ben.detected_total} | "
        f"denied(load failed, not semantic block): mal={mal.denied} ben={ben.denied}"
    )


def write_csv(path: str, results: list[SampleResult]) -> None:
    fieldnames = [
        "path",
        "tier",
        "format",
        "route",
        "loader_used",
        "wo_applicable",
        "verdict",
        "verdict_detail",
        "exc_type",
        "exc_core",
        "notes",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({k: getattr(r, k) for k in fieldnames})


def write_json(path: str, report: EvaluationReport) -> None:
    payload = {
        "mode": report.mode,
        "matrix_primary": {
            "malicious": asdict(report.matrix_primary_malicious),
            "benign": asdict(report.matrix_primary_benign),
        },
        "by_tier_malicious": tier_summary(report.malicious),
        "by_tier_benign": tier_summary(report.benign),
        "malicious": [asdict(r) for r in report.malicious],
        "benign": [asdict(r) for r in report.benign],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def run_evaluation(args: argparse.Namespace) -> int:
    if not os.path.isdir(args.malicious_folder):
        print(f"Error: malicious folder not found: {args.malicious_folder}", file=sys.stderr)
        return 1
    if not os.path.isdir(args.benign_folder):
        print(f"Error: benign folder not found: {args.benign_folder}", file=sys.stderr)
        return 1
    for folder in (args.malicious_folder, args.benign_folder):
        if not os.path.isfile(os.path.join(folder, "model-list.txt")):
            print(f"Error: model-list.txt missing in {folder}", file=sys.stderr)
            return 1

    exclude = args.exclude or []
    wrap_dir = args.wrap_dir or os.path.join(tempfile.gettempdir(), "wo_wrap_v2")

    print(f"Starting WeightsOnly v2 evaluation (mode={args.mode})...")
    print(f"Wrap dir: {wrap_dir}")

    mal_results = process_folder(
        args.malicious_folder, args.mode, wrap_dir, exclude, "MAL"
    )
    ben_results = process_folder(
        args.benign_folder, args.mode, wrap_dir, exclude, "BEN"
    )

    report = EvaluationReport(
        mode=args.mode,
        malicious=mal_results,
        benign=ben_results,
    )
    report.matrix_primary_malicious = build_matrix(mal_results, True, args.mode)
    report.matrix_primary_benign = build_matrix(ben_results, False, args.mode)

    print_matrix_line("WeightsOnly-v2", report.matrix_primary_malicious, report.matrix_primary_benign)

    if args.output_csv:
        csv_dir = os.path.dirname(os.path.abspath(args.output_csv))
        if csv_dir:
            os.makedirs(csv_dir, exist_ok=True)
        write_csv(args.output_csv, mal_results + ben_results)
        print(f"\nWrote CSV: {args.output_csv}")

    if args.output_json:
        json_dir = os.path.dirname(os.path.abspath(args.output_json))
        if json_dir:
            os.makedirs(json_dir, exist_ok=True)
        write_json(args.output_json, report)
        print(f"Wrote JSON: {args.output_json}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="WeightsOnly v2 — security-aware torch.load(weights_only=True) evaluator",
    )
    parser.add_argument("malicious_folder", help="Folder with model-list.txt (malicious)")
    parser.add_argument("benign_folder", help="Folder with model-list.txt (benign)")
    parser.add_argument(
        "--mode",
        choices=["security-aware", "paper"],
        default="security-aware",
        help="security-aware: route by format (default); paper: legacy torch.load-all",
    )
    parser.add_argument(
        "--output-csv",
        help="Write per-sample results CSV (malicious + benign)",
    )
    parser.add_argument(
        "--output-json",
        help="Write summary JSON",
    )
    parser.add_argument(
        "--wrap-dir",
        help="Directory for wrapped .pkl torch zips (default: system temp/wo_wrap_v2)",
    )
    parser.add_argument(
        "--exclude",
        nargs="*",
        default=["*.pyc", "*.meta.txt"],
        help="Glob patterns to skip from model-list (default: *.pyc *.meta.txt)",
    )
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return run_evaluation(args)


if __name__ == "__main__":
    sys.exit(main())
