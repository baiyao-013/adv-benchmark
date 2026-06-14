#!/usr/bin/env python3
"""
Static scanner for the PickleBall malicious dataset.

The scanner never imports or loads model objects. It only parses pickle opcodes
from raw pickle files or pickle entries inside PyTorch-style zip archives.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import pickletools
import sys
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable


REPO_ROOT = Path.home() / "pickle_research"
DEFAULT_DATASET_ROOT = REPO_ROOT / "models" / "malicious"
DEFAULT_MODEL_LIST = DEFAULT_DATASET_ROOT / "model-list.txt"
DEFAULT_OUTPUT = REPO_ROOT / "results" / f"scan_{datetime.now():%Y%m%d_%H%M%S}.csv"

SENSITIVE_EXACT = {
    "os",
    "subprocess",
    "posix",
    "nt",
    "sys",
    "socket",
    "requests",
    "urllib",
    "urllib.request",
    "http",
    "builtins.eval",
    "builtins.exec",
    "builtins.compile",
    "builtins.__import__",
    "__builtin__.eval",
    "__builtin__.exec",
    "__builtin__.compile",
    "__builtin__.__import__",
    "importlib",
    "runpy",
    "pty",
    "commands",
    "shutil",
    "webbrowser",
    "bdb",
    "pdb",
    "code",
    "codeop",
    "pickle.find_class",
}

SENSITIVE_PREFIXES = tuple(f"{name}." for name in SENSITIVE_EXACT)

SAFE_EXACT = {
    "torch._utils",
    "torch.storage",
    "torch._tensor",
    "torch.serialization",
    "numpy.core.multiarray",
    "numpy.dtype",
    "collections.OrderedDict",
    "collections.defaultdict",
    "_codecs.encode",
}

SAFE_PREFIXES = (
    "torch._utils.",
    "torch.storage.",
    "torch.nn.",
    "torch._tensor.",
    "torch.serialization.",
)

PICKLE_ENTRY_SUFFIXES = (".pkl", ".pickle")
MODEL_SUFFIXES = {
    ".bin": "pytorch",
    ".pt": "pytorch",
    ".pth": "pytorch",
    ".pkl": "pickle",
    ".pickle": "pickle",
    ".joblib": "joblib",
    ".npy": "numpy",
    ".npz": "numpy",
    ".keras": "keras",
    ".mar": "torchserve",
}


@dataclass
class ScanResult:
    globals_seen: set[str] = field(default_factory=set)
    sensitive_imports: set[str] = field(default_factory=set)
    suspicious_signals: set[str] = field(default_factory=set)
    parse_errors: list[str] = field(default_factory=list)
    pickle_streams: int = 0
    opcode_count: int = 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Statically scan PickleBall model files with pickletools."
    )
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=DEFAULT_DATASET_ROOT,
        help=f"Dataset root containing model-list.txt (default: {DEFAULT_DATASET_ROOT})",
    )
    parser.add_argument(
        "--model-list",
        type=Path,
        default=DEFAULT_MODEL_LIST,
        help=f"Model list with one relative path per line (default: {DEFAULT_MODEL_LIST})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"CSV output path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Scan only the first N entries for a dry run.",
    )
    parser.add_argument(
        "--include-missing",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include model-list entries whose files are missing (default: true).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional explicit model paths. Relative paths are resolved under dataset-root.",
    )
    return parser.parse_args()


def is_sensitive(symbol: str) -> bool:
    return symbol in SENSITIVE_EXACT or symbol.startswith(SENSITIVE_PREFIXES)


def is_safe(symbol: str) -> bool:
    return symbol in SAFE_EXACT or symbol.startswith(SAFE_PREFIXES)


def normalize_global_arg(arg: object) -> str | None:
    if not isinstance(arg, str):
        return None
    text = arg.strip()
    if not text:
        return None
    parts = text.split()
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    return text.replace(" ", ".")


def infer_library(path: str) -> str:
    parts = Path(path).parts
    if "synthetic" in parts:
        idx = parts.index("synthetic")
        if idx + 1 < len(parts):
            return parts[idx + 1]
    suffix = Path(path).suffix.lower()
    return MODEL_SUFFIXES.get(suffix, "unknown")


def read_model_paths(args: argparse.Namespace) -> list[str]:
    if args.paths:
        return [str(Path(path)) for path in args.paths]

    if not args.model_list.exists():
        raise FileNotFoundError(f"model list not found: {args.model_list}")

    paths: list[str] = []
    with args.model_list.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            paths.append(line)
            if args.limit is not None and len(paths) >= args.limit:
                break
    return paths


def resolve_model_path(dataset_root: Path, listed_path: str) -> Path:
    path = Path(listed_path).expanduser()
    if path.is_absolute():
        return path
    return dataset_root / path


def split_concatenated_pickle_streams(data: bytes) -> list[tuple[int, bytes]]:
    """Split PyTorch legacy torch.save blobs (multiple pickle streams back-to-back)."""
    streams: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data) and data[offset : offset + 1] == b"\x80":
        sub = data[offset:]
        end: int | None = None
        try:
            for _opcode, _arg, pos in pickletools.genops(io.BytesIO(sub)):
                if _opcode.name == "STOP":
                    end = pos + 1
                    break
        except Exception:
            break
        if end is None or end <= 0:
            break
        streams.append((offset, sub[:end]))
        offset += end
    return streams


def iter_pickle_stream_chunks(label: str, payload: bytes) -> Iterable[tuple[str, bytes]]:
    split = split_concatenated_pickle_streams(payload)
    if not split:
        yield label, payload
        return
    if len(split) == 1:
        yield label, split[0][1]
        return
    for idx, (off, chunk) in enumerate(split):
        yield f"{label}@stream{idx}@{off}", chunk


def iter_pickle_streams(path: Path) -> Iterable[tuple[str, bytes]]:
    try:
        with zipfile.ZipFile(path) as archive:
            entries = [
                name
                for name in archive.namelist()
                if Path(name).name == "data.pkl"
                or Path(name).suffix.lower() in PICKLE_ENTRY_SUFFIXES
            ]
            for name in entries:
                yield from iter_pickle_stream_chunks(name, archive.read(name))
            return
    except zipfile.BadZipFile:
        pass

    yield from iter_pickle_stream_chunks(path.name, path.read_bytes())


def track_string(stack: list[object], arg: object) -> None:
    if isinstance(arg, bytes):
        try:
            stack.append(arg.decode("utf-8"))
        except UnicodeDecodeError:
            stack.append(arg.decode("latin1", errors="replace"))
    elif isinstance(arg, str):
        stack.append(arg)
    else:
        stack.append(arg)


def scan_pickle_stream(label: str, payload: bytes, result: ScanResult) -> None:
    result.pickle_streams += 1
    stack: list[object] = []
    last_global: str | None = None

    try:
        ops = pickletools.genops(io.BytesIO(payload))
        for opcode, arg, _pos in ops:
            result.opcode_count += 1
            name = opcode.name

            if name in {"GLOBAL", "INST"}:
                symbol = normalize_global_arg(arg)
                if symbol:
                    result.globals_seen.add(symbol)
                    if is_sensitive(symbol):
                        result.sensitive_imports.add(symbol)
                    last_global = symbol
                continue

            if name == "STACK_GLOBAL":
                module = stack.pop() if stack else None
                attr = stack.pop() if stack else None
                if isinstance(module, str) and isinstance(attr, str):
                    symbol = f"{attr}.{module}"
                    result.globals_seen.add(symbol)
                    if is_sensitive(symbol):
                        result.sensitive_imports.add(symbol)
                    last_global = symbol
                else:
                    result.suspicious_signals.add("STACK_GLOBAL_unresolved")
                    last_global = None
                continue

            if name in {
                "SHORT_BINUNICODE",
                "BINUNICODE",
                "BINUNICODE8",
                "UNICODE",
                "STRING",
                "SHORT_BINSTRING",
                "BINSTRING",
            }:
                track_string(stack, arg)
                continue

            if name in {"EMPTY_TUPLE", "TUPLE", "TUPLE1", "TUPLE2", "TUPLE3"}:
                stack.clear()
                continue

            if name == "REDUCE":
                if last_global and is_sensitive(last_global):
                    result.suspicious_signals.add(f"REDUCE_after_sensitive:{last_global}")
                last_global = None
                continue

            if name == "MEMOIZE":
                continue

            if name in {"EXT1", "EXT2", "EXT4", "OBJ", "NEWOBJ_EX"}:
                result.suspicious_signals.add(name)
    except Exception as exc:  # pickletools can fail on truncated or non-pickle payloads.
        result.parse_errors.append(f"{label}: {type(exc).__name__}: {exc}")


def scan_model(path: Path) -> ScanResult:
    result = ScanResult()
    for label, payload in iter_pickle_streams(path):
        scan_pickle_stream(label, payload, result)

    if result.pickle_streams == 0:
        result.suspicious_signals.add("no_pickle_stream_found")
    if path.stat().st_size < 1024:
        result.suspicious_signals.add("small_file_lt_1kb")
    elif path.stat().st_size < 1024 * 1024:
        result.suspicious_signals.add("small_file_lt_1mb")
    if result.parse_errors:
        result.suspicious_signals.add("parse_error")

    unknown_globals = {
        symbol
        for symbol in result.globals_seen
        if not is_sensitive(symbol) and not is_safe(symbol)
    }
    if unknown_globals:
        result.suspicious_signals.add("unknown_globals")

    return result


def verdict_for(result: ScanResult) -> str:
    if result.sensitive_imports and result.suspicious_signals:
        return "MALICIOUS_CONFIRMED"
    if not result.sensitive_imports and not result.suspicious_signals:
        return "BENIGN_SUSPECT"
    return "NEEDS_REVIEW"


def as_cell(values: Iterable[str]) -> str:
    return ";".join(sorted(values))


def write_report(args: argparse.Namespace, model_paths: list[str]) -> dict[str, int]:
    args.output.parent.mkdir(parents=True, exist_ok=True)
    counts = {
        "total": 0,
        "missing": 0,
        "MALICIOUS_CONFIRMED": 0,
        "BENIGN_SUSPECT": 0,
        "NEEDS_REVIEW": 0,
    }

    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "path",
                "library",
                "file_size",
                "all_globals",
                "sensitive_imports",
                "suspicious_signals",
                "verdict",
            ],
        )
        writer.writeheader()

        for listed_path in model_paths:
            counts["total"] += 1
            full_path = resolve_model_path(args.dataset_root, listed_path)
            library = infer_library(listed_path)

            if not full_path.exists():
                counts["missing"] += 1
                if args.include_missing:
                    writer.writerow(
                        {
                            "path": listed_path,
                            "library": library,
                            "file_size": "",
                            "all_globals": "",
                            "sensitive_imports": "",
                            "suspicious_signals": "missing_file",
                            "verdict": "MISSING",
                        }
                    )
                continue

            result = scan_model(full_path)
            verdict = verdict_for(result)
            counts[verdict] += 1
            writer.writerow(
                {
                    "path": listed_path,
                    "library": library,
                    "file_size": full_path.stat().st_size,
                    "all_globals": as_cell(result.globals_seen),
                    "sensitive_imports": as_cell(result.sensitive_imports),
                    "suspicious_signals": as_cell(result.suspicious_signals),
                    "verdict": verdict,
                }
            )

    return counts


def main() -> int:
    args = parse_args()
    try:
        model_paths = read_model_paths(args)
        counts = write_report(args, model_paths)
    except Exception as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(f"[+] wrote CSV: {args.output}")
    print(json.dumps(counts, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
