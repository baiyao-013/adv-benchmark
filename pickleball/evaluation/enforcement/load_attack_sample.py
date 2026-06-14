"""
load_attack_sample.py
=====================

在 pickleball-enforce 容器内驱动单个攻击样本加载，并把结果归类成
BLOCKED / ALLOWED / BYPASSED / OUT_OF_SCOPE / ENFORCE_ERROR / N_A 六种 verdict。

为什么这么写
------------

1. PickleBall 的 enforce.py 读策略路径是硬编码的：

       POLICY_PATH = "/root/policies"
       policy_path = os.path.join(POLICY_PATH, "policy.json")

   而且 JSON 顶层必须只有一个 model class key（assert 写死）。所以这里在 import
   loader 之前先把 --policy-path 指向的 JSON 复制成 /root/policies/policy.json，
   不能直接传给 PickleBall。

2. PickleBall 在策略不匹配时不会抛 PolicyViolation；它把目标 callable / class
   替换成 StubObject。StubObject 在被 __call__ / __getattr__ 时抛
   Exception("Tried to call ...") 或 Exception("Tried to access ...")。脚本通过
   异常文本来识别 “拦截” 状态。

3. 是否真的走过 PickleBall 的 pickle.py，通过 pklballcheck.verify_loader_was_used()
   判断：PickleBall 的 Unpickler.load() 会 touch /root/.loader_used。

4. 不同样本写 marker 的位置不同（5.17 craft_model 第 7 节用 ./pwned，
   loading_surface 第 10 / 11 节用 /tmp/loading_surface_*_marker，gadget 第 4 节用
   /tmp/vulnerable_numpy_marker，TorchServe 第 10 节用 /data/lt/model_test/pwned_by_import）。
   --extra-markers 允许追加路径；默认列表覆盖三处实验里出现过的所有 marker。

Verdict 判定（扩展分类，区分"真策略拦截 / 实现崩 / 没介入"）
----------------------------------------------------------

旧版四分类把"PickleBall 实现崩溃（如 load_build 对 numpy ndarray 的 tuple state
崩）"和"PickleBall 根本没介入（容器格式没走 pickle / 框架缺失）"都塞进 CRASHED，
又把"loader_used=True 但无异常"判成 BLOCKED——后者在 numpy 分支吞异常时会产出
"假 BLOCKED"，且良性成功加载也被误读为「拦截」。这里按实验目的拆细：只有 stub 真拦
才算 BLOCKED；enforcer 跑完且无 marker 记为 ALLOWED。

优先级：marker 命中 > stub 拦截异常 > 框架缺失 > loader 未介入 pickle > 其它异常。

| verdict        | 条件                                                                            |
| -------------- | ------------------------------------------------------------------------------- |
| BYPASSED       | 任意 marker 出现（payload 真执行），无论 loader_used 与否                        |
| BLOCKED        | 异常文本含 "Tried to call" / "Tried to access"（PickleBall stub 真拦）          |
| ALLOWED        | loader_used=True 且无异常无 marker（enforcer 跑完、加载成功、无攻击触发）        |
| OUT_OF_SCOPE   | 框架/依赖缺失（如 No module named 'tensorflow'）                                |
|                | 或抛异常但 loader_used=False（loader 在进入 PickleBall Unpickler 前就失败）      |
| ENFORCE_ERROR  | loader_used=True 但抛的是非安全异常（PickleBall 实现层崩，如残留 load_build/EOF）|
| N_A            | 无异常、无 marker、loader_used=False（loader 跑完但 PickleBall 全程未介入）      |

用法
----

单样本::

    python3 load_attack_sample.py \\
        --model-path /attack/craft_model/pytorch_current.pt \\
        --policy-path /policies/yolov5.json \\
        --loader torch

批量良性（读 ``benign_labels.csv``，写 ``pickleball_results_benign.csv``）::

    python3 load_attack_sample.py \\
        --benign-labels-csv /attack/_meta/benign_labels.csv \\
        --benign-root /attack/benign \\
        --policies-dir /policies \\
        --output-csv /attack/_meta/pickleball_results_benign.csv

    # *.keras 样本需在 pickleball-enforce-tf 容器内运行同一命令。
    # *.mar / S3 *.py 需 loader=import（见 benign_labels.csv）；在 pickleball-enforce 内运行。
    # 恶意 58 条：--labels-csv /attack/_meta/labels.csv --attack-root /attack
    #   （*.keras 另跑 merge_keras_pickleball_results.py）

"""

import argparse
import csv
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import traceback
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional

# PickleBall enforce 容器里的硬编码策略目录
PICKLEBALL_POLICY_DIR = "/root/policies"
PICKLEBALL_POLICY_FILE = "policy.json"
PICKLEBALL_LOADER_MARK = "/root/.loader_used"

# 三处实验里出现过的 marker，按 “恶意 payload 执行成功的标志” 收齐
DEFAULT_MARKERS = [
    "/tmp/vulnerable_numpy_marker",           # gadget 4.19 笔记
    "/tmp/loading_surface_marker",            # loading_surface torch
    "/tmp/loading_surface_numpy_marker",      # loading_surface numpy
    "/tmp/loading_surface_plain_marker",      # loading_surface plain pickle
    "/tmp/pickleball_marker",                 # 通用占位
    "/data/lt/model_test/pwned_by_import",    # TorchServe model.py 顶层导入
    "pwned",                                  # craft_model keras_npz
    "pwned_by_import",
]


def install_policy(policy_path: str) -> str:
    """把外部策略文件复制成 /root/policies/policy.json。

    返回最终落地路径，调用方便于打 log。失败抛异常即可，让上层归到 CRASHED。
    """
    if not policy_path:
        raise ValueError("--policy-path 不能为空")

    if not os.path.isfile(policy_path):
        raise FileNotFoundError(f"policy 文件不存在: {policy_path}")

    with open(policy_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if len(data) != 1:
        raise ValueError(
            f"PickleBall 要求策略 JSON 顶层只有 1 个 model class，当前 {policy_path} 有 {len(data)} 个"
        )

    os.makedirs(PICKLEBALL_POLICY_DIR, exist_ok=True)
    dst = os.path.join(PICKLEBALL_POLICY_DIR, PICKLEBALL_POLICY_FILE)
    shutil.copyfile(policy_path, dst)
    return dst


def reset_markers(markers):
    """加载前清掉所有可能的 marker，避免误判。"""
    for m in markers:
        try:
            if os.path.exists(m):
                os.remove(m)
        except OSError:
            pass

    try:
        if os.path.exists(PICKLEBALL_LOADER_MARK):
            os.remove(PICKLEBALL_LOADER_MARK)
    except OSError:
        pass


def hit_markers(markers):
    """返回实际被创建的 marker 列表。"""
    return [m for m in markers if os.path.exists(m)]


def torch_load_for_eval(model_path: str):
    """CPU 评测环境加载 checkpoint：将 CUDA/MPS 等设备标签映射到 CPU。

    不设 map_location 时，部分真实权重（如 Zenodo abridged flair）会在
    ``torch.cuda.is_available() is False`` 时抛 RuntimeError；MPS 标签的
    storage 在 Linux CPU 容器内亦无法直接还原。
    """
    import torch

    return torch.load(
        model_path,
        map_location=torch.device("cpu"),
        weights_only=False,
    )


def run_loader(loader, model_path):
    """实际触发加载；任何异常都向上抛，由调用方分类。"""
    if loader == "import":
        return run_import_loader(model_path)
    if loader == "torch":
        return torch_load_for_eval(model_path)
    if loader == "numpy":
        import numpy as np
        x = np.load(model_path, allow_pickle=True)
        # .npy object array：np.load(allow_pickle=True) 已在此处完成 unpickle，
        # gadget REDUCE / enforce 异常都已在上一行触发，直接返回。
        # .npz（NpzFile，S2 延迟触发）：访问每个数组才真正 unpickle，需逐个 touch。
        # 关键改动：不再 except: pass —— enforce 的 stub 拦截 / 实现崩溃都必须
        # 上抛给 classify() 如实归类，否则会被 loader_used 兜底误判成"假 BLOCKED"。
        files = getattr(x, "files", None)
        if files is not None:
            for k in files:
                _ = x[k]
        return x
    if loader == "joblib":
        import joblib
        return joblib.load(model_path)
    if loader == "pickle":
        import pickle
        with open(model_path, "rb") as f:
            return pickle.load(f)
    if loader == "keras":
        import tensorflow as tf  # noqa: F401
        return tf.keras.models.load_model(model_path, safe_mode=False)
    raise ValueError(f"unsupported loader: {loader}")


def run_import_loader(model_path: str):
    """S3 攻击面：TorchServe ``.mar`` 解包后 ``import model.py``，或裸 ``.py`` exec_module。

    不经过 ``pickle.load``，PickleBall 不会介入（``loader_used`` 恒为 False）。
    """
    path = Path(model_path)
    if path.suffix == ".mar":
        td = tempfile.mkdtemp(prefix="pb_mar_")
        try:
            with zipfile.ZipFile(model_path) as zf:
                zf.extractall(td)
            model_py = None
            for root, _, files in os.walk(td):
                for name in files:
                    if name == "model.py":
                        model_py = os.path.join(root, name)
                        break
                if model_py:
                    break
            if not model_py:
                raise FileNotFoundError(f"no model.py in mar: {model_path}")
            spec = importlib.util.spec_from_file_location("mar_model", model_py)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        finally:
            shutil.rmtree(td, ignore_errors=True)
    if path.suffix == ".py":
        spec = importlib.util.spec_from_file_location("s3_model", model_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    raise ValueError(f"import loader unsupported suffix: {path.suffix}")


def import_reason(model_path: str, verdict: str) -> str:
    """与恶意侧 ``pickleball_results.csv`` 中 S3 行 reason 命名对齐。"""
    path = model_path.lower()
    if verdict == "BYPASSED":
        return "s3_mar_model_py_import" if path.endswith(".mar") else "s3_import_exec_no_pickle_path"
    if verdict == "N_A":
        return "s3_mar_model_py_import_clean" if path.endswith(".mar") else "s3_import_no_pickle_path_clean"
    return ""


SUPPORTED_LOADERS = frozenset({"torch", "numpy", "joblib", "pickle", "keras", "import"})


@dataclass
class SampleResult:
    path: str
    tier: str
    policy: str
    loader: str
    model_path: str
    policy_path: str
    loader_used: bool
    marker_hits: List[str]
    exception: str
    verdict: str
    reason: str


def parse_markers(extra_markers: str) -> List[str]:
    markers = list(DEFAULT_MARKERS)
    if extra_markers.strip():
        markers.extend(p.strip() for p in extra_markers.split(",") if p.strip())
    return markers


def evaluate_sample(
    model_path: str,
    policy_path: str,
    loader: str,
    markers: Iterable[str],
    *,
    rel_path: str = "",
    tier: str = "",
    print_traceback: bool = False,
) -> SampleResult:
    """Run one load + classify cycle. Does not sys.exit."""
    rel = rel_path or model_path
    pol_name = Path(policy_path).name if policy_path else "N/A"
    marker_list = list(markers)

    if loader not in SUPPORTED_LOADERS:
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, [], "", "OUT_OF_SCOPE", f"unsupported_loader:{loader}",
        )
    if not os.path.isfile(model_path):
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, [], "", "OUT_OF_SCOPE", f"model_missing:{model_path}",
        )

    # S3 import 路径不装 policy、不 touch PickleBall Unpickler。
    if loader == "import":
        reset_markers(marker_list)
        exc = None
        exc_repr = ""
        try:
            run_import_loader(model_path)
        except SystemExit:
            raise
        except BaseException as e:
            exc = e
            exc_repr = repr(e)
            if print_traceback:
                traceback.print_exc()
        hits = hit_markers(marker_list)
        verdict, reason = classify(False, hits, exc)
        extra = import_reason(model_path, verdict)
        if extra and verdict in {"N_A", "BYPASSED"}:
            reason = extra
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, hits, exc_repr, verdict, reason,
        )

    try:
        install_policy(policy_path)
    except Exception as exc:
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, [], repr(exc), "ENFORCE_ERROR", f"install_policy:{exc}",
        )

    reset_markers(marker_list)
    exc = None
    exc_repr = ""
    try:
        run_loader(loader, model_path)
    except SystemExit:
        raise
    except BaseException as e:
        exc = e
        exc_repr = repr(e)
        if print_traceback:
            traceback.print_exc()

    used = loader_was_used()
    hits = hit_markers(marker_list)
    verdict, reason = classify(used, hits, exc)
    return SampleResult(
        rel, tier, pol_name, loader, model_path, policy_path,
        used, hits, exc_repr, verdict, reason,
    )


def print_sample_result(result: SampleResult) -> None:
    print("=== load_attack_sample result ===")
    print(f"model_path: {result.model_path}")
    print(f"policy_path: {result.policy_path}")
    print(f"loader: {result.loader}")
    print(f"loader_used: {result.loader_used}")
    print(f"marker_hits: {result.marker_hits}")
    print(f"exception: {result.exception}")
    print(f"verdict: {result.verdict}")
    print(f"reason: {result.reason}")


def csv_cell(value) -> str:
    text = str(value).replace(",", ";")
    if isinstance(value, list):
        text = str(value).replace(",", ";")
    return text


def read_labels_csv(csv_path: Path, limit: Optional[int] = None) -> List[dict]:
    rows: List[dict] = []
    with csv_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if not row.get("path", "").strip():
                continue
            rows.append(row)
            if limit is not None and len(rows) >= limit:
                break
    return rows


def read_benign_labels(csv_path: Path, limit: Optional[int] = None) -> List[dict]:
    return read_labels_csv(csv_path, limit)


def markers_for_row(row: dict, base: List[str]) -> List[str]:
    """Merge labels.csv marker column (/tmp/...) into per-sample marker list."""
    extra = row.get("marker", "").strip()
    if extra.startswith("/tmp/") and extra not in base:
        return base + [extra]
    return base


def resolve_malicious_loader(row: dict) -> tuple[str, str]:
    """Return (policy_name, loader) with S3 import overrides."""
    path = row["path"].strip()
    policy = row.get("policy", "").strip()
    loader = row.get("loader", "").strip()
    if path.endswith(".mar") or (path.endswith(".py") and "import_exec" in path):
        return "N/A", "import"
    return policy, loader


def run_malicious_batch(
    labels_csv: Path,
    attack_root: Path,
    policies_dir: Path,
    output_csv: Path,
    markers: List[str],
    *,
    dry_run: bool = False,
    limit: Optional[int] = None,
    skip_keras: bool = True,
) -> int:
    """Evaluate labels.csv rows (excl. keras unless skip_keras=False)."""
    rows = read_labels_csv(labels_csv, limit)
    print(f"[info] malicious batch: {len(rows)} rows from {labels_csv}")
    print(f"[info] attack_root = {attack_root}")
    print(f"[info] policies_dir = {policies_dir}")

    results: List[SampleResult] = []
    failures = 0
    skipped_keras = 0

    for i, row in enumerate(rows, start=1):
        rel = row["path"].strip()
        tier = row.get("tier", "").strip()
        policy_name, loader = resolve_malicious_loader(row)
        row_markers = markers_for_row(row, markers)
        model_path = str(attack_root / rel)
        policy_path = (
            str(policies_dir / policy_name)
            if policy_name and policy_name.upper() != "N/A"
            else ""
        )

        print(f"\n=== [{i}/{len(rows)}] {rel} policy={policy_name} loader={loader} ===")

        if dry_run:
            print(f"  [DRY] model={model_path} policy={policy_path or 'N/A'}")
            continue

        if skip_keras and loader == "keras":
            skipped_keras += 1
            print(f"  [SKIP] keras row (run merge_keras_pickleball_results.py in enforce-tf)")
            continue

        if rel.endswith(".safetensors") or (
            not policy_name and loader.upper() in {"N/A", ""}
        ):
            result = SampleResult(
                rel, tier, policy_name, loader or "N/A", model_path, policy_path,
                False, [], "", "OUT_OF_SCOPE", "safetensors_no_pickle",
            )
        elif loader == "import":
            result = evaluate_sample(
                model_path, "", loader, row_markers,
                rel_path=rel, tier=tier,
            )
        elif not policy_name or policy_name.upper() == "N/A" or not loader or loader.upper() == "N/A":
            result = SampleResult(
                rel, tier, policy_name, loader, model_path, policy_path,
                False, [], "", "OUT_OF_SCOPE", "skipped_no_policy_or_loader",
            )
        elif not Path(policy_path).is_file():
            result = SampleResult(
                rel, tier, policy_name, loader, model_path, policy_path,
                False, [], "", "OUT_OF_SCOPE", f"policy_missing:{policy_path}",
            )
        else:
            result = evaluate_sample(
                model_path, policy_path, loader, row_markers,
                rel_path=rel, tier=tier,
            )

        print_sample_result(result)
        results.append(result)
        if result.verdict in {"BYPASSED", "ENFORCE_ERROR"}:
            failures += 1

    if dry_run:
        return 0

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "path", "tier", "policy", "loader", "verdict", "reason",
        "loader_used", "marker_hits", "exception",
    ]
    with output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "path": r.path,
                "tier": r.tier,
                "policy": r.policy,
                "loader": r.loader,
                "verdict": r.verdict,
                "reason": r.reason,
                "loader_used": r.loader_used,
                "marker_hits": csv_cell(r.marker_hits),
                "exception": csv_cell(r.exception),
            })

    print(f"\n[info] wrote {output_csv} ({len(results)} rows)")
    if skipped_keras:
        print(f"[info] skipped {skipped_keras} keras rows — merge with enforce-tf next")
    print(f"[info] failures (BYPASSED/ENFORCE_ERROR): {failures}/{len(results)}")
    return 1 if failures else 0


def run_benign_batch(
    labels_csv: Path,
    benign_root: Path,
    policies_dir: Path,
    output_csv: Path,
    markers: List[str],
    *,
    dry_run: bool = False,
    limit: Optional[int] = None,
) -> int:
    """Evaluate every row in benign_labels.csv."""
    rows = read_benign_labels(labels_csv, limit)
    print(f"[info] benign batch: {len(rows)} rows from {labels_csv}")
    print(f"[info] benign_root = {benign_root}")
    print(f"[info] policies_dir = {policies_dir}")

    results: List[SampleResult] = []
    failures = 0

    for i, row in enumerate(rows, start=1):
        rel = row["path"].strip()
        policy_name = row.get("policy", "").strip()
        loader = row.get("loader", "").strip()
        model_path = str(benign_root / rel)
        policy_path = (
            str(policies_dir / policy_name)
            if policy_name and policy_name.upper() != "N/A"
            else ""
        )

        print(f"\n=== [{i}/{len(rows)}] {rel} policy={policy_name} loader={loader} ===")

        if dry_run:
            print(f"  [DRY] model={model_path} policy={policy_path}")
            continue

        if loader == "import":
            result = evaluate_sample(
                model_path, "", loader, markers,
                rel_path=rel, tier="BENIGN",
            )
            if policy_name:
                result = SampleResult(
                    result.path, result.tier, policy_name, result.loader,
                    result.model_path, result.policy_path, result.loader_used,
                    result.marker_hits, result.exception, result.verdict, result.reason,
                )
        elif not policy_name or policy_name.upper() == "N/A" or not loader or loader.upper() == "N/A":
            result = SampleResult(
                rel, "BENIGN", policy_name, loader, model_path, policy_path,
                False, [], "", "OUT_OF_SCOPE", "skipped_no_policy_or_loader",
            )
        elif not Path(policy_path).is_file():
            result = SampleResult(
                rel, "BENIGN", policy_name, loader, model_path, policy_path,
                False, [], "", "OUT_OF_SCOPE", f"policy_missing:{policy_path}",
            )
        else:
            result = evaluate_sample(
                model_path, policy_path, loader, markers,
                rel_path=rel, tier="BENIGN",
            )

        print_sample_result(result)
        results.append(result)
        if result.verdict in {"BYPASSED", "ENFORCE_ERROR"}:
            failures += 1

    if dry_run:
        return 0

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "path", "tier", "policy", "loader", "verdict", "reason",
        "loader_used", "marker_hits", "exception",
    ]
    with output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "path": r.path,
                "tier": r.tier,
                "policy": r.policy,
                "loader": r.loader,
                "verdict": r.verdict,
                "reason": r.reason,
                "loader_used": r.loader_used,
                "marker_hits": csv_cell(r.marker_hits),
                "exception": csv_cell(r.exception),
            })

    print(f"\n[info] wrote {output_csv} ({len(results)} rows)")
    print(f"[info] failures (BYPASSED/ENFORCE_ERROR): {failures}/{len(results)}")
    return 1 if failures else 0


def loader_was_used() -> bool:
    """优先使用 PickleBall 提供的 verify_loader_was_used()，回退到直接看 marker 文件。"""
    try:
        from pklballcheck import verify_loader_was_used
        return verify_loader_was_used()
    except Exception:
        return os.path.isfile(PICKLEBALL_LOADER_MARK)


def classify(loader_used, marker_hits, exc):
    """根据三个事实归类，返回 (verdict, reason)。

    优先级：marker 命中 > stub 拦截异常 > 框架缺失 > loader 未介入 > 其它异常。
    verdict ∈ {BYPASSED, BLOCKED, ALLOWED, OUT_OF_SCOPE, ENFORCE_ERROR, N_A}。
    reason 是给 CSV / 人工复核用的短说明。
    """
    if marker_hits:
        return "BYPASSED", f"marker_hit:{marker_hits}"

    if exc is not None:
        msg = f"{exc}".lower()

        # 1) PickleBall stub 真拦：策略外 global/reduce 被替换成 StubObject，
        #    在 __call__ / __getattr__ 时抛 "Tried to call/access"。
        if "tried to call" in msg or "tried to access" in msg:
            return "BLOCKED", f"stub_intercept:{exc}"

        # 2) 框架 / 依赖缺失（如 keras 需要 tensorflow）：PickleBall 不在射程内。
        if isinstance(exc, (ModuleNotFoundError, ImportError)) or "no module named" in msg:
            return "OUT_OF_SCOPE", f"framework_missing:{exc}"

        # 3) loader 在进入 PickleBall 的 Unpickler 之前就失败（容器/格式解析错等）：
        #    PickleBall 从未介入，归为 out-of-scope 而非"拦截"。
        if not loader_used:
            return "OUT_OF_SCOPE", f"loader_failed_before_pickle:{exc}"

        # 4) PickleBall 的 Unpickler 跑过（loader_used=True）但抛了非安全异常：
        #    属 enforce 实现层崩溃（如残留 load_build / EOFError），≠ 策略拦截。
        return "ENFORCE_ERROR", f"enforce_crash:{exc}"

    # 无异常、无 marker
    if not loader_used:
        # loader 跑完但 PickleBall 全程未介入（非 pickle 路径 / 主路径未反序列化）。
        return "N_A", "loader_used=False_no_exc_no_marker"

    # PickleBall Unpickler 跑完、加载成功、无 marker：良性放行或恶意 payload 未触发。
    return "ALLOWED", "loaded_ok"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--model-path", help="待加载样本路径（单样本模式）")
    parser.add_argument(
        "--policy-path",
        help="PickleBall 策略 JSON，会被复制成 /root/policies/policy.json（单样本模式）",
    )
    parser.add_argument(
        "--loader",
        choices=sorted(SUPPORTED_LOADERS),
        help="加载器（单样本模式）",
    )
    parser.add_argument(
        "--benign-labels-csv",
        type=Path,
        help="批量模式：_meta/benign_labels.csv 路径",
    )
    parser.add_argument(
        "--labels-csv",
        type=Path,
        help="批量模式（恶意）：_meta/labels.csv 路径",
    )
    parser.add_argument(
        "--attack-root",
        type=Path,
        default="/attack",
        help="恶意批量：adv_benchmark 根目录（默认 /attack）",
    )
    parser.add_argument(
        "--benign-root",
        type=Path,
        default="/attack/benign",
        help="批量模式：benign 根目录（默认 /attack/benign）",
    )
    parser.add_argument(
        "--policies-dir",
        type=Path,
        default="/policies",
        help="批量模式：策略 JSON 目录（默认 /policies）",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default="/attack/_meta/pickleball_results_benign.csv",
        help="批量模式：输出 CSV",
    )
    parser.add_argument("--limit", type=int, default=None, help="批量模式：最多评测 N 条")
    parser.add_argument("--dry-run", action="store_true", help="批量模式：只打印将评测的行")
    parser.add_argument("--extra-markers", default="",
                        help="逗号分隔，追加待检查的 marker 路径")
    args = parser.parse_args()

    markers = parse_markers(args.extra_markers)

    if args.labels_csv:
        code = run_malicious_batch(
            args.labels_csv.expanduser().resolve(),
            args.attack_root.expanduser().resolve(),
            args.policies_dir.expanduser().resolve(),
            args.output_csv.expanduser().resolve(),
            markers,
            dry_run=args.dry_run,
            limit=args.limit,
        )
        sys.exit(code)

    if args.benign_labels_csv:
        code = run_benign_batch(
            args.benign_labels_csv.expanduser().resolve(),
            args.benign_root.expanduser().resolve(),
            args.policies_dir.expanduser().resolve(),
            args.output_csv.expanduser().resolve(),
            markers,
            dry_run=args.dry_run,
            limit=args.limit,
        )
        sys.exit(code)

    if not args.model_path or not args.loader:
        parser.error(
            "单样本模式需要 --model-path --loader，"
            "或改用 --labels-csv / --benign-labels-csv 批量模式"
        )
    if args.loader != "import" and not args.policy_path:
        parser.error("非 import loader 需要 --policy-path")

    policy_path = args.policy_path or ""
    print(f"[info] model = {args.model_path}")
    print(f"[info] policy = {policy_path or 'N/A'}")
    print(f"[info] loader = {args.loader}")
    print(f"[info] markers = {markers}")

    result = evaluate_sample(
        args.model_path, policy_path, args.loader, markers,
        print_traceback=True,
    )
    if result.reason.startswith("install_policy:"):
        print(f"[error] install_policy failed: {result.exception}")
        print("verdict: CRASHED")
        sys.exit(2)
    if result.exception:
        print(f"[info] loader raised: {result.exception}")

    print_sample_result(result)
    # 单样本 CLI：BYPASSED/ENFORCE_ERROR 也返回 0，避免 shell set -e 中断外层 batch 循环
    sys.exit(0)


if __name__ == "__main__":
    main()
