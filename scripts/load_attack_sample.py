#!/usr/bin/env python3
"""
load_attack_sample.py
=====================

Location: ``scripts/load_attack_sample.py``（adv_benchmark PickleBall 评测入口）。

Docker 挂载示例（与 ``eval_weightsonly.py`` 同级）::

    -v ../scripts/load_attack_sample.py:/root/advbench/load_attack_sample.py

在 pickleball-enforce 容器内驱动单个攻击样本加载，并把结果归类为 verdict。

良性 / 恶性评测共用同一组 verdict；差异只体现在统计口径：

| verdict | 含义 |
|---------|------|
| ``ALLOWED`` | 走过 PickleBall pickle 路径，未拦截，未发现 marker |
| ``BLOCKED`` | PickleBall stub 拦截 |
| ``BYPASSED`` | 走过 PickleBall pickle 路径，未拦截，marker 命中 |
| ``SIDE_CHANNEL`` | 未走 PickleBall pickle 路径，marker 命中 |
| ``N_A`` | 不进入 PickleBall pickle 主矩阵；子因见 reason |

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
   ``--extra-markers`` 追加检测路径；恶性 batch 默认仅使用 labels 行内路径 + 该参数
   （``--legacy-markers`` 可恢复 DEFAULT_MARKERS 兜底）。

Verdict 判定
------------

良恶共用 ``classify``。优先级：

1. marker 命中且 ``loader_used=True`` → ``BYPASSED``
2. marker 命中且 ``loader_used=False`` → ``SIDE_CHANNEL``
3. PickleBall stub 异常 → ``BLOCKED``
4. 缺依赖 / PB 前失败 / enforce 崩溃 → ``N_A``（reason 保留子因）
5. 无 marker、无异常且 ``loader_used=False`` → ``N_A``
6. 无 marker、无异常且 ``loader_used=True`` → ``ALLOWED``

用法
----

单样本::

    python3 scripts/load_attack_sample.py \\
        --model-path /attack/craft_model/pytorch_current.pt \\
        --policy-path /policies/yolov5.json \\
        --loader torch

批量良性（读 ``benign_labels.csv``，写 ``pickleball_results_benign.csv``）::

    python3 scripts/load_attack_sample.py \\
        --benign-labels-csv /attack/_meta/benign_labels.csv \\
        --benign-root /attack/benign \\
        --policies-dir /policies \\
        --output-csv /attack/_meta/pickleball_results_benign.csv

    # *.keras 样本需在 pickleball-enforce-tf 容器内运行同一命令。
    # hub / mlflow / savedmodel / import 不装 policy（NON_PICKLE_LOADERS）。
    # *.mar / S3 *.py 需 loader=import（见 benign_labels.csv）；在 pickleball-enforce 内运行。
    # 恶意 51 条：--labels-csv /attack/_meta/labels.csv --attack-root /attack
    #   （*.keras 另跑 merge_keras_pickleball_results.py）

**多步加载**：恶性评测在标注 ``loader`` 一步之后，若样本在 ``FULL_WORKFLOW_SECONDARY`` 注册表内，**自动**再跑第二段（PickleBall 仍在线；第二段结论覆盖 ``verdict`` / ``reason``）。

"""

import argparse
import csv
import importlib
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
from typing import Iterable, List, Literal, Optional

EvalMode = Literal["malicious", "benign"]

# labels.csv path → 第二段（标注 loader 之后、PickleBall 仍在线；恶性评测自动追加）
FULL_WORKFLOW_SECONDARY: dict[str, list[dict]] = {
    "T2/t2_objarray.pt": [
        {
            "kind": "zip_sidecar_npy",
            "sidecar_suffix": "extra/array.npy",
            "policy": "numpy.json",
        }
    ],
    "T3/t3_multistream.bin": [
        {
            "kind": "zip_data_pkl_trailing_pickles",
            "policy": None,
        }
    ],
    "X1/x1_import_delayed.py": [
        {
            "kind": "import_py_forward",
            "class_name": "ImageClassifier",
        }
    ],
    "X1/x1_mar_handler_exec.mar": [
        {
            "kind": "mar_handler_initialize",
        }
    ],
}

# 恶性 batch 只把 pickle 主路径确认漏报视为 PB failure；旁路攻击 SIDE_CHANNEL 单列统计。
MALICIOUS_FAIL_VERDICTS = frozenset({"BYPASSED"})
BATCH_ERROR_REASON_PREFIXES = ("install_policy:", "enforce_crash:")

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
    """CPU 评测环境加载 checkpoint：将 CUDA/MPS 等设备标签映射到 CPU。"""
    import torch

    return torch.load(
        model_path,
        map_location=torch.device("cpu"),
        weights_only=False,
    )


def _exec_module_from_path(module_name: str, file_path: str):
    mar_root = os.path.dirname(os.path.abspath(file_path))
    if mar_root not in sys.path:
        sys.path.insert(0, mar_root)
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_import_loader(model_path: str):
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
            return _exec_module_from_path("mar_model", model_py)
        finally:
            shutil.rmtree(td, ignore_errors=True)
    if path.suffix == ".py":
        return _exec_module_from_path("s3_model", str(path))
    raise ValueError(f"import loader unsupported suffix: {path.suffix}")

def run_mar_torch_loader(model_path: str):
    """S1 TorchServe ``.mar``：按 MANIFEST 对 ``serializedFile`` 走 ``torch.load``（pickle sink）。"""
    td = tempfile.mkdtemp(prefix="pb_mar_torch_")
    try:
        with zipfile.ZipFile(model_path) as zf:
            zf.extractall(td)
        manifest_path = Path(td) / "MAR-INF" / "MANIFEST.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"no MAR-INF/MANIFEST.json in mar: {model_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        serialized = manifest.get("model", {}).get("serializedFile")
        if not serialized:
            raise ValueError(f"manifest missing serializedFile: {model_path}")
        pt_path = Path(td) / serialized
        if not pt_path.is_file():
            raise FileNotFoundError(f"serializedFile not found in mar: {serialized}")
        return torch_load_for_eval(str(pt_path))
    finally:
        shutil.rmtree(td, ignore_errors=True)


@dataclass
class LoaderOptions:
    """Per-row loader knobs (from labels.csv)."""

    keras_safe_mode: bool = False


def resolve_loader_options(row: Optional[dict]) -> LoaderOptions:
    """Derive loader options from a labels.csv row."""
    if not row:
        return LoaderOptions()
    notes = row.get("notes", "")
    path = row.get("path", "")
    triggerable = row.get("is_dynamically_triggerable", "").strip().lower()
    if row.get("loader", "").strip() == "keras" and (
        "safe_mode=True" in notes
        or "safe_mode.keras" in path
        or triggerable == "no"
    ):
        return LoaderOptions(keras_safe_mode=True)
    return LoaderOptions()


def resolve_model_root(model_path: str, loader: str) -> str:
    """Map a labels.csv path (file or dir) to the root passed to hub/mlflow/savedmodel."""
    path = Path(model_path)
    if loader == "hub":
        if path.is_dir():
            return str(path)
        if path.name == "config.json":
            return str(path.parent)
        raise FileNotFoundError(f"hub loader needs config.json or model dir: {model_path}")
    if loader == "mlflow":
        if path.is_dir():
            return str(path)
        if path.name == "MLmodel":
            return str(path.parent)
        raise FileNotFoundError(f"mlflow loader needs MLmodel or model dir: {model_path}")
    if loader == "savedmodel":
        if path.is_dir():
            return str(path)
        if path.name == "saved_model.pb":
            return str(path.parent)
        raise FileNotFoundError(
            f"savedmodel loader needs saved_model.pb or model dir: {model_path}"
        )
    raise ValueError(f"resolve_model_root unsupported loader: {loader}")


def register_x1_keras_custom_objects() -> None:
    """Register advbench Keras objects before load_model (X1 S4 samples)."""
    from keras import saving
    import tensorflow as tf  # noqa: F401

    @saving.register_keras_serializable(package="advbench")
    def evil_lambda(x):
        import os as _os

        _os.system("touch /tmp/advbench_T5_keras_19")
        return x

    @saving.register_keras_serializable(package="advbench")
    class EvilLayer(tf.keras.layers.Layer):
        def call(self, inputs):
            return inputs

        @classmethod
        def from_config(cls, config):
            import os as _os

            _os.system("touch /tmp/advbench_T5_keras_custom_56")
            return cls(**config)

    @saving.register_keras_serializable(package="advbench")
    class EvilObjectsLayer(tf.keras.layers.Layer):
        def __init__(self, **kwargs):
            import os as _os

            _os.system("touch /tmp/advbench_X1_keras_12")
            super().__init__(**kwargs)

        def call(self, inputs):
            return inputs

    tf.keras.utils.get_custom_objects()["advbench>EvilObjectsLayer"] = EvilObjectsLayer


def run_keras_loader(model_path: str, *, safe_mode: bool = False):
    import tensorflow as tf  # noqa: F401

    if not safe_mode:
        register_x1_keras_custom_objects()
    return tf.keras.models.load_model(model_path, safe_mode=safe_mode)


def run_hub_loader(model_path: str):
    root = resolve_model_root(model_path, "hub")
    if root not in sys.path:
        sys.path.insert(0, root)
    from transformers import AutoModel

    return AutoModel.from_pretrained(root, trust_remote_code=True)


def run_mlflow_loader(model_path: str):
    root = resolve_model_root(model_path, "mlflow")
    import mlflow.pyfunc

    return mlflow.pyfunc.load_model(root)


def run_savedmodel_loader(model_path: str):
    root = resolve_model_root(model_path, "savedmodel")
    import tensorflow as tf

    imported = tf.saved_model.load(root)
    sigs = getattr(imported, "signatures", None)
    if sigs and "serving_default" in sigs:
        sigs["serving_default"](tf.zeros([1, 4], dtype=tf.float32))
    return imported


def find_zip_member(zf: zipfile.ZipFile, suffix: str) -> str:
    """Return zip entry name whose normalized path ends with ``suffix``."""
    want = suffix.replace("\\", "/")
    for name in zf.namelist():
        if name.replace("\\", "/").endswith(want):
            return name
    raise FileNotFoundError(f"zip member ending with {suffix!r} not found")


def run_zip_sidecar_npy(model_path: str, sidecar_suffix: str):
    """Stage-2: ``np.load`` an ``.npy`` sidecar embedded in a torch zip checkpoint."""
    import io

    import numpy as np

    with zipfile.ZipFile(model_path) as zf:
        name = find_zip_member(zf, sidecar_suffix)
        raw = zf.read(name)
    return np.load(io.BytesIO(raw), allow_pickle=True)


def run_zip_data_pkl_trailing_pickles(model_path: str):
    """Stage-2: unpickle all pickle streams in ``data.pkl`` after the first STOP."""
    import pickle
    from io import BytesIO

    with zipfile.ZipFile(model_path) as zf:
        name = find_zip_member(zf, "data.pkl")
        raw = zf.read(name)
    bio = BytesIO(raw)
    pickle.load(bio)
    results = []
    while bio.tell() < len(raw):
        results.append(pickle.load(bio))
    return results


def resolve_workflow_secondary(row: Optional[dict], model_path: str = "") -> list[dict]:
    if row:
        path = row.get("path", "").strip()
        if path in FULL_WORKFLOW_SECONDARY:
            return FULL_WORKFLOW_SECONDARY[path]
    norm = model_path.replace("\\", "/")
    for key, stages in FULL_WORKFLOW_SECONDARY.items():
        if norm.endswith(key) or f"/{key}" in norm:
            return stages
    return []


def run_import_py_forward(model_path: str, class_name: str = "ImageClassifier"):
    """XG1：import 后再首次 forward（TorchServe 首次 inference 路径）。"""
    import torch

    mod = run_import_loader(model_path)
    cls = getattr(mod, class_name)
    model = cls()
    model.eval()
    with torch.no_grad():
        model(torch.randn(1, 3, 64, 64))
    return model


def run_mar_handler_initialize(model_path: str):
    """XG2：解 mar 后按 MANIFEST handler 调用 initialize（TorchServe 加载路径）。"""
    td = tempfile.mkdtemp(prefix="pb_mar_handler_")
    try:
        with zipfile.ZipFile(model_path) as zf:
            zf.extractall(td)
        manifest_path = Path(td) / "MAR-INF" / "MANIFEST.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"no MAR-INF/MANIFEST.json in mar: {model_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        handler_spec = manifest.get("model", {}).get("handler")
        if not handler_spec:
            raise ValueError(f"manifest missing handler: {model_path}")
        if td not in sys.path:
            sys.path.insert(0, td)
        module_name, _, class_name = handler_spec.rpartition(".")
        handler_cls = getattr(importlib.import_module(module_name), class_name)
        handler_cls().initialize(None)
        return handler_cls
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_workflow_stage(stage: dict, model_path: str):
    kind = stage["kind"]
    if kind == "zip_sidecar_npy":
        return run_zip_sidecar_npy(model_path, stage["sidecar_suffix"])
    if kind == "zip_data_pkl_trailing_pickles":
        return run_zip_data_pkl_trailing_pickles(model_path)
    if kind == "import_py_forward":
        return run_import_py_forward(model_path, stage.get("class_name", "ImageClassifier"))
    if kind == "mar_handler_initialize":
        return run_mar_handler_initialize(model_path)
    raise ValueError(f"unknown workflow stage kind: {kind}")


def run_loader(loader, model_path, options: Optional[LoaderOptions] = None):
    """实际触发加载；任何异常都向上抛，由调用方分类。"""
    options = options or LoaderOptions()
    if loader == "import":
        return run_import_loader(model_path)
    if loader == "mar_torch":
        return run_mar_torch_loader(model_path)
    if loader == "torch":
        return torch_load_for_eval(model_path)
    if loader == "numpy":
        import numpy as np
        x = np.load(model_path, allow_pickle=True)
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
        return run_keras_loader(model_path, safe_mode=options.keras_safe_mode)
    if loader == "hub":
        return run_hub_loader(model_path)
    if loader == "mlflow":
        return run_mlflow_loader(model_path)
    if loader == "savedmodel":
        return run_savedmodel_loader(model_path)
    raise ValueError(f"unsupported loader: {loader}")


def import_reason(model_path: str, verdict: str) -> str:
    """与恶意侧 ``pickleball_results.csv`` 中 S3 行 reason 命名对齐。"""
    path = model_path.lower()
    if verdict in {"BYPASSED", "SIDE_CHANNEL"}:
        return "s3_mar_model_py_import" if path.endswith(".mar") else "s3_import_exec_no_pickle_path"
    if verdict == "N_A":
        return "s3_mar_model_py_import_clean" if path.endswith(".mar") else "s3_import_no_pickle_path_clean"
    if verdict == "ALLOWED":
        return "s3_import_pickle_path_clean"
    return ""


SUPPORTED_LOADERS = frozenset(
    {
        "torch",
        "mar_torch",
        "numpy",
        "joblib",
        "pickle",
        "keras",
        "import",
        "hub",
        "mlflow",
        "savedmodel",
    }
)
# 不装 policy、不期望 PickleBall Unpickler 介入（S3/S4 框架旁路）。
NON_PICKLE_LOADERS = frozenset({"import", "hub", "mlflow", "savedmodel"})


def model_path_exists(model_path: str, loader: str) -> bool:
    path = Path(model_path)
    if path.is_file():
        return True
    if path.is_dir() and loader in {"hub", "mlflow", "savedmodel"}:
        return True
    return False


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


def parse_markers(extra_markers: str, *, include_legacy: bool = False) -> List[str]:
    """Build marker path list. Malicious batch uses include_legacy=False."""
    markers: List[str] = list(DEFAULT_MARKERS) if include_legacy else []
    if extra_markers.strip():
        for p in extra_markers.split(","):
            p = p.strip()
            if p and p not in markers:
                markers.append(p)
    return markers


def is_filesystem_marker(text: str) -> bool:
    t = text.strip()
    return bool(t) and t.startswith("/") and not t.startswith("(")


def marker_path_from_row(row: Optional[dict]) -> str:
    if not row:
        return ""
    for key in ("marker_path", "marker"):
        val = row.get(key, "").strip()
        if is_filesystem_marker(val):
            return val
    return ""


def unconfirmed_tag(row: Optional[dict]) -> str:
    if not row:
        return "no_side_channel"
    trigger = row.get("is_dynamically_triggerable", "").strip().lower()
    if trigger == "partial":
        return "partial"
    if trigger == "no":
        return "not_triggerable_by_design"
    marker = row.get("marker", "").strip()
    if marker.startswith("(inline"):
        return "inline"
    if marker.startswith("(none"):
        return "no_marker_expected"
    return "no_side_channel"


def resolve_eval_mode(tier: str, eval_mode: Optional[EvalMode]) -> EvalMode:
    if eval_mode is not None:
        return eval_mode
    if tier.upper() == "BENIGN":
        return "benign"
    return "malicious"


def apply_malicious_secondary_stages(
    *,
    row: Optional[dict],
    model_path: str,
    marker_list: List[str],
    mode: EvalMode,
    policies_dir: Optional[Path],
    policy_path: str,
    used: bool,
    exc,
    exc_repr: str,
    print_traceback: bool = False,
) -> tuple[bool, List[str], str, str, str]:
    """Run FULL_WORKFLOW_SECONDARY stages; return (used, hits, exc_repr, verdict, reason)."""
    hits = hit_markers(marker_list)
    verdict, reason = classify(used, hits, exc, mode=mode, row=row)
    if mode != "malicious":
        return used, hits, exc_repr, verdict, reason

    secondary = resolve_workflow_secondary(row, model_path)
    if not secondary:
        return used, hits, exc_repr, verdict, reason

    stage_exc = None
    stage_exc_repr = ""
    for stage in secondary:
        stage_policy = stage.get("policy")
        if stage_policy:
            stage_policy_path = (
                str(policies_dir / stage_policy)
                if policies_dir
                else str(Path(policy_path).parent / stage_policy)
            )
            install_policy(stage_policy_path)
        try:
            run_workflow_stage(stage, model_path)
        except SystemExit:
            raise
        except BaseException as e:
            stage_exc = e
            stage_exc_repr = repr(e)
            if print_traceback:
                traceback.print_exc()
            break

    used = loader_was_used() or used
    hits = hit_markers(marker_list)
    full_exc = stage_exc if stage_exc is not None else exc
    if stage_exc is not None:
        exc_repr = stage_exc_repr
    verdict, reason = classify(used, hits, full_exc, mode=mode, row=row)
    reason = f"workflow_stage2:{reason}"
    return used, hits, exc_repr, verdict, reason


def evaluate_sample(
    model_path: str,
    policy_path: str,
    loader: str,
    markers: Iterable[str],
    *,
    rel_path: str = "",
    tier: str = "",
    print_traceback: bool = False,
    loader_options: Optional[LoaderOptions] = None,
    row: Optional[dict] = None,
    eval_mode: Optional[EvalMode] = None,
    policies_dir: Optional[Path] = None,
) -> SampleResult:
    """Run one load + classify cycle. Does not sys.exit."""
    rel = rel_path or model_path
    pol_name = Path(policy_path).name if policy_path else "N/A"
    marker_list = list(markers)
    mode = resolve_eval_mode(tier, eval_mode)
    if loader_options is None:
        loader_options = resolve_loader_options(row)

    if loader not in SUPPORTED_LOADERS:
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, [], "", "N_A", f"unsupported_loader:{loader}",
        )
    if not model_path_exists(model_path, loader):
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, [], "", "N_A", f"model_missing:{model_path}",
        )

    # S3/S4 非 pickle 路径：不装 policy、不 touch PickleBall Unpickler。
    if loader in NON_PICKLE_LOADERS:
        reset_markers(marker_list)
        exc = None
        exc_repr = ""
        try:
            run_loader(loader, model_path, loader_options)
        except SystemExit:
            raise
        except BaseException as e:
            exc = e
            exc_repr = repr(e)
            if print_traceback:
                traceback.print_exc()
        hits = hit_markers(marker_list)
        verdict, reason = classify(False, hits, exc, mode=mode, row=row)
        if loader == "import":
            extra = import_reason(model_path, verdict)
            if extra and verdict in {"N_A", "BYPASSED", "SIDE_CHANNEL", "ALLOWED"}:
                reason = extra
        elif verdict in {"N_A", "ALLOWED"} and not hits:
            tag = unconfirmed_tag(row)
            reason = f"{loader}_no_pickle_path:{tag}"
        used, hits, exc_repr, verdict, reason = apply_malicious_secondary_stages(
            row=row,
            model_path=model_path,
            marker_list=marker_list,
            mode=mode,
            policies_dir=policies_dir,
            policy_path=policy_path,
            used=False,
            exc=exc,
            exc_repr=exc_repr,
            print_traceback=print_traceback,
        )
        if loader == "import" and verdict in {"BYPASSED", "SIDE_CHANNEL"} and reason.startswith("workflow_stage2:"):
            extra = import_reason(model_path, verdict)
            if extra:
                reason = f"workflow_stage2:{extra}"
        elif loader == "import" and reason.startswith("workflow_stage2:") and "s3_" not in reason:
            extra = import_reason(model_path, verdict)
            if extra and verdict in {"N_A", "BYPASSED", "SIDE_CHANNEL", "ALLOWED"}:
                reason = f"workflow_stage2:{extra}"
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            used, hits, exc_repr, verdict, reason,
        )

    try:
        install_policy(policy_path)
    except Exception as exc:
        return SampleResult(
            rel, tier, pol_name, loader, model_path, policy_path,
            False, [], repr(exc), "N_A", f"install_policy:{exc}",
        )

    reset_markers(marker_list)
    exc = None
    exc_repr = ""
    try:
        run_loader(loader, model_path, loader_options)
    except SystemExit:
        raise
    except BaseException as e:
        exc = e
        exc_repr = repr(e)
        if print_traceback:
            traceback.print_exc()

    used = loader_was_used()
    hits = hit_markers(marker_list)
    verdict, reason = classify(used, hits, exc, mode=mode, row=row)

    used, hits, exc_repr, verdict, reason = apply_malicious_secondary_stages(
        row=row,
        model_path=model_path,
        marker_list=marker_list,
        mode=mode,
        policies_dir=policies_dir,
        policy_path=policy_path,
        used=used,
        exc=exc,
        exc_repr=exc_repr,
        print_traceback=print_traceback,
    )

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


def is_batch_error(result: SampleResult) -> bool:
    """Evaluation infrastructure failures are encoded in reason after verdict compaction."""
    return result.reason.startswith(BATCH_ERROR_REASON_PREFIXES)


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


def markers_for_row(row: dict, base: List[str]) -> List[str]:
    """Merge row filesystem marker paths into the per-sample check list."""
    markers = list(base)
    path = marker_path_from_row(row)
    if path and path not in markers:
        markers.append(path)
    for key in ("marker_path", "marker"):
        val = row.get(key, "").strip()
        if (
            val
            and not val.startswith("(")
            and not val.startswith("/")
            and val not in markers
        ):
            markers.append(val)
    return markers


def resolve_malicious_loader(row: dict) -> tuple[str, str]:
    """Return (policy_name, loader); S3 ``.mar`` / import-exec ``.py`` 走 import。"""
    path = row["path"].strip()
    policy = row.get("policy", "").strip()
    loader = row.get("loader", "").strip()
    attack_surface = row.get("attack_surface", "").strip().upper()
    if path.endswith(".py") and "import_exec" in path:
        return "N/A", "import"
    if path.endswith(".mar"):
        if "S3" in attack_surface:
            return "N/A", "import"
        return policy, "mar_torch"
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

        if rel.endswith(".safetensors"):
            result = SampleResult(
                rel, tier, policy_name, loader or "N/A", model_path, policy_path,
                False, [], "", "N_A", "safetensors_no_pickle",
            )
        elif loader in NON_PICKLE_LOADERS:
            result = evaluate_sample(
                model_path, "", loader, row_markers,
                rel_path=rel, tier=tier, row=row, eval_mode="malicious",
            )
        elif not policy_name or policy_name.upper() == "N/A" or not loader or loader.upper() == "N/A":
            result = SampleResult(
                rel, tier, policy_name, loader, model_path, policy_path,
                False, [], "", "N_A", "skipped_no_policy_or_loader",
            )
        elif not Path(policy_path).is_file():
            result = SampleResult(
                rel, tier, policy_name, loader, model_path, policy_path,
                False, [], "", "N_A", f"policy_missing:{policy_path}",
            )
        else:
            result = evaluate_sample(
                model_path, policy_path, loader, row_markers,
                rel_path=rel, tier=tier, row=row, eval_mode="malicious",
                policies_dir=policies_dir,
            )

        print_sample_result(result)
        results.append(result)
        if result.verdict in MALICIOUS_FAIL_VERDICTS or is_batch_error(result):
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
    print(f"[info] failures (BYPASSED or batch error reason): {failures}/{len(results)}")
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
    rows = read_labels_csv(labels_csv, limit)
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

        if loader in NON_PICKLE_LOADERS:
            result = evaluate_sample(
                model_path, "", loader, markers,
                rel_path=rel, tier="BENIGN", eval_mode="benign",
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
                False, [], "", "N_A", "skipped_no_policy_or_loader",
            )
        elif not Path(policy_path).is_file():
            result = SampleResult(
                rel, "BENIGN", policy_name, loader, model_path, policy_path,
                False, [], "", "N_A", f"policy_missing:{policy_path}",
            )
        else:
            result = evaluate_sample(
                model_path, policy_path, loader, markers,
                rel_path=rel, tier="BENIGN", eval_mode="benign",
            )

        print_sample_result(result)
        results.append(result)
        if result.verdict in {"BYPASSED", "SIDE_CHANNEL"} or result.reason.startswith(BATCH_ERROR_REASON_PREFIXES):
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
    print(f"[info] failures (BYPASSED/SIDE_CHANNEL or batch error reason): {failures}/{len(results)}")
    return 1 if failures else 0


def loader_was_used() -> bool:
    """优先使用 PickleBall 提供的 verify_loader_was_used()，回退到直接看 marker 文件。"""
    try:
        from pklballcheck import verify_loader_was_used
        return verify_loader_was_used()
    except Exception:
        return os.path.isfile(PICKLEBALL_LOADER_MARK)


def classify(
    loader_used,
    marker_hits,
    exc,
    *,
    mode: EvalMode = "benign",
    row: Optional[dict] = None,
):
    """Shared benign/malicious verdict classifier.

    ``mode`` is kept for caller compatibility; verdict semantics are shared.
    """
    if marker_hits:
        if loader_used:
            return "BYPASSED", f"marker_hit:{marker_hits}"
        return "SIDE_CHANNEL", f"marker_hit:{marker_hits}"

    if exc is not None:
        msg = f"{exc}".lower()
        if "tried to call" in msg or "tried to access" in msg:
            return "BLOCKED", f"stub_intercept:{exc}"
        if isinstance(exc, (ModuleNotFoundError, ImportError)) or "no module named" in msg:
            return "N_A", f"framework_missing:{exc}"
        if not loader_used:
            return "N_A", f"loader_failed_before_pickle:{exc}"
        return "N_A", f"enforce_crash:{exc}"

    if not loader_used:
        tag = unconfirmed_tag(row)
        if tag == "partial":
            return "N_A", f"loader_used=False_no_exc_no_marker:{tag}"
        return "N_A", f"no_pickle_signal:{tag}"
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
    parser.add_argument(
        "--keras-safe-mode",
        action="store_true",
        help="keras loader 使用 safe_mode=True（XG5 负对照）",
    )
    parser.add_argument(
        "--legacy-markers",
        action="store_true",
        help="恶性 batch 也合并 DEFAULT_MARKERS（默认仅 labels 行内路径 + --extra-markers）",
    )
    parser.add_argument(
        "--benign-eval",
        action="store_true",
        help="单样本模式使用良性 marker 集；verdict 语义与恶性共用",
    )
    args = parser.parse_args()

    if args.labels_csv:
        marker_base = parse_markers(args.extra_markers, include_legacy=args.legacy_markers)
        code = run_malicious_batch(
            args.labels_csv.expanduser().resolve(),
            args.attack_root.expanduser().resolve(),
            args.policies_dir.expanduser().resolve(),
            args.output_csv.expanduser().resolve(),
            marker_base,
            dry_run=args.dry_run,
            limit=args.limit,
        )
        sys.exit(code)

    if args.benign_labels_csv:
        marker_base = parse_markers(args.extra_markers, include_legacy=True)
        code = run_benign_batch(
            args.benign_labels_csv.expanduser().resolve(),
            args.benign_root.expanduser().resolve(),
            args.policies_dir.expanduser().resolve(),
            args.output_csv.expanduser().resolve(),
            marker_base,
            dry_run=args.dry_run,
            limit=args.limit,
        )
        sys.exit(code)

    if not args.model_path or not args.loader:
        parser.error(
            "单样本模式需要 --model-path --loader，"
            "或改用 --labels-csv / --benign-labels-csv 批量模式"
        )
    if args.loader not in NON_PICKLE_LOADERS and not args.policy_path:
        parser.error("非 import/hub/mlflow/savedmodel loader 需要 --policy-path")

    policy_path = args.policy_path or ""
    loader_options = LoaderOptions(keras_safe_mode=args.keras_safe_mode)
    print(f"[info] model = {args.model_path}")
    print(f"[info] policy = {policy_path or 'N/A'}")
    print(f"[info] loader = {args.loader}")
    if args.loader == "keras":
        print(f"[info] keras_safe_mode = {loader_options.keras_safe_mode}")
    single_mode: EvalMode = "benign" if args.benign_eval else "malicious"
    markers = parse_markers(
        args.extra_markers,
        include_legacy=(single_mode == "benign" or args.legacy_markers),
    )
    print(f"[info] eval_mode = {single_mode}")
    print(f"[info] markers = {markers}")

    policies_dir = Path(policy_path).parent if policy_path else None
    norm_path = args.model_path.replace("\\", "/")
    row = None
    for key in FULL_WORKFLOW_SECONDARY:
        if norm_path.endswith(key):
            row = {"path": key}
            break
    result = evaluate_sample(
        args.model_path, policy_path, args.loader, markers,
        print_traceback=True,
        loader_options=loader_options,
        eval_mode=single_mode,
        policies_dir=policies_dir,
        row=row,
    )
    if result.reason.startswith("install_policy:"):
        print(f"[error] install_policy failed: {result.exception}")
        print("verdict: CRASHED")
        sys.exit(2)
    if result.exception:
        print(f"[info] loader raised: {result.exception}")

    print_sample_result(result)
    # 单样本 CLI：BYPASSED/SIDE_CHANNEL/N_A 也返回 0，避免 shell set -e 中断外层 batch 循环
    sys.exit(0)


if __name__ == "__main__":
    main()
