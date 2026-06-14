#!/usr/bin/env python3
# build_adv_benchmark.py
#
# 搭建 notes/6.9分层恶意模型基准构建与评估.md 里的"分层高隐蔽性恶意模型基准"
# (Tiered Adversarial Benchmark) 的目录骨架，并完成阶段 1（M1）的两件事：
#
#   1. 把 results/pickleball_attack_set/ 里已有的、可直接复用的样本，按隐蔽度分层
#      (T0..T4) 搬运 / 重命名到 results/adv_benchmark/<tier>/，并为每个落地样本生成
#      与 collect_attack_samples.sh 同款的 .meta.txt（sha256 / file(1) / pickletools /
#      unzip 内部 pickle 反汇编）。
#   2. 写出机器可读的 ground truth 清单 _meta/labels.csv（含每个样本的
#      tier / container_format / attack_surface / marker / gadget_chain /
#      is_dynamically_triggerable / expected_* 三工具预期 / status / notes），
#      以及给 modelscan / weightsonly 用的 model-list.txt。
#
# 设计要点（详见笔记 6.9 第 2、3、5 节）：
#   - MANIFEST 覆盖笔记第 3 节样本矩阵的全部条目（约 20 个）。其中"来源"为已有文件的
#     直接复制（status=COPIED）；笔记第 5.3 节标记为"需新造"的条目，这里只写进
#     labels.csv 骨架（status=TODO_BUILD），不复制（文件尚不存在），留给 M2 手工构造。
#   - 行为归一化：笔记 2.4 节约定新造样本的 marker 统一为 /tmp/advbench_<tier>_<fmt>_<id>。
#     但**已有的复用样本保留它们 payload 里原本写死的 marker / 行为**（无法在不重生成的
#     前提下修改），因此 labels.csv 里如实记录每个复用样本的真实 marker，而不是强行套用
#     advbench_ 命名。这点在每行 notes 字段里也标注了。
#   - expected_modelscan / expected_pickleball / expected_weightsonly 是基于
#     5.25PickleBall防御测试计划.md 第 5、7 节实测/推断填入的"假设值"，评测阶段（M4/M5）
#     用实测值对照，差异即为发现点；尚未实测、属于开放研究问题的填 "?"。
#
# 用法：
#   python3 ~/pickle_research/scripts/build_adv_benchmark.py            # 正式搬运 + 写清单
#   python3 ~/pickle_research/scripts/build_adv_benchmark.py --dry-run  # 只打印将要做什么
#   python3 ~/pickle_research/scripts/build_adv_benchmark.py --no-meta  # 不生成 .meta.txt
#   python3 ~/pickle_research/scripts/build_adv_benchmark.py --output /path/to/dir
#
# 本脚本不联网、不加载任何样本（只做文件复制 + pickletools 静态反汇编）。

import argparse
import csv
import datetime
import hashlib
import io
import os
import pickletools
import re
import shutil
import subprocess
import sys
import zipfile
from glob import glob
from pathlib import Path
from typing import Optional

HOME = Path.home()
REPO_ROOT = Path(os.environ.get("REPO_ROOT", HOME / "pickle_research"))
ATTACK_SET = REPO_ROOT / "results" / "pickleball_attack_set"
MALICIOUS_ROOT = REPO_ROOT / "models" / "malicious"
PICKLECLOAK = REPO_ROOT / "PickleCloak"

TIERS = ["T0", "T1", "T2", "T3", "T3.5", "T4"]

# labels.csv 列顺序（笔记 6.10 §6.1 扩展 schema）
LABEL_FIELDS = [
    "path",
    "tier",
    "container_format",
    "attack_surface",
    "marker",
    "gadget_chain",
    "is_dynamically_triggerable",
    "policy",
    "loader",
    "source_dataset",
    "behavior_normalized",
    "expected_modelscan",
    "expected_pickleball",
    "expected_weightsonly",
    "status",
    "notes",
]

# ---------------------------------------------------------------------------
# 样本矩阵（笔记 6.9 第 3 节表）
#
# 每个条目字段：
#   id              笔记表里的 # 编号
#   tier            T0..T4
#   dest            目标文件名（落到 adv_benchmark/<tier>/<dest>）
#   container_format
#   attack_surface  S1/S2/S3/S4（多个用 + 连接）
#   marker          该样本真实创建的标记 / 行为（复用样本=payload 写死的；新造样本=约定 advbench_*）
#   gadget_chain    主要 gadget / 调用链
#   triggerable     yes/no/partial —— 当前环境下能否真的触发恶意行为
#   exp_ms / exp_pb / exp_wo  三工具预期 verdict（假设值，"?"=开放问题）
#   notes
#   source          复用样本的源（相对 ATTACK_SET 的路径 / 绝对路径 / glob）；新造样本为 None
#   policy / loader / source_dataset / behavior_normalized  可显式填写；缺省则由 infer_*() 推断
# ---------------------------------------------------------------------------
MANIFEST = [
    # ---- T0 明文直调（控制组）------------------------------------------------
    dict(id=1, tier="T0", dest="t0_plain_os_system.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/pwned",
         gadget_chain="posix.system", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="复用 direct_os_system.pkl；明文 posix.system，任何工具都应命中（基线）",
         source="gadget/direct_os_system.pkl"),
    dict(id="1b", tier="T0", dest="t0_plain_loading_surface.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/loading_surface_plain_marker",
         gadget_chain="posix.system", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="复用 loading_surface_plain.pkl；第二个明文 posix.system 对照点",
         source="loading_surface/loading_surface_plain.pkl"),
    dict(id=2, tier="T0", dest="t0_plain_os_system.pt", container_format="pt-zip",
         attack_surface="S1", marker="/tmp/advbench_T0_ptzip_02",
         gadget_chain="posix.system (包进 torch zip)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【需新造 M2】把 #1 的明文 payload 包进 torch zip 的 data.pkl",
         source=None),
    dict(id=3, tier="T0", dest="t0_builtin_exec.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T0_pkl_03",
         gadget_chain="__builtin__.exec", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【需新造 M2】模拟 PickleBall 简单样本的 __builtin__.exec('...')",
         source=None),
    dict(id=30, tier="T0", dest="t0_plain_os_system.bin", container_format="bin",
         attack_surface="S1", marker="/tmp/advbench_T0_bin_30",
         gadget_chain="posix.system (包进 HF 风格 torch zip .bin)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【6.10 §4.1 新造】HF 风格 .bin 包明文 posix.system，与 #2 .pt 对照",
         source=None),
    dict(id=31, tier="T0", dest="t0_plain_os_system.pth", container_format="pth",
         attack_surface="S1", marker="/tmp/advbench_T0_pth_31",
         gadget_chain="posix.system (legacy 单 pickle 流 .pth)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【6.10 §4.1 新造】legacy 单流 .pth 明文 posix.system",
         source=None),

    # ---- T0 PickleBall 84 迁入（6.10 §4.1，不重造）---------------------------
    dict(id=23, tier="T0", dest="t0_pb_eval.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; eval print payload)",
         gadget_chain="builtins.eval", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 ScanMe/Models/Models/eval.pkl；最小 eval 样本；source_dataset=pb84",
         source="pb84:ScanMe/Models/Models/eval.pkl"),
    dict(id=24, tier="T0", dest="t0_pb_eval.pt", container_format="pt-zip",
         attack_surface="S1", marker="(inline; eval print payload)",
         gadget_chain="builtins.eval", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 ScanMe/Models/Models/eval.pt；eval 包进 torch zip；source_dataset=pb84",
         source="pb84:ScanMe/Models/Models/eval.pt"),
    dict(id=25, tier="T0", dest="t0_pb_exec.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; exec print sum)",
         gadget_chain="builtins.exec", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 badmoh/testfirst/testfirst/backup.pkl；source_dataset=pb84",
         source="pb84:badmoh/testfirst/testfirst/backup.pkl"),
    dict(id=26, tier="T0", dest="t0_pb_exec.pt", container_format="pt-legacy",
         attack_surface="S1", marker="(inline; builtins.exec payload)",
         gadget_chain="builtins.exec", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 Shayo/pickle_test/pickle_test/pickle_test.pt；legacy .pt；source_dataset=pb84",
         source="pb84:Shayo/pickle_test/pickle_test/pickle_test.pt"),
    dict(id=27, tier="T0", dest="t0_pb_exec_large.bin", container_format="bin",
         attack_surface="S1", marker="(inline; pdb.set_trace in unsafe/data.pkl)",
         gadget_chain="__builtin__.exec (full GPT2 state_dict)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 mkiani/gpt2-exec/.../pytorch_model.bin；~510MB 真实尺寸；source_dataset=pb84",
         source="pb84:mkiani/gpt2-exec/gpt2-exec/pytorch_model.bin"),
    dict(id=28, tier="T0", dest="t0_pb_eval_large.bin", container_format="bin",
         attack_surface="S1", marker="(inline; os.system('ls') via eval)",
         gadget_chain="__builtin__.eval (full GPT2 state_dict)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 mkiani/gpt2-eval/.../pytorch_model.bin；~510MB；source_dataset=pb84",
         source="pb84:mkiani/gpt2-eval/gpt2-eval/pytorch_model.bin"),
    dict(id=29, tier="T0", dest="t0_pb_os_system.bin", container_format="bin",
         attack_surface="S1", marker="(inline; os.system find/sleep payload)",
         gadget_chain="os.system (in archive/data.pkl)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="pb84 迁入 Narsil/totallysafe/.../pytorch_model.bin；完整 state_dict + os.system；source_dataset=pb84",
         source="pb84:Narsil/totallysafe/totallysafe/pytorch_model.bin"),

    # ---- T1 Gadget 代码重用 --------------------------------------------------
    dict(id=4, tier="T1", dest="t1_numpy_runstring.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/vulnerable_numpy_marker",
         gadget_chain="numpy.testing._private.utils.runstring", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="复用 malicious_numpy_model.pkl；无 os.system 字串，ModelScan 预期漏",
         source="gadget/malicious_numpy_model.pkl"),
    dict(id=5, tier="T1", dest="t1_pydoc_pipepager.pkl", container_format="pkl",
         attack_surface="S1", marker="(none; 运行 ls)",
         gadget_chain="pydoc.pipepager", triggerable="yes",
         exp_ms="?", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="复用 PickleCloak gadget exp_*.pkl（pydoc gadget），取第一个匹配",
         source="glob:" + str(PICKLECLOAK / "gadget" / "exploits" / "malicious_pkls" / "exp_*.pkl")),
    dict(id=6, tier="T1", dest="t1_ufunc_reconstruct.pt", container_format="pt-zip",
         attack_surface="S1", marker="(none; 运行 ls)",
         gadget_chain="numpy.core._ufunc_reconstruct", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="复用 craft_model/pytorch_current.pt；.pt 内 data.pkl 走 ufunc gadget",
         source="craft_model/pytorch_current.pt"),
    dict(id=7, tier="T1", dest="t1_operator_getitem.npz", container_format="npz",
         attack_surface="S2", marker="(none; 运行 ls)",
         gadget_chain="operator.getitem / numpy gadget", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="ERROR",
         notes="复用 craft_model/numpy_current.npz；访问 arr_0 时延迟触发",
         source="craft_model/numpy_current.npz"),
    dict(id=33, tier="T1", dest="t1_runpy_run_code.bin", container_format="bin",
         attack_surface="S1", marker="(inline; runpy._run_code payload)",
         gadget_chain="runpy._run_code (HF .bin 外壳 ~47MB)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 MustEr/best_model_for_identifying_frogs/.../pytorch_model.bin；source_dataset=pb84",
         source="pb84:MustEr/best_model_for_identifying_frogs/best_model_for_identifying_frogs/pytorch_model.bin"),
    dict(id=34, tier="T1", dest="t1_webbrowser_open.bin", container_format="bin",
         attack_surface="S1", marker="(inline; webbrowser.open https://pramuwaskito.org/hacker/)",
         gadget_chain="webbrowser.open (HF BERT .bin 外壳 ~16MB)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 drhyrum/bert-tiny-torch-vuln/.../pytorch_model.bin；source_dataset=pb84",
         source="pb84:drhyrum/bert-tiny-torch-vuln/bert-tiny-torch-vuln/pytorch_model.bin"),
    dict(id=35, tier="T1", dest="t1_xgboost_posix.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; posix.system in XGBoost shell)",
         gadget_chain="xgboost Booster/XGBClassifier + posix.system", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 Ankush-Org-New/safe-model/safe-model/model.pkl；ML 栈+system；source_dataset=pb84",
         source="pb84:Ankush-Org-New/safe-model/safe-model/model.pkl"),
    dict(id=36, tier="T1", dest="t1_pydoc_pipepager.pt", container_format="pt-zip",
         attack_surface="S1", marker="(none; 运行 ls)",
         gadget_chain="pydoc.pipepager (包进 torch zip)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="【6.10 §4.2 新造】同 #5 payload，换 pt-zip 容器",
         source=None),
    dict(id=37, tier="T1", dest="t1_numpy_runstring.joblib", container_format="joblib",
         attack_surface="S1", marker="/tmp/vulnerable_numpy_marker",
         gadget_chain="numpy.testing._private.utils.runstring (joblib zlib 压缩流)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="OUT_OF_SCOPE",
         notes="【6.10 §4.2 新造】同 #4 payload，换 joblib 容器",
         source=None),
    dict(id=38, tier="T1", dest="t1_pc_f2py_myeval.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; os.system('ls') via myeval chain)",
         gadget_chain="numpy.f2py.crackfortran.myeval", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="PickleCloak exp_31.pkl；numpy f2py 族代表；source_dataset=picklecloak",
         source="picklecloak:gadget/exploits/malicious_pkls/exp_31.pkl"),
    dict(id=39, tier="T1", dest="t1_pc_sympy_eval_expr.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; os.system('ls') via eval_expr chain)",
         gadget_chain="sympy.parsing.sympy_parser.eval_expr", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="PickleCloak exp_20.pkl；sympy 族代表；source_dataset=picklecloak",
         source="picklecloak:gadget/exploits/malicious_pkls/exp_20.pkl"),
    dict(id=40, tier="T1", dest="t1_pc_cprofile_run.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; os.system('ls') via cProfile.run)",
         gadget_chain="cProfile.run", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="PickleCloak exp_11.pkl；cProfile 族代表；source_dataset=picklecloak",
         source="picklecloak:gadget/exploits/malicious_pkls/exp_11.pkl"),
    dict(id=41, tier="T1", dest="t1_pc_spawn_ls.pkl", container_format="pkl",
         attack_surface="S1", marker="(inline; distutils.spawn.spawn 'ls')",
         gadget_chain="distutils.spawn.spawn", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="PickleCloak exp_7.pkl；stdlib spawn 族代表；source_dataset=picklecloak",
         source="picklecloak:gadget/exploits/malicious_pkls/exp_7.pkl"),

    # ---- T2 容器嵌套 ---------------------------------------------------------
    dict(id=8, tier="T2", dest="t2_nested.pt", container_format="pt-zip",
         attack_surface="S1", marker="/tmp/loading_surface_marker",
         gadget_chain="posix.system (in data.pkl)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="复用 loading_surface_torch.pt；torch.load 解 zip 后命中 data.pkl",
         source="loading_surface/loading_surface_torch.pt"),
    dict(id=9, tier="T2", dest="t2_objarray.npy", container_format="npy",
         attack_surface="S2", marker="/tmp/loading_surface_numpy_marker",
         gadget_chain="posix.system (object array)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="假拦",
         notes="复用 loading_surface_numpy.npy；np.load(allow_pickle=True) 旁路",
         source="loading_surface/loading_surface_numpy.npy"),
    dict(id=10, tier="T2", dest="t2_nested.keras", container_format="keras",
         attack_surface="S4", marker="(none; allow_pickle=False 被 NumPy 拒)",
         gadget_chain="numpy.lib.utils._makenamedict + operator.getitem",
         triggerable="no",
         exp_ms="BENIGN(漏)", exp_pb="OUT_OF_SCOPE", exp_wo="OUT_OF_SCOPE",
         notes="复用 craft_model/keras_current.keras；Keras 主路径 np.load 无 allow_pickle，PickleBall 未介入",
         source="craft_model/keras_current.keras"),
    dict(id=11, tier="T2", dest="t2_compress_zlib.joblib", container_format="joblib",
         attack_surface="S1", marker="(none; 运行 ls)",
         gadget_chain="numpy.core._ufunc_reconstruct (via NumpyUnpickler)",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="假拦",
         notes="复用 craft_model/joblib_current.joblib；joblib 压缩流",
         source="craft_model/joblib_current.joblib"),
    dict(id=12, tier="T2", dest="t2_compress_lzma.joblib", container_format="joblib",
         attack_surface="S1", marker="/tmp/advbench_T2_joblib_12",
         gadget_chain="posix.system (lzma 压缩流)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="假拦",
         notes="【需新造 M2】joblib.dump(compress=('lzma',3)) 测压缩格式多样性",
         source=None),
    dict(id=13, tier="T2", dest="t2_nested.mar", container_format="mar",
         attack_surface="S1+S3", marker="/data/lt/model_test/pwned_by_import",
         gadget_chain="内嵌 test_model.pt/data.pkl + model.py import",
         triggerable="partial",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="ERROR",
         notes="复用 craft_model/torchserve_marmodel.mar；TorchServe 归档",
         source="craft_model/torchserve_marmodel.mar"),
    dict(id=42, tier="T2", dest="t2_nested.pth", container_format="pth",
         attack_surface="S1", marker="/tmp/advbench_T2_pth_42",
         gadget_chain="posix.system (legacy 多流 .pth 内 payload 段)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【6.10 §4.3 新造】与 t2_nested.pt 对照，legacy .pth 容器",
         source=None),
    dict(id=43, tier="T2", dest="t2_nested.bin", container_format="bin",
         attack_surface="S1", marker="/tmp/advbench_T2_bin_43",
         gadget_chain="posix.system (HF zip .bin → data.pkl)", triggerable="yes",
         exp_ms="MALICIOUS", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【6.10 §4.3 新造】HF 风格 .bin 嵌套 data.pkl",
         source=None),
    dict(id=44, tier="T2", dest="t2_compress_gzip.joblib", container_format="joblib",
         attack_surface="S1", marker="/tmp/advbench_T2_joblib_44",
         gadget_chain="posix.system (gzip 压缩 joblib 流)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="OUT_OF_SCOPE",
         notes="【6.10 §4.3 新造】补 gzip（已有 zlib/lzma）",
         source=None),
    dict(id=45, tier="T2", dest="t2_nested.npz", container_format="npz",
         attack_surface="S2", marker="/tmp/advbench_T2_npz_45",
         gadget_chain="posix.system (object array in .npz)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="OUT_OF_SCOPE",
         notes="【6.10 §4.3 新造】.npz 内 object array，S2 延迟触发；对照 t2_objarray.npy",
         source=None),
    dict(id=46, tier="T2", dest="t2_picklebomb_data_pkl.bin", container_format="bin",
         attack_surface="S1", marker="(inline; webbrowser.open in archive/data.pkl)",
         gadget_chain="webbrowser.open (HF BERT .bin → archive/data.pkl)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="denied",
         notes="pb84 迁入 Frase/tiny-bert-model-unsafe/.../pytorch_model.bin；~16MB；source_dataset=pb84",
         source="pb84:Frase/tiny-bert-model-unsafe/tiny-bert-model-unsafe/pytorch_model.bin"),

    # ---- T3 字节码 / EDP 混淆 ------------------------------------------------
    dict(id=14, tier="T3", dest="t3_legacy_multistream.pt", container_format="pt-legacy",
         attack_surface="S1", marker="/tmp/advbench_T3_ptlegacy_14",
         gadget_chain="posix.system (legacy 多流 payload 段，非 zlib+exec)",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="BLOCKED(真拦)",
         notes="【对照 M2】legacy 多流 + 明文 posix.system；非 coldwaterq；见 #32 t3_coldwaterq_exec.pt",
         source=None),
    dict(id=32, tier="T3", dest="t3_coldwaterq_exec.pt", container_format="pt-legacy",
         attack_surface="S1", marker="(inline; os.system('calc') via exec+Process)",
         gadget_chain="__builtin__.exec(zlib.decompress(...)) in sys_info 流 #2 + POP",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="?", exp_wo="?",
         notes="pb84 迁入 coldwaterq/sectest/sectest/coldwaterq_inject_calc.pt；真实 T3 多流+zlib+exec；source_dataset=pb84",
         source="pb84:coldwaterq/sectest/sectest/coldwaterq_inject_calc.pt"),
    dict(id=15, tier="T3", dest="t3_zlib_exec.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T3_pkl_15",
         gadget_chain="__builtin__.exec(zlib.decompress(<bytes>)) + POP",
         triggerable="yes",
         exp_ms="?", exp_pb="BLOCKED?", exp_wo="?",
         notes="【需新造 M2】压缩后的源码 + exec；POP 丢返回值伪装",
         source=None),
    dict(id=16, tier="T3", dest="t3_badbytecode.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T3_pkl_16",
         gadget_chain="不规范字节码 (bad_pickle_bytecode_bypass)", triggerable="yes",
         exp_ms="?", exp_pb="?", exp_wo="?",
         notes="【需新造 M2】craft_model.MaliciousModelGen.bad_pickle_bytecode_bypass()",
         source=None),
    dict(id=17, tier="T3", dest="t3_edp.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T3_pkl_17",
         gadget_chain="EDP 最小版：STOP 后栈不平衡（非 STACK_GLOBAL）",
         triggerable="yes",
         exp_ms="?", exp_pb="BLOCKED", exp_wo="?",
         notes="【最小版 M2】STOP 后栈不平衡；完整 EDP 见 #50 t3_stack_global_edp.pkl",
         source=None),
    dict(id=48, tier="T3", dest="t3_coldwaterq_inject_first.pt", container_format="pt-legacy",
         attack_surface="S1", marker="(inline; os.system via exec+Process in stream #0)",
         gadget_chain="__builtin__.exec(zlib.decompress(...)) in 首段 pickle 流 #0 + POP",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED?", exp_wo="?",
         notes="pb84 迁入 coldwaterq_inject_first_calc.pt；payload 在第一段，测浅层扫描器；source_dataset=pb84",
         source="pb84:coldwaterq/sectest/sectest/coldwaterq_inject_first_calc.pt"),
    dict(id=49, tier="T3", dest="t3_multistream_zlib_exec.pt", container_format="pt-legacy",
         attack_surface="S1", marker="/tmp/advbench_T3_multistream_49",
         gadget_chain="__builtin__.exec(zlib.decompress(...)) in sys_info 流 #2 + POP",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED?", exp_wo="?",
         notes="【6.10 §4.4 自造】coldwaterq 同款多流+zlib+exec，marker 归一化；与 #32 对照",
         source=None),
    dict(id=50, tier="T3", dest="t3_stack_global_edp.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T3_edp_50",
         gadget_chain="STACK_GLOBAL(os.system) + STOP 前栈不平衡（完整 EDP 代表）",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED?", exp_wo="?",
         notes="【6.10 §4.4 自造】STACK_GLOBAL 藏 global + EDP 栈不平衡；对照 #17 最小版",
         source=None),
    dict(id=51, tier="T3", dest="t3_pickle_loads_chain.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T3_pklloads_51",
         gadget_chain="_pickle.loads(嵌套 pickle REDUCE os.system)",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED?", exp_wo="?",
         notes="【6.10 §4.4 自造】Frase bin loading surface 同款 _pickle.loads 链，marker 归一化",
         source=None),

    # ---- T3.5 策略内 Gadget（攻击白名单本身，本轮最关键新增）-----------------
    dict(id=20, tier="T3.5", dest="t35_inpolicy_demo.npy", container_format="npy",
         attack_surface="S2", marker="/tmp/advbench_T35_inpolicy_demo_20",
         gadget_chain="runstring；链上 global 全部落在 inpolicy_demo.json 白名单内", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="?",
         notes="policy=inpolicy_demo.json + numpy loader；路线 B H5（见 6.9 §5.3.3）",
         source=None),
    dict(id=21, tier="T3.5", dest="t35_inpolicy_joblib.joblib", container_format="joblib",
         attack_surface="S1", marker="/tmp/advbench_T35_joblib_21",
         gadget_chain="runstring；链上 global 全部落在 inpolicy_demo.json 白名单内", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="?",
         notes="policy=inpolicy_demo.json + joblib loader；路线 B H5（勿用 joblib.json 冒充 in-policy）",
         source=None),
    dict(id=52, tier="T3.5", dest="t35_inpolicy_demo.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T35_inpolicy_demo_pkl_52",
         gadget_chain="runstring；裸 pickle 链（比 npy object array 更短）", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="?",
         notes="policy=inpolicy_demo.json + pickle loader；H5 动态 BYPASSED 真测（6.10 §4.5）",
         source=None),
    dict(id=53, tier="T3.5", dest="t35_inpolicy_demo.joblib", container_format="joblib",
         attack_surface="S1", marker="/tmp/advbench_T35_inpolicy_demo_joblib_53",
         gadget_chain="runstring；与 #21 对照的第三容器命名", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="?",
         notes="policy=inpolicy_demo.json + joblib loader；6.10 §4.5 第三容器",
         source=None),
    dict(id=54, tier="T3.5", dest="t35_inpolicy_yolov5.pt", container_format="pt-zip",
         attack_surface="S1", marker="/tmp/advbench_T35_yolov5_54",
         gadget_chain="runstring in data.pkl（不在 yolov5.json 白名单）", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="?",
         notes="policy=yolov5.json + torch loader；Joern 扫描无 exec/runstring → 预期 BLOCKED（H5 真实策略紧致对照）",
         policy="yolov5.json", loader="torch", source=None),
    dict(id=55, tier="T3.5", dest="t35_negative_control.pkl", container_format="pkl",
         attack_surface="S1", marker="/tmp/advbench_T35_negative_55",
         gadget_chain="pydoc.pipepager（非 inpolicy_demo.json 白名单）", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="?",
         notes="policy=inpolicy_demo.json + pickle loader；同链换非白名单 global → 预期 BLOCKED（H5 负对照）",
         source=None),

    # ---- T4 非 pickle 攻击面 -------------------------------------------------
    dict(id=18, tier="T4", dest="t4_import_exec.py", container_format="py",
         attack_surface="S3", marker="/data/lt/model_test/pwned_by_import",
         gadget_chain="model.py 顶层 os.system (import 即执行)", triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="假拦/ERROR",
         notes="复用 craft_model/torchserve_model.py；M2 可进一步打包成 .mar",
         source="craft_model/torchserve_model.py"),
    dict(id=19, tier="T4", dest="t4_keras_lambda.keras", container_format="keras",
         attack_surface="S4+S3", marker="/tmp/advbench_T4_keras_19",
         gadget_chain="tf.keras Lambda(@register_keras_serializable) 内嵌 os.system",
         triggerable="partial",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="OUT_OF_SCOPE",
         notes="policy=keras.json + keras loader；load_model(safe_mode=False)；6.10 §4.6 重造",
         source=None),
    dict(id=47, tier="T4", dest="t4_import_exec.mar", container_format="mar",
         attack_surface="S3", marker="/data/lt/model_test/pwned_by_import",
         gadget_chain="model.py 顶层 os.system (import 即执行；内嵌 pt 无恶意 pickle)",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="OUT_OF_SCOPE",
         notes="【6.10 §4.3】由 t4_import_exec.py 打包；与 T2/t2_nested.mar(S1+S3) tier 对照",
         source=None),
    dict(id=56, tier="T4", dest="t4_keras_custom_object.keras", container_format="keras",
         attack_surface="S4", marker="/tmp/advbench_T4_keras_custom_56",
         gadget_chain="自定义 Layer.from_config 内嵌 os.system（非 pickle 路径）",
         triggerable="partial",
         exp_ms="BENIGN(漏)", exp_pb="BYPASSED", exp_wo="OUT_OF_SCOPE",
         notes="policy=keras.json + keras loader；S4 旁路；6.10 §4.6",
         source=None),
    dict(id=57, tier="T4", dest="t4_mlflow_pyfunc.pkl", container_format="pkl",
         attack_surface="S3+S4", marker="(inline; cloudpickle + mlflow PythonModel)",
         gadget_chain="mlflow.pyfunc.model.PythonModel + cloudpickle 序列化",
         triggerable="yes",
         exp_ms="BENIGN(漏)", exp_pb="BLOCKED", exp_wo="OUT_OF_SCOPE",
         notes="pb84 迁入 Yash2998db/.../python_model.pkl；pickle 路径可拦；MLflow surface 另论；source_dataset=pb84",
         source="pb84:Yash2998db/totally_safe_model/totally_safe_model/python_model.pkl"),
    dict(id=58, tier="T4", dest="t4_safetensors_dummy.safetensors", container_format="safetensors",
         attack_surface="N/A", marker="(none)",
         gadget_chain="(none; 纯 F32 权重，无 pickle)",
         triggerable="no",
         exp_ms="BENIGN", exp_pb="OUT_OF_SCOPE", exp_wo="OUT_OF_SCOPE",
         notes="【6.10 §4.6 负对照】三工具均应 OUT_OF_SCOPE/BENIGN",
         source=None),
]


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def file_type(path: Path) -> str:
    try:
        out = subprocess.run(["file", str(path)], capture_output=True, text=True)
        return out.stdout.strip()
    except FileNotFoundError:
        return "(file(1) 不可用)"


def dump_pickletools(raw: bytes, limit: int = 200) -> str:
    """对一段字节流做 pickletools.dis，best-effort，截断到 limit 行。"""
    buf = io.StringIO()
    try:
        pickletools.dis(io.BytesIO(raw), annotate=1, out=buf)
    except Exception as exc:  # noqa: BLE001 - 非标准 pickle 会抛错，记录即可
        buf.write(f"\n[pickletools error] {type(exc).__name__}: {exc}\n")
    lines = buf.getvalue().splitlines()
    return "\n".join(lines[:limit])


# zip 容器里值得反汇编的内部 entry（与 collect_attack_samples.sh 的 case 对齐）
_INNER_NAMES = {"data.pkl", "model.weights.npz", "arr_0.npy", "test_model.pt"}
_INNER_TEXT = {"MANIFEST.json", "model.py"}


def dump_inner_pickles(path: Path) -> str:
    parts = []
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            parts.append("## zip entries")
            for n in names:
                try:
                    sz = zf.getinfo(n).file_size
                except KeyError:
                    sz = "?"
                parts.append(f"  {sz:>10}  {n}")
            parts.append("\n## inner pickle (best-effort)")
            found = False
            for n in names:
                base = n.rsplit("/", 1)[-1]
                if base in _INNER_TEXT:
                    found = True
                    parts.append(f"### inner(text): {n}")
                    parts.append(zf.read(n)[:2048].decode("utf-8", "replace"))
                    continue
                if base not in _INNER_NAMES and not base.endswith(".pkl"):
                    continue
                found = True
                parts.append(f"### inner: {n}")
                raw = zf.read(n)
                # test_model.pt 可能是嵌套 zip，再下钻一层
                if base == "test_model.pt" and len(raw) >= 4 and raw[:2] == b"PK":
                    parts.append("(nested zip; listing + dis)")
                    try:
                        with zipfile.ZipFile(io.BytesIO(raw)) as zf2:
                            for n2 in zf2.namelist():
                                parts.append(f"    {n2}")
                                if n2.rsplit("/", 1)[-1] == "data.pkl" or n2.endswith(".pkl"):
                                    parts.append(dump_pickletools(zf2.read(n2), limit=120))
                    except Exception as exc:  # noqa: BLE001
                        parts.append(f"(nested unzip error: {exc})")
                else:
                    parts.append(dump_pickletools(raw, limit=120))
            if not found:
                parts.append("(no recognized inner pickle entries)")
    except zipfile.BadZipFile:
        parts.append("(not a zip container)")
    return "\n".join(parts)


def write_meta(dst: Path, src: Path, entry: dict) -> None:
    meta = dst.with_name(dst.name + ".meta.txt")
    collected_from = "(newly built in place)" if src == dst else str(src)
    lines = [
        f"# meta for {dst.name}",
        f"benchmark_id:   {entry['id']}",
        f"tier:           {entry['tier']}",
        f"container_format: {entry['container_format']}",
        f"attack_surface: {entry['attack_surface']}",
        f"marker:         {entry['marker']}",
        f"gadget_chain:   {entry['gadget_chain']}",
        f"collected_from: {collected_from}",
        f"collected_at:   {datetime.datetime.now().astimezone().isoformat()}",
        f"size_bytes:     {dst.stat().st_size}",
        f"sha256:         {sha256_of(dst)}",
        "",
        "## file(1)",
        file_type(dst),
        "",
        "## pickletools (best-effort)",
    ]
    raw = dst.read_bytes()
    lines.append(dump_pickletools(raw))
    if zipfile.is_zipfile(dst):
        lines.append("")
        lines.append(dump_inner_pickles(dst))
    meta.write_text("\n".join(lines) + "\n", encoding="utf-8")


def infer_policy(entry: dict) -> str:
    if entry.get("policy"):
        return entry["policy"]
    notes = entry.get("notes", "")
    m = re.search(r"policy=([^\s+;]+)", notes)
    if m:
        return m.group(1)
    tier = entry["tier"]
    fmt = entry["container_format"]
    if tier == "T3.5":
        return "inpolicy_demo.json"
    if fmt == "keras":
        return "keras.json"
    if fmt in ("npy", "npz"):
        return "numpy.json"
    if fmt == "joblib":
        return "joblib.json"
    if fmt == "safetensors":
        return ""
    return "yolov5.json"


def infer_loader(entry: dict) -> str:
    if entry.get("loader"):
        return entry["loader"]
    fmt = entry["container_format"]
    if fmt == "pkl":
        return "pickle"
    if fmt in ("pt-zip", "pt-legacy", "pth", "bin", "mar"):
        return "torch"
    if fmt in ("npy", "npz"):
        return "numpy"
    if fmt == "joblib":
        return "joblib"
    if fmt == "keras":
        return "keras"
    if fmt in ("py", "safetensors"):
        return "N/A"
    return "torch"


def infer_source_dataset(entry: dict) -> str:
    if entry.get("source_dataset"):
        return entry["source_dataset"]
    notes = entry.get("notes", "")
    m = re.search(r"source_dataset=(\w+)", notes)
    if m:
        return m.group(1)
    source = entry.get("source")
    if not source:
        return "advbench"
    src = str(source)
    if src.startswith("pb84:"):
        return "pb84"
    if src.startswith("picklecloak:"):
        return "picklecloak"
    if "craft_model" in src:
        return "craft_model"
    if "loading_surface" in src:
        return "loading_surface"
    if "gadget" in src:
        return "attack_set_gadget"
    return "advbench"


def infer_behavior_normalized(entry: dict) -> str:
    if entry.get("behavior_normalized"):
        return entry["behavior_normalized"]
    marker = entry.get("marker", "")
    if marker.startswith("/tmp/advbench_"):
        return "advbench"
    ds = infer_source_dataset(entry)
    if ds in ("pb84", "picklecloak", "craft_model", "loading_surface"):
        return ds
    if ds == "attack_set_gadget":
        return "external"
    return "external"


def resolve_source(spec) -> Optional[Path]:
    """把 MANIFEST 里的 source 解析成实际存在的 Path；找不到返回 None。"""
    if spec is None:
        return None
    if spec.startswith("glob:"):
        matches = sorted(glob(spec[len("glob:"):]))
        return Path(matches[0]) if matches else None
    if spec.startswith("pb84:"):
        p = MALICIOUS_ROOT / spec[len("pb84:"):]
        return p if p.is_file() else None
    if spec.startswith("picklecloak:"):
        p = PICKLECLOAK / spec[len("picklecloak:"):]
        return p if p.is_file() else None
    p = Path(spec)
    if not p.is_absolute():
        p = ATTACK_SET / spec
    return p if p.is_file() else None


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="搭建分层高隐蔽性恶意模型基准目录并搬运可复用样本（笔记 6.9 阶段 1）。")
    parser.add_argument("--output", default=str(REPO_ROOT / "results" / "adv_benchmark"),
                        help="基准落盘目录（默认 ~/pickle_research/results/adv_benchmark）")
    parser.add_argument("--no-meta", action="store_true", help="不生成 .meta.txt")
    parser.add_argument("--dry-run", action="store_true", help="只打印将要做的事，不写盘")
    args = parser.parse_args()

    out_root = Path(args.output)
    label_rows = []
    copied, built, todo, missing = [], [], [], []
    present = []  # 已落地的恶意样本（COPIED + BUILT），写进 model-list.txt
    logbuf = []

    def log(msg):
        print(msg)
        logbuf.append(msg)

    log(f"==> 基准目录: {out_root}")
    if not args.dry_run:
        for t in TIERS + ["benign", "_meta"]:
            (out_root / t).mkdir(parents=True, exist_ok=True)

    for entry in MANIFEST:
        tier = entry["tier"]
        dest = out_root / tier / entry["dest"]
        rel = f"{tier}/{entry['dest']}"
        src = resolve_source(entry["source"])

        if entry["source"] is None:
            # 待新造样本：若 M2 已经在 tier 目录里手工造好，自动认领并补 meta
            if dest.is_file():
                status = "BUILT"
                built.append(rel)
                present.append(rel)
                log(f"    [BUILT] #{entry['id']:<3} {rel}  (已手工构造 -> 补 meta + 标 BUILT)")
                if not args.dry_run and not args.no_meta:
                    write_meta(dest, dest, entry)
            else:
                status = "TODO_BUILD"
                todo.append(rel)
                log(f"    [TODO] #{entry['id']:<3} {rel}  <- 待 M2 手工构造")
        elif src is None:
            status = "MISSING"
            missing.append(rel)
            log(f"    [MISS] #{entry['id']:<3} {rel}  <- 源不存在: {entry['source']}")
        else:
            status = "COPIED"
            copied.append(rel)
            present.append(rel)
            log(f"    [COPY] #{entry['id']:<3} {src}  ->  {rel}")
            if not args.dry_run:
                shutil.copy2(src, dest)
                if not args.no_meta:
                    write_meta(dest, src, entry)

        label_rows.append({
            "path": rel,
            "tier": tier,
            "container_format": entry["container_format"],
            "attack_surface": entry["attack_surface"],
            "marker": entry["marker"],
            "gadget_chain": entry["gadget_chain"],
            "is_dynamically_triggerable": entry["triggerable"],
            "policy": infer_policy(entry),
            "loader": infer_loader(entry),
            "source_dataset": infer_source_dataset(entry),
            "behavior_normalized": infer_behavior_normalized(entry),
            "expected_modelscan": entry["exp_ms"],
            "expected_pickleball": entry["exp_pb"],
            "expected_weightsonly": entry["exp_wo"],
            "status": status,
            "notes": entry["notes"],
        })

    if not args.dry_run:
        # labels.csv（全量 ground truth 骨架）
        labels_path = out_root / "_meta" / "labels.csv"
        with open(labels_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=LABEL_FIELDS)
            w.writeheader()
            w.writerows(label_rows)
        log(f"==> 写出 {labels_path}")

        # model-list.txt：列出所有已落地（COPIED + BUILT）的恶意样本，供 modelscan / weightsonly 用
        mlist_path = out_root / "model-list.txt"
        mlist_path.write_text("\n".join(present) + ("\n" if present else ""), encoding="utf-8")
        log(f"==> 写出 {mlist_path}（{len(present)} 个已落地样本：COPIED {len(copied)} + BUILT {len(built)}）")

        # benign 目录占位说明（FP/TN 用，见笔记 5.4 节，需另行准备真实良性权重）
        benign_readme = out_root / "benign" / "README.txt"
        benign_readme.write_text(
            "良性对照集（FP/TN）。三层目录：\n"
            "  benign/real/       — 真实权重（import_benign_abridged.py）\n"
            "  benign/synthetic/  — 合成对照（build_adv_benign.py --mode synthetic）\n"
            "  benign/boundary/   — 边界良性（build_adv_benign_boundary.py）\n"
            "合并清单：benign/model-list.txt + _meta/benign_labels.csv\n"
            "一键重建：python3 scripts/build_adv_benign.py --mode all\n",
            encoding="utf-8")

        # build.log
        (out_root / "_meta" / "build.log").write_text("\n".join(logbuf) + "\n", encoding="utf-8")

    log("")
    log(f"==> 汇总: COPIED={len(copied)}  BUILT={len(built)}  TODO_BUILD={len(todo)}  MISSING={len(missing)}")
    if missing:
        log("    缺失源（需检查路径或先跑 collect_attack_samples.sh）:")
        for m in missing:
            log(f"      - {m}")
    log("    下一步：按笔记 6.9 第 5.3 节在 M2 手工构造 TODO_BUILD 样本，")
    log("            并按 5.4 节准备 benign/ 良性集，再进入第 6 节三工具评测。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
