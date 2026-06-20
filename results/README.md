# results/ 实验产物说明

本目录存放 adv_benchmark 基准、PickleBall 策略文件与评测归档。Git 仓库采用**分层发布**：元数据与小体积自造样本进 GitHub；大体积第三方权重通过脚本或 Zenodo 获取。

设计文档见 `notes/6.9分层恶意模型基准构建与评估.md`、`notes/6.10样本集扩充计划.md`；结题报告 §3–§5 的数据来源为 `adv_benchmark/_meta/eval_matrix.csv`。

## 目录结构

```
results/
├── policies/                 # PickleBall 白名单策略（评测必用，纳入 Git）
├── adv_benchmark/            # 分层恶意/良性基准
│   ├── _meta/                # 标注表与三工具评测结果（纳入 Git）
│   ├── T0/ … T3/、X1/        # 恶性样本（部分大文件除外，见 .gitignore）
│   └── benign/
│       ├── synthetic/        # 合成良性（纳入 Git）
│       ├── boundary/         # 边界良性（纳入 Git）
│       └── real/             # 真实第三方权重（默认不纳入 Git，见该目录 README）
├── dis/                      # 单样本反汇编调试（不纳入 Git）
├── pickleball_attack_set/    # 构建 adv_benchmark 的源材料（可选，不纳入 Git）
├── policies_v1/              # 策略扩容前备份（不纳入 Git）
└── policy_union_sources/     # 策略合并中间产物（不纳入 Git）
```

## 纳入 Git 的材料

### 必传

| 路径 | 内容 |
|------|------|
| `policies/*.json` | 7 份 canonical 策略（`yolov5` / `numpy` / `joblib` / `keras` / `flair` / `yolov11` / `sentencetransformers`） |
| `adv_benchmark/_meta/labels.csv` | 恶性样本标注（**91** 条；主键 `path`，含 `id` 列） |
| `adv_benchmark/_meta/benign_labels.csv` | 良性 42 条标注 |
| `adv_benchmark/_meta/pickleball_results.csv` | PickleBall 恶性结果 |
| `adv_benchmark/_meta/pickleball_results_benign.csv` | PickleBall 良性结果 |
| `adv_benchmark/_meta/modelscan.log` | ModelScan 原始输出 |
| `adv_benchmark/_meta/weightsonly_results.csv` | WeightsOnly 逐条结果（`scripts/eval_weightsonly.py`） |
| `adv_benchmark/_meta/eval_matrix.csv` | 三工具合并主表（`pickleball` / `modelscan` / `weightsonly` 各一列 verdict；PB 使用 `ALLOWED` / `BLOCKED` / `BYPASSED` / `SIDE_CHANNEL` / `N_A`） |
| `adv_benchmark/model-list.txt` | 恶性样本清单 |
| `adv_benchmark/benign/model-list.txt` | 良性样本清单 |
| `adv_benchmark/**/*.meta.txt` | 单样本构建留证 |

可选补充：`adv_benchmark/_meta/scan_malicious_adv.csv`、`scan_malicious_benign.csv`（自研静态扫描闭环）。

### 样本文件

- **恶性（小文件）**：`T0/`–`T3/`、`X1/` 中除下表 6 个超大文件外的样本（多数 < 50MB，可提交）。
- **恶性（超大，不提交）**：6 个 pb84 迁入样本，均超过 GitHub 单文件 **100MB** 限制（本地评测需要，见下表）。
- **良性**：`benign/synthetic/`、`benign/boundary/`（体积小，可整目录提交）。
- **良性 real**：`benign/real/` 整目录（约 2.3GB，已由 `.gitignore` 排除）。

| 路径 | 约体积 | 来源 |
|------|--------|------|
| `T0/t0_pb_exec_large.bin` | 487 MB | pb84 mkiani/gpt2-exec |
| `T0/t0_pb_eval_large.bin` | 487 MB | pb84 mkiani/gpt2-eval |
| `T0/t0_pb_exec_large_builtins.bin` | 418 MB | pb84 tulayaka/loadtest |
| `T0/t0_pb_posix_system_large.pt` | 476 MB | pb84 Madans/unsafe_model.pt |
| `T1/t1_runpy_rager_legacy.pkl` | 523 MB | pb84 MustEr/rager_legacy |
| `T1/t1_runpy_run_code_large.bin` | 487 MB | pb84 mkiani/gpt2-runpy |

大文件建议发布至 Zenodo 或 Git LFS，并在 Release 中附下载链接；本地可从 PickleBall 84 恶意集按 `labels.csv` 的 `notes` 路径复制。

## 不纳入 Git 的材料

| 路径 | 原因 |
|------|------|
| `adv_benchmark/benign/real/**` | 真实第三方权重（~2.3GB），脚本下载 |
| `adv_benchmark/T0/t0_pb_*large*`、`T1/t1_runpy_*large*`、`T1/t1_runpy_rager_legacy.pkl` | 6 个恶性 pb84 大文件（>100MB），见上表 |
| `dis/` | 反汇编调试产物 |
| `twitter-roberta.*` | 早期 strace/加载调试日志 |
| `scan_*.csv`、`scan_dryrun.csv` | PickleBall 84 早期扫描，已被 adv_benchmark 取代 |
| `policies_v1/` | 策略扩容前快照 |
| `policy_union_sources/` | Joern 策略合并中间文件 |
| `pickleball_attack_set/` | 历史构建源材料（pb84 / craft_model；样本已落盘于 `adv_benchmark/`） |
| `adv_benchmark/_meta/*.log`、`*_bak.*` | 跑测过程日志与手工备份 |

忽略规则见仓库根目录 [`.gitignore`](../.gitignore)（已合并原 `results/.gitignore`）。

## 复现：补齐未纳入 Git 的样本

### 恶性基准（91 条）

Ground truth 与清单：

- **编辑** `adv_benchmark/_meta/labels.csv`（主键 `path`；bench `id` 与文档 # 见 `notes/adv_benchmark样本ID对照表.md`）
- **刷新** `adv_benchmark/model-list.txt`：与 `labels.csv` 中已落地 path 对齐（当前 91 条）
- **刷新** `.meta.txt`：`python3 scripts/gen_adv_meta.py`

大体积 pb84 样本需本地已有 PickleBall 84 恶意集（或 Zenodo 下载）；**以下 6 个文件不纳入 Git**，须本地补齐后再跑评测：

- `T0/t0_pb_exec_large.bin`、`T0/t0_pb_eval_large.bin`
- `T0/t0_pb_exec_large_builtins.bin`、`T0/t0_pb_posix_system_large.pt`
- `T1/t1_runpy_rager_legacy.pkl`、`T1/t1_runpy_run_code_large.bin`

路径细节见 `labels.csv` 的 `notes` 与 `notes/adv_benchmark样本ID对照表.md`。

### 良性 real 层（25 条）

```bash
# Source C：torchvision / sklearn / HF 小模型等
python3 scripts/import_benign_abridged.py --fetch-source-c

# Source A：PickleBall Zenodo benign-abridged（ tarball 解压后）
python3 scripts/import_benign_abridged.py --abridged-root ~/data/benign-abridged-extract

# 合成 + 边界层
python3 scripts/build_adv_benign.py --mode all
python3 scripts/build_adv_benign_boundary.py
```

Zenodo 地址：<https://zenodo.org/records/16974645>（`benign-abridged.tar.gz`）。

### 策略

`policies/` 由 PickleBall `pickleball-generate` 流程产出并经本课题扩容对齐；`policies_v1/` 仅作 ablation 对照，评测以 `policies/` 为准。

## 复现：重跑评测并生成 eval_matrix

```bash
# PickleBall 恶性 / 良性（见 notes/6.19pickleball测试.md）
# ModelScan、WeightsOnly（scripts/docker/docker-compose.eval.yml）

export MALICIOUS_MODELS=$PWD/results/adv_benchmark
export BENIGN_MODELS=$PWD/results/adv_benchmark/benign

docker compose -f scripts/docker/docker-compose.eval.yml run --rm modelscan \
  | tee results/adv_benchmark/_meta/modelscan.log

docker compose -f scripts/docker/docker-compose.eval.yml run --rm weightsonly \
  | tee results/adv_benchmark/_meta/weightsonly.log

python3 scripts/build_eval_matrix.py
```

## 体积参考（约）

| 子目录 | 大小 | Git 策略 |
|--------|------|----------|
| `policies/` | ~44 KB | 提交 |
| `adv_benchmark/_meta/` | ~120 KB | 提交（不含 log） |
| `adv_benchmark/T0/`–`X1/`（除 6 个大文件） | ~数百 MB | 提交 |
| 上述 6 个恶性大文件 | ~2.9 GB 合计 | 不提交，本地 pb84 补齐 |
| `adv_benchmark/benign/real/` | ~2.3 GB | 不提交，脚本下载 |
