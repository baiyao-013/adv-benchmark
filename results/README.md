# results/ 实验产物说明

本目录存放 adv_benchmark 基准、PickleBall 策略文件与评测归档。Git 仓库采用**分层发布**：元数据与小体积自造样本进 GitHub；大体积第三方权重通过脚本或 Zenodo 获取。

设计文档见 `notes/6.9分层恶意模型基准构建与评估.md`、`notes/6.10样本集扩充计划.md`；结题报告 §3–§5 的数据来源为 `adv_benchmark/_meta/eval_matrix.csv`。

## 目录结构

```
results/
├── policies/                 # PickleBall 白名单策略（评测必用，纳入 Git）
├── adv_benchmark/            # 分层恶意/良性基准
│   ├── _meta/                # 标注表与三工具评测结果（纳入 Git）
│   ├── T0/ … T4/             # 恶性样本（部分大文件除外，见 .gitignore）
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
| `policies/*.json` | 9 份 canonical 策略（含 `inpolicy_demo.json`） |
| `adv_benchmark/_meta/labels.csv` | 恶性 58 条标注 |
| `adv_benchmark/_meta/benign_labels.csv` | 良性 42 条标注 |
| `adv_benchmark/_meta/pickleball_results.csv` | PickleBall 恶性结果 |
| `adv_benchmark/_meta/pickleball_results_benign.csv` | PickleBall 良性结果 |
| `adv_benchmark/_meta/modelscan.log` | ModelScan 原始输出 |
| `adv_benchmark/_meta/weightsonly_results.csv` | WeightsOnly v2 逐条结果 |
| `adv_benchmark/_meta/eval_matrix.csv` | 三工具合并主表 |
| `adv_benchmark/model-list.txt` | 恶性样本清单 |
| `adv_benchmark/benign/model-list.txt` | 良性样本清单 |
| `adv_benchmark/**/*.meta.txt` | 单样本构建留证 |

可选补充：`adv_benchmark/_meta/scan_malicious_adv.csv`、`scan_malicious_benign.csv`（自研静态扫描闭环）。

### 样本文件

- **恶性**：`T1/`–`T4/`、`T3.5/` 及 `T0/` 中除两个超大 `.bin` 外的文件（见 `.gitignore`）。
- **良性**：`benign/synthetic/`、`benign/boundary/`（体积小，可整目录提交）。
- **不包含**：`benign/real/`（约 2.3GB）、`T0/t0_pb_exec_large.bin` 与 `T0/t0_pb_eval_large.bin`（各约 487MB，超过 GitHub 单文件 100MB 限制）。

大文件建议发布至 Zenodo 或 Git LFS，并在 Release 中附下载链接。

## 不纳入 Git 的材料

| 路径 | 原因 |
|------|------|
| `dis/` | 反汇编调试产物 |
| `twitter-roberta.*` | 早期 strace/加载调试日志 |
| `scan_*.csv`、`scan_dryrun.csv` | PickleBall 84 早期扫描，已被 adv_benchmark 取代 |
| `policies_v1/` | 策略扩容前快照 |
| `policy_union_sources/` | Joern 策略合并中间文件 |
| `pickleball_attack_set/` | 可由 `scripts/build_adv_benchmark.py` 从 pb84 / PickleCloak 复现 |
| `adv_benchmark/_meta/*.log`、`*_bak.*` | 跑测过程日志与手工备份 |

忽略规则见仓库根目录 [`.gitignore`](../.gitignore)（已合并原 `results/.gitignore`）。

## 复现：补齐未纳入 Git 的样本

### 恶性基准（58 条）

```bash
# 从 pickleball_attack_set / pb84 / 自造脚本生成目录树与 labels.csv
python3 scripts/build_adv_benchmark.py

# 大体积 pb84 样本需本地已有 PickleBall 84 恶意集（或 Zenodo 下载）
# 见 build_adv_benchmark.py 中 source=pb84:... 条目
```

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
# PickleBall 恶性 / 良性（Docker，见 scripts/run_pickleball_malicious_batch.sh）
# ModelScan、WeightsOnly v2（pickleball/docker-compose.yml）

# 合并矩阵（WeightsOnly 输入文件名为 weightsonly_v2_results.csv）
cp results/adv_benchmark/_meta/weightsonly_results.csv \
   results/adv_benchmark/_meta/weightsonly_v2_results.csv
python3 scripts/build_eval_matrix.py
```

## 体积参考（约）

| 子目录 | 大小 | Git 策略 |
|--------|------|----------|
| `policies/` | ~44 KB | 提交 |
| `adv_benchmark/_meta/` | ~120 KB | 提交（不含 log） |
| `adv_benchmark/T0/`（含大 bin） | ~975 MB | 仅小文件提交 |
| `adv_benchmark/benign/real/` | ~2.3 GB | 不提交，脚本下载 |
