# benign/real — 真实第三方权重（不纳入 Git）

本目录约 25 条真实良性样本（Zenodo abridged 子集、HF/torchvision/sklearn 等），合计约 **2.3GB**，默认由 `.gitignore` 排除。

## 获取方式

在仓库根目录执行：

```bash
# 必选：Source C 小模型与本地权重
python3 scripts/import_benign_abridged.py --fetch-source-c

# 可选：PickleBall Zenodo benign-abridged 解压目录
python3 scripts/import_benign_abridged.py --abridged-root ~/data/benign-abridged-extract
```

Zenodo 完整包：<https://zenodo.org/records/16974645/files/benign-abridged.tar.gz>

生成后核对：

- `../model-list.txt`（real 段 25 条）
- `../../_meta/benign_labels.csv`

## 说明

该层用于误报率（FPR）评测，权重来自公开社区模型，体积与许可不适合直接提交 GitHub。复现评测只需按 `benign_labels.csv` 中的 `path` 与 `loader` 加载即可。
