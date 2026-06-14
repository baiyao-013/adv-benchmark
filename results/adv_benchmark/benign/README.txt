良性对照集（FP/TN）。三层目录：
  benign/real/       — 真实权重（import_benign_abridged.py）
  benign/synthetic/  — 合成对照（build_adv_benign.py --mode synthetic）
  benign/boundary/   — 边界良性（build_adv_benign_boundary.py）
合并清单：benign/model-list.txt + _meta/benign_labels.csv
一键重建：python3 scripts/build_adv_benign.py --mode all
