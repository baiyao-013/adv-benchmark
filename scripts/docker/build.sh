#!/usr/bin/env bash
# 从仓库根目录构建 adv_benchmark 评测所需的全部 Docker 镜像。
#
# 用法:
#   ./scripts/docker/build.sh              # 构建全部
#   ./scripts/docker/build.sh base         # 仅 pickleball-enforce
#   ./scripts/docker/build.sh benign       # 良性 PB 专用层（需先有 base）
#   ./scripts/docker/build.sh scan         # modelscan + weightsonly
#   ./scripts/docker/build.sh list         # 打印镜像清单
#
# 镜像与 adv_benchmark 用途:
#   pickleball-enforce                         恶性主镜像 + 良性默认段
#   pickleball-enforce-tf                      X1 keras / savedmodel / mlflow
#   pickleball-enforce-{flair,yolov5,yolov11,joblib-sklearn,sentencetransformers}  良性 PB 分路由
#   modelscan / weightsonly                    MS / WO 列
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

DOCKER="${DOCKER:-docker}"
BUILD_FLAGS=(${DOCKER_BUILD_FLAGS:-})

build_one() {
  local dockerfile="$1"
  local tag="$2"
  echo "==> building ${tag} (${dockerfile})"
  "$DOCKER" build "${BUILD_FLAGS[@]}" \
    -f "scripts/docker/${dockerfile}" \
    -t "${tag}" \
    .
}

build_base() {
  build_one Dockerfile.pickleball-enforce pickleball-enforce:latest
  build_one Dockerfile.pickleball-enforce-tf pickleball-enforce-tf:latest
}

build_benign() {
  build_one Dockerfile.pickleball-enforce-flair pickleball-enforce-flair:latest
  build_one Dockerfile.pickleball-enforce-yolov5 pickleball-enforce-yolov5:latest
  build_one Dockerfile.pickleball-enforce-yolov11 pickleball-enforce-yolov11:latest
  build_one Dockerfile.pickleball-enforce-joblib-sklearn pickleball-enforce-joblib-sklearn:latest
  build_one Dockerfile.pickleball-enforce-sentencetransformers pickleball-enforce-sentencetransformers:latest
}

build_scan() {
  build_one Dockerfile.modelscan modelscan:latest
  build_one Dockerfile.weightsonly weightsonly:latest
}

print_list() {
  cat <<'EOF'
adv_benchmark Docker images (scripts/docker/)

  pickleball-enforce:latest
  pickleball-enforce-tf:latest
  pickleball-enforce-flair:latest
  pickleball-enforce-yolov5:latest
  pickleball-enforce-yolov11:latest
  pickleball-enforce-joblib-sklearn:latest
  pickleball-enforce-sentencetransformers:latest
  modelscan:latest
  weightsonly:latest

PickleBall enforce 源码（打进 base 镜像）:
  scripts/pickleball/enforce.py      -> /usr/lib/python3.11/pickle.py
  scripts/pickleball/pklballcheck.py -> /usr/lib/python3.11/pklballcheck.py

良性 PB 库补丁（打进 flair / sentencetransformers 镜像）:
  scripts/docker/patches/flair.patch
  scripts/docker/patches/flair_data.patch
  scripts/docker/patches/modeling_utils.patch
  scripts/docker/patches/sentencetransformers.patch

PickleBall 运行时挂载（不进镜像）:
  scripts/load_attack_sample.py  -> /root/advbench/load_attack_sample.py
  results/policies/              -> /policies
  results/adv_benchmark/         -> /attack

ModelScan / WeightsOnly（打进镜像）:
  scripts/eval-modelscan.sh      -> /root/modelscan/eval-modelscan.sh
  scripts/eval_weightsonly.py    -> /root/weights-only/eval_weightsonly.py

评测 compose:
  docker compose -f scripts/docker/docker-compose.eval.yml run --rm modelscan
  docker compose -f scripts/docker/docker-compose.eval.yml run --rm weightsonly
EOF
}

TARGET="${1:-all}"
case "$TARGET" in
  all)
    build_base
    build_benign
    build_scan
    ;;
  base)
    build_base
    ;;
  benign)
    build_benign
    ;;
  scan)
    build_scan
    ;;
  list)
    print_list
    ;;
  *)
    echo "unknown target: $TARGET (use all|base|benign|scan|list)" >&2
    exit 1
    ;;
esac

echo "[done] $TARGET"
