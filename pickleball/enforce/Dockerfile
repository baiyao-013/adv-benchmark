# 上游 PickleBall 子模块内构建（build context = pickleball/enforce/）。
# adv_benchmark 请用仓库根目录 + scripts/docker/Dockerfile.pickleball-enforce
# （enforce 源文件 canonical 副本在 scripts/pickleball/）。
FROM debian:12

# 切换 Debian 软件源到阿里云镜像，国内网络下 apt update / install 从 10+ 分钟降到 30~60 秒。
# Debian 12 (bookworm) 默认用 deb822 格式的 /etc/apt/sources.list.d/debian.sources；
# 老镜像也可能只有 /etc/apt/sources.list。两种都尝试替换，互不影响。
RUN sed -i 's@deb.debian.org@mirrors.aliyun.com@g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
    && sed -i 's@deb.debian.org@mirrors.aliyun.com@g' /etc/apt/sources.list 2>/dev/null || true \
    && sed -i 's@security.debian.org@mirrors.aliyun.com/debian-security@g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true \
    && sed -i 's@security.debian.org@mirrors.aliyun.com/debian-security@g' /etc/apt/sources.list 2>/dev/null || true

# --no-install-recommends 避免 python3-dev 顺手拉一堆 libasan8 / liblsan0 / libtsan2
# sanitizer 共享库，单这一项就能少下几百 MB。
RUN apt update && apt install -y --no-install-recommends \
        python3-dev python3-pip python3-venv vim git-lfs ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /root

ENV VIRTUAL_ENV=/root/pickle-venv
RUN python3 -m venv $VIRTUAL_ENV
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

# 给 venv 内的 pip 配清华源，后续 transformers 等纯 PyPI 包走国内镜像。
# PyTorch CPU 轮子只在 download.pytorch.org，所以下面单独 --index-url 走官方。
RUN pip3 install --upgrade pip \
    && pip3 config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple

# Back up original pickle.py
RUN cp /usr/lib/python3.11/pickle.py /root/pickle-bak.py

COPY enforce.py /usr/lib/python3.11/pickle.py
COPY pklballcheck.py /usr/lib/python3.11/pklballcheck.py

# PyTorch CPU 专版 wheel 国内镜像不全，仍走官方源；--no-cache-dir 节省镜像体积。
RUN pip3 install --no-cache-dir \
        torch==2.5.0+cpu torchvision==0.20.0 torchaudio==2.5.0 \
        --index-url https://download.pytorch.org/whl/cpu

RUN pip3 install --no-cache-dir transformers==4.46.1

# 本实验额外用到的 loader：
#   joblib   -> craft_model/joblib_*.joblib
# 注意：keras / tensorflow 依赖太重（>1 GB），暂不写进镜像；keras 路线样本预期归类
# 为 N_A / CRASHED，等到要专项分析 .keras 时再单独 build 一个扩展镜像。
RUN pip3 install --no-cache-dir joblib

RUN mkdir -p /root/policies
WORKDIR /load-model
