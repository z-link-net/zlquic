#!/usr/bin/env bash
# 安装 zlquic 绑定的 ngtcp2 核心库（CI 与本地开发共用同一入口）。
#
# 为什么不用发行版包：Ubuntu 24.04 仓库里的 libngtcp2-dev 是 0.12.1，与本仓库
# 绑定的 1.25.0 API 不兼容；把版本钉死在这里，避免"本机绿、CI 红"或反之。
# 只构建库本体（--enable-lib-only）：zlquic 不链接任何 TLS 后端，加密由
# CryptoProvider 从上层注入。
set -Eeuo pipefail

NGTCP2_VERSION="${NGTCP2_VERSION:-v1.25.0}"
PREFIX="${NGTCP2_PREFIX:-/usr/local}"
SRC_DIR="${NGTCP2_SRC_DIR:-/tmp/ngtcp2-src}"

need() {
    command -v "$1" >/dev/null 2>&1 || { echo "缺少构建工具：$1" >&2; exit 1; }
}
need git; need make; need autoconf; need automake; need libtool; need pkg-config

if pkg-config --atleast-version=1.25.0 libngtcp2 2>/dev/null; then
    echo "libngtcp2 已满足版本要求：$(pkg-config --modversion libngtcp2)"
    exit 0
fi

if [[ ! -d "$SRC_DIR/.git" ]]; then
    rm -rf "$SRC_DIR"
    git clone --depth 1 --branch "$NGTCP2_VERSION" https://github.com/ngtcp2/ngtcp2.git "$SRC_DIR"
fi

cd "$SRC_DIR"
./autogen.sh
./configure --prefix="$PREFIX" --enable-lib-only
make -j"$(nproc)"
SUDO=""
[[ $EUID -ne 0 ]] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
$SUDO make install
$SUDO ldconfig || true

echo "已安装 libngtcp2 $(pkg-config --modversion libngtcp2) 到 $PREFIX"
