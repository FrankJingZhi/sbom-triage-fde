#!/usr/bin/env bash
# 在 whistle 代理环境下执行一条命令（不污染你当前的 shell）。
# 用法：bash scripts/whistle_run.sh npm run dev:backend
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "${ROOT}/scripts/whistle_env.sh"
exec "$@"
