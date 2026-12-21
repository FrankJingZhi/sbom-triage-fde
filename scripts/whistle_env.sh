#!/usr/bin/env bash
# 把 whistle 代理环境注入当前 shell：让后端进程的出站 HTTPS
# （LLM 网关 / Embedding / Langfuse）也走 127.0.0.1:8888 被抓包。
# 用法：source scripts/whistle_env.sh   之后照常用 npm run dev:backend

WHISTLE_PROXY="${WHISTLE_PROXY:-127.0.0.1:8888}"
# zsh 的 source 场景下 $0 就是本文件路径，bash 下用 BASH_SOURCE 更可靠
_ws_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"

# 1. 代理必须已在监听，否则后端会连不上外网（而不是自动退回直连）
if ! lsof -nP -iTCP:"${WHISTLE_PROXY##*:}" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "whistle 未监听 ${WHISTLE_PROXY}，请先启动 Whistle 客户端" >&2
  return 1 2>/dev/null || exit 1
fi

# 2. CA 混合证书：certifi 的系统 CA + whistle 根证书。
#    httpx 在 SSL_CERT_FILE 存在时会用它替换默认 CA，
#    只放 whistle 根证书会导致其它 HTTPS 全部校验失败。
_ws_ca="${_ws_root}/.whistle/ca-bundle.pem"
mkdir -p "$(dirname "$_ws_ca")"
_ws_root_crt="${HOME}/.WhistleAppData/.whistle/certs/root.crt"
if [ ! -f "$_ws_root_crt" ]; then
  echo "找不到 whistle 根证书 ${_ws_root_crt}，请先在 Whistle 客户端 HTTPS 面板生成证书" >&2
  return 1 2>/dev/null || exit 1
fi
cat "$("${_ws_root}/backend/.venv/bin/python" -m certifi)" "$_ws_root_crt" >"$_ws_ca"

export HTTP_PROXY="http://${WHISTLE_PROXY}"
export HTTPS_PROXY="http://${WHISTLE_PROXY}"
export ALL_PROXY="http://${WHISTLE_PROXY}"
export SSL_CERT_FILE="$_ws_ca"
# 显式清空：任何 localhost 地址（含 Langfuse 3001）都要经过 whistle 才看得见
export NO_PROXY=""
export no_proxy=""

echo "whistle 代理已启用：${WHISTLE_PROXY}（CA: ${_ws_ca}）"
unset _ws_root _ws_ca _ws_root_crt
