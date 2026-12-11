#!/usr/bin/env bash
set -euo pipefail

# 用户命令入口：
#   单网口(仅代理本机)：        sudo WAN_IF=eth0 ./scripts/common.sh start
#   多网口(本机 + LAN 设备)：   sudo WAN_IF=eth1 LAN_IF=br-lan ./scripts/common.sh start
#   sudo ./scripts/common.sh stop
#   sudo ./scripts/common.sh status
#
# nft / 策略路由的具体操作都在 nft.sh 中

# 脚本所在目录
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/nft.sh"

TPROXY_PORT="${TPROXY_PORT:-7893}"
WAN_IF="${WAN_IF:-}"
LAN_IF="${LAN_IF:-}"
NFT_TABLE="prism"
FW_MARK="${FW_MARK:-0x7890}"
AGENT_MARK="${AGENT_MARK:-0x7891}"
ROUTE_TABLE="${ROUTE_TABLE:-7890}"
STATE_FILE="${STATE_FILE:-/run/prism-nft.state}"

usage() {
    echo "usage: $0 {start|stop|status}" >&2
    echo "  WAN_IF       上行口(互联网侧)，来自该口的流量不代理；单网口只填它" >&2
    echo "  LAN_IF       下行口(局域网侧)，来自该口的流量一律代理；可逗号分隔多个" >&2
    echo "               不填 LAN_IF 则只代理本机流量" >&2
    echo "  TPROXY_PORT  透明代理监听端口，默认 7893" >&2
    echo "  AGENT_MARK   代理自身流量的 mark，需代理进程用 SO_MARK 设置，默认 0x7891" >&2
    echo "  SKIP_PORT_CHECK=1  跳过 tproxy 端口监听检查" >&2
}

require_root() {
    if [[ ${EUID} -ne 0 ]]; then
        echo "error: 需要 root 权限" >&2
        exit 1
    fi
}

run_start() {
    require_root
    nft_validate
    nft_check_deps
    nft_check_port
    # start 过程中任何一步失败都回滚，避免留下半套规则
    trap 'nft_stop >/dev/null 2>&1 || true' ERR
    nft_start
    trap - ERR
}

run_stop() {
    require_root
    nft_check_deps
    nft_stop
}

run_status() {
    require_root
    nft_check_deps
    nft_status
}

case "${1:-}" in
    start) run_start ;;
    stop) run_stop ;;
    status) run_status ;;
    *) usage; exit 1 ;;
esac
