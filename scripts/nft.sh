# nft / 策略路由操作库，由 common.sh source，不单独执行。
# 依赖 common.sh 提供：TPROXY_PORT、WAN_IF、LAN_IF、NFT_TABLE、FW_MARK、AGENT_MARK、ROUTE_TABLE、STATE_FILE。

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo "nft.sh 是库文件，请通过 common.sh 调用" >&2
    exit 1
fi

# 把空格/逗号分隔的接口名列表转成 nft 集合字面量(不带引号)
nft_ifset() {
    local list="${1//,/ }" name out=""
    for name in $list; do
        out+="${out:+, }$name"
    done
    echo "$out"
}

# 校验接口名列表：只允许常见 Linux 接口名字符(字母数字、下划线、点、连字符)
nft_validate_iflist() {
    local list="${1//,/ }" label="$2" name
    for name in $list; do
        if ! [[ "$name" =~ ^[A-Za-z0-9_.-]+$ ]]; then
            echo "error: $label 包含非法接口名 '$name'" >&2
            return 1
        fi
    done
}

nft_validate() {
    nft_validate_iflist "$LAN_IF" "LAN_IF" || return 1
    nft_validate_iflist "$WAN_IF" "WAN_IF" || return 1
    # WAN 与 LAN 接口不能重叠，否则会被 WAN 排除规则吞掉
    local name
    for name in ${WAN_IF//,/ }; do
        if [[ " ${LAN_IF//,/ } " == *" $name "* ]]; then
            echo "error: 接口 $name 同时出现在 WAN_IF 和 LAN_IF 中" >&2
            return 1
        fi
    done
    if ! [[ "$TPROXY_PORT" =~ ^[0-9]+$ ]] || ((TPROXY_PORT < 1 || TPROXY_PORT > 65535)); then
        echo "error: TPROXY_PORT 必须是 1-65535 的端口号" >&2
        return 1
    fi
    if ! [[ "$NFT_TABLE" =~ ^[A-Za-z0-9_]+$ ]]; then
        echo "error: NFT_TABLE 只能包含字母、数字和下划线" >&2
        return 1
    fi
    if ! [[ "$FW_MARK" =~ ^(0x[0-9A-Fa-f]+|[0-9]+)$ ]]; then
        echo "error: FW_MARK 必须是 0x 十六进制或十进制数字" >&2
        return 1
    fi
    if ! [[ "$AGENT_MARK" =~ ^(0x[0-9A-Fa-f]+|[0-9]+)$ ]]; then
        echo "error: AGENT_MARK 必须是 0x 十六进制或十进制数字" >&2
        return 1
    fi
    if ! [[ "$ROUTE_TABLE" =~ ^[0-9]+$ ]]; then
        echo "error: ROUTE_TABLE 必须是数字" >&2
        return 1
    fi
}

nft_check_deps() {
    command -v nft >/dev/null 2>&1 || {
        echo "error: 未找到 nft，请先安装 nftables" >&2
        return 1
    }
    command -v ip >/dev/null 2>&1 || {
        echo "error: 未找到 ip，请先安装 iproute2" >&2
        return 1
    }
}

nft_check_port() {
    if [[ "${SKIP_PORT_CHECK:-0}" == "1" ]]; then
        echo "warn: 已跳过 tproxy 端口检查" >&2
        return 0
    fi
    if ! command -v ss >/dev/null 2>&1; then
        echo "warn: 未找到 ss，跳过 tproxy 端口检查" >&2
        return 0
    fi
    if ! ss -lnt 2>/dev/null | awk 'NR > 1 { print $4 }' | grep -qE "[:.]${TPROXY_PORT}$"; then
        echo "error: tproxy 端口 $TPROXY_PORT 未监听，请先启动 proxy_demo" >&2
        echo "       如确需先加规则，可设置 SKIP_PORT_CHECK=1" >&2
        return 1
    fi
}

nft_start() {
    # 上次异常退出留下的状态，先清理
    if [[ -f "$STATE_FILE" ]]; then
        echo "检测到上次未清理的状态，先回滚"
        nft_stop
    fi

    # 同名表存在但不是本脚本创建的，拒绝覆盖
    if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        echo "error: nft 表 inet $NFT_TABLE 已存在且没有本脚本的状态文件，拒绝覆盖" >&2
        return 1
    fi

    umask 077
    cat >"$STATE_FILE" <<EOF
nft_table=$NFT_TABLE
fw_mark=$FW_MARK
route_table=$ROUTE_TABLE
tproxy_port=$TPROXY_PORT
wan_if=$WAN_IF
lan_if=$LAN_IF
EOF

    # 只清理本脚本自己的策略路由规则(IPv4 / IPv6 各一套)
    while ip rule del fwmark "$FW_MARK" lookup "$ROUTE_TABLE" 2>/dev/null; do :; done
    ip rule add fwmark "$FW_MARK" lookup "$ROUTE_TABLE"
    ip route replace local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"
    while ip -6 rule del fwmark "$FW_MARK" lookup "$ROUTE_TABLE" 2>/dev/null; do :; done
    ip -6 rule add fwmark "$FW_MARK" lookup "$ROUTE_TABLE"
    ip -6 route replace local ::/0 dev lo table "$ROUTE_TABLE"

    nft add table inet "$NFT_TABLE"
    nft add chain inet "$NFT_TABLE" prerouting \
        '{ type filter hook prerouting priority mangle; policy accept; }'
    # output 用 route 类型，设置 mark 后触发重新路由到本地表
    nft add chain inet "$NFT_TABLE" output \
        '{ type route hook output priority mangle; policy accept; }'

    # --- 本机进程流量：OUTPUT 打标，经 lo 回送后在 prerouting 走 TPROXY ---
    # 内网/回环等地址不劫持
    nft add rule inet "$NFT_TABLE" output \
        ip daddr '{ 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }' return
    nft add rule inet "$NFT_TABLE" output \
        ip6 daddr '{ ::1/128, ::/128, fe80::/10, ff00::/8, fc00::/7 }' return
    # 代理进程自身流量放行，避免回环（代理需设置 SO_MARK=AGENT_MARK）
    nft add rule inet "$NFT_TABLE" output meta mark "$AGENT_MARK" return
    nft add rule inet "$NFT_TABLE" output meta nfproto ipv4 \
        tcp dport '{ 80, 443 }' meta mark set "$FW_MARK"
    nft add rule inet "$NFT_TABLE" output meta nfproto ipv6 \
        tcp dport '{ 80, 443 }' meta mark set "$FW_MARK"

    # --- prerouting：本机回送流量 + 局域网转发流量统一入口 ---
    nft add rule inet "$NFT_TABLE" prerouting \
        ip daddr '{ 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }' return
    nft add rule inet "$NFT_TABLE" prerouting \
        ip6 daddr '{ ::1/128, ::/128, fe80::/10, ff00::/8, fc00::/7 }' return
    # 本机流量：已打标、经 lo 回送
    # inet 表内 tproxy 无法推断地址族，必须显式写 tproxy ip/ip6 to
    nft add rule inet "$NFT_TABLE" prerouting iifname "lo" meta nfproto ipv4 meta mark "$FW_MARK" \
        tcp dport '{ 80, 443 }' tproxy ip to :"$TPROXY_PORT" accept
    nft add rule inet "$NFT_TABLE" prerouting iifname "lo" meta nfproto ipv6 meta mark "$FW_MARK" \
        tcp dport '{ 80, 443 }' tproxy ip6 to :"$TPROXY_PORT" accept
    # 来自 WAN 口(互联网侧)的流量一律不代理
    if [[ -n "$WAN_IF" ]]; then
        nft add rule inet "$NFT_TABLE" prerouting iifname { $(nft_ifset "$WAN_IF") } return
    fi
    # 转发流量：只代理 LAN 口进来的流量；不配置 LAN_IF 时仅代理本机流量
    if [[ -n "$LAN_IF" ]]; then
        nft add rule inet "$NFT_TABLE" prerouting iifname { $(nft_ifset "$LAN_IF") } meta nfproto ipv4 \
            tcp dport '{ 80, 443 }' tproxy ip to :"$TPROXY_PORT" meta mark set "$FW_MARK" accept
        nft add rule inet "$NFT_TABLE" prerouting iifname { $(nft_ifset "$LAN_IF") } meta nfproto ipv6 \
            tcp dport '{ 80, 443 }' tproxy ip6 to :"$TPROXY_PORT" meta mark set "$FW_MARK" accept
    fi

    echo "nftables 透明代理已开启: tcp/80,443 -> :$TPROXY_PORT (IPv4 + IPv6)"
    if [[ -n "$LAN_IF" ]]; then
        echo "接管本机流量 + LAN 口转发流量: ${LAN_IF//,/ }"
    else
        echo "仅接管本机流量(未配置 LAN_IF)"
    fi
    echo "代理进程需以 SO_MARK=$AGENT_MARK 标记自身流量"
}

nft_stop() {
    local table="$NFT_TABLE"
    local mark="$FW_MARK"
    local table_id="$ROUTE_TABLE"
    local state_exists=0

    if [[ -f "$STATE_FILE" ]]; then
        state_exists=1
        # 以状态文件为准，避免 stop 时环境变量与 start 不一致
        local value
        value="$(sed -n 's/^nft_table=//p' "$STATE_FILE" | head -n1)"
        table="${value:-$table}"
        value="$(sed -n 's/^fw_mark=//p' "$STATE_FILE" | head -n1)"
        mark="${value:-$mark}"
        value="$(sed -n 's/^route_table=//p' "$STATE_FILE" | head -n1)"
        table_id="${value:-$table_id}"
        nft delete table inet "$table" 2>/dev/null || true
    elif nft list table inet "$table" >/dev/null 2>&1; then
        echo "warn: 未找到状态文件，未删除已存在的 inet $table" >&2
    fi

    # 只删除本脚本自己的规则和路由，不 flush 整个路由表
    while ip rule del fwmark "$mark" lookup "$table_id" 2>/dev/null; do :; done
    ip route del local 0.0.0.0/0 dev lo table "$table_id" 2>/dev/null || true
    while ip -6 rule del fwmark "$mark" lookup "$table_id" 2>/dev/null; do :; done
    ip -6 route del local ::/0 dev lo table "$table_id" 2>/dev/null || true

    if ((state_exists)); then
        rm -f "$STATE_FILE"
    fi

    echo "nftables 透明代理已关闭"
}

nft_status() {
    echo "--- nft table inet $NFT_TABLE ---"
    nft list table inet "$NFT_TABLE" 2>/dev/null || echo "不存在"
    echo "--- ip rule (fwmark $FW_MARK) ---"
    ip rule show | grep -F "fwmark $FW_MARK" || true
    ip -6 rule show | grep -F "fwmark $FW_MARK" || true
    echo "--- ip route table $ROUTE_TABLE ---"
    ip route show table "$ROUTE_TABLE" || true
    ip -6 route show table "$ROUTE_TABLE" || true
    echo "--- tproxy port $TPROXY_PORT ---"
    if command -v ss >/dev/null 2>&1; then
        ss -lnt 2>/dev/null | awk -v port=":$TPROXY_PORT" 'NR == 1 || index($4, port) { print }' || true
    else
        echo "未找到 ss"
    fi
    echo "--- state file $STATE_FILE ---"
    if [[ -f "$STATE_FILE" ]]; then
        cat "$STATE_FILE"
    else
        echo "不存在"
    fi
}
