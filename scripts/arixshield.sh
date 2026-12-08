#!/usr/bin/env bash
# ==============================================================================
# ArixShield Lite — XDP / eBPF DDoS Mitigator & Live Graph Monitor
# Author: Mudit Kumar Prajapati (muditkumar.net)
# ==============================================================================
set -euo pipefail

CONF_FILE="/etc/arixshield-lite/arixshield.conf"
BPF_OBJ="/opt/arixshield-lite/build/arixshield_xdp.o"
PIN_DIR="/sys/fs/bpf/arixshield_lite"

[[ -f "$CONF_FILE" ]] && source "$CONF_FILE"

C1='\033[38;5;208m'   # Warm Orange
C2='\033[38;5;221m'   # Amber Gold
MINT='\033[38;5;48m'  # Emerald
RED='\033[38;5;196m'  # Crimson
WHITE='\033[1;38;5;255m'
GRAY='\033[38;5;244m'
DARK='\033[38;5;239m'
BOLD='\033[1m'
NC='\033[0m'

detect_iface() {
    if [[ -n "${INTERFACE:-}" ]] && ip link show "$INTERFACE" &>/dev/null; then
        echo "$INTERFACE"
        return
    fi
    ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || \
    ip -o link show up | awk -F': ' '$2 != "lo" {print $2; exit}'
}

ip_to_hex_le() {
    local ip="$1"
    local a b c d
    IFS='.' read -r a b c d <<< "$ip"
    printf "0x%02x 0x%02x 0x%02x 0x%02x" "$a" "$b" "$c" "$d"
}

u32_to_hex_le() {
    local v="$1"
    printf "0x%02x 0x%02x 0x%02x 0x%02x" $((v & 0xff)) $(((v >> 8) & 0xff)) $(((v >> 16) & 0xff)) $(((v >> 24) & 0xff))
}

apply_config_maps() {
    command -v bpftool &>/dev/null || return 0
    [[ -e "${PIN_DIR}/config_map" ]] || return 0

    local udp_lim="${UDP_PPS_LIMIT:-1500}"
    local syn_lim="${SYN_PPS_LIMIT:-250}"
    local icmp_lim="${ICMP_PPS_LIMIT:-30}"
    local block_amp="${BLOCK_AMP_PORTS:-1}"
    local auto_mit="${AUTO_MITIGATE:-1}"
    local auto_blk="${AUTO_BLOCK:-1}"
    local raknet_port="${RAKNET_PORT:-0}"

    bpftool map update pinned "${PIN_DIR}/config_map" key 0x00 0x00 0x00 0x00 value $(u32_to_hex_le "$udp_lim") 2>/dev/null || true
    bpftool map update pinned "${PIN_DIR}/config_map" key 0x01 0x00 0x00 0x00 value $(u32_to_hex_le "$syn_lim") 2>/dev/null || true
    bpftool map update pinned "${PIN_DIR}/config_map" key 0x02 0x00 0x00 0x00 value $(u32_to_hex_le "$icmp_lim") 2>/dev/null || true
    bpftool map update pinned "${PIN_DIR}/config_map" key 0x03 0x00 0x00 0x00 value $(u32_to_hex_le "$block_amp") 2>/dev/null || true
    bpftool map update pinned "${PIN_DIR}/config_map" key 0x04 0x00 0x00 0x00 value $(u32_to_hex_le "$auto_mit") 2>/dev/null || true
    bpftool map update pinned "${PIN_DIR}/config_map" key 0x05 0x00 0x00 0x00 value $(u32_to_hex_le "$auto_blk") 2>/dev/null || true
    bpftool map update pinned "${PIN_DIR}/config_map" key 0x06 0x00 0x00 0x00 value $(u32_to_hex_le "$raknet_port") 2>/dev/null || true

    if [[ -e "${PIN_DIR}/acl_map" ]]; then
        IFS=',' read -ra WL <<< "${WHITELIST_IPS:-}"
        for ip in "${WL[@]}"; do
            ip="${ip// /}"
            [[ -n "$ip" ]] && bpftool map update pinned "${PIN_DIR}/acl_map" key $(ip_to_hex_le "$ip") value 0x01 2>/dev/null || true
        done
        IFS=',' read -ra BL <<< "${BLACKLIST_IPS:-}"
        for ip in "${BL[@]}"; do
            ip="${ip// /}"
            [[ -n "$ip" ]] && bpftool map update pinned "${PIN_DIR}/acl_map" key $(ip_to_hex_le "$ip") value 0x02 2>/dev/null || true
        done
    fi
}

cmd_attach() {
    local iface
    iface="$(detect_iface)"
    if [[ -z "$iface" ]]; then
        echo -e "${RED}✘ Could not detect primary network interface.${NC}"
        exit 1
    fi
    if [[ ! -f "$BPF_OBJ" ]]; then
        echo -e "${RED}✘ Compiled eBPF object not found at ${BPF_OBJ}. Run make install first.${NC}"
        exit 1
    fi

    mkdir -p /sys/fs/bpf
    mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
    rm -rf "$PIN_DIR"
    mkdir -p "$PIN_DIR"

    ip link set dev "$iface" xdp off 2>/dev/null || true
    ip link set dev "$iface" xdpgeneric off 2>/dev/null || true

    local mode="${XDP_MODE:-auto}"
    local attached="false"

    if [[ "$mode" == "drv" || "$mode" == "auto" ]]; then
        if ip link set dev "$iface" xdpdrv obj "$BPF_OBJ" sec xdp 2>/dev/null; then
            attached="drv"
        fi
    fi
    if [[ "$attached" == "false" && ("$mode" == "generic" || "$mode" == "auto") ]]; then
        if ip link set dev "$iface" xdpgeneric obj "$BPF_OBJ" sec xdp; then
            attached="generic"
        fi
    fi

    if [[ "$attached" == "false" ]]; then
        echo -e "${RED}✘ Failed to attach XDP filter on ${iface}.${NC}"
        exit 1
    fi

    # Pin maps for live telemetry & ACL updates
    if command -v bpftool &>/dev/null; then
        local prog_id
        prog_id="$(bpftool net show dev "$iface" 2>/dev/null | grep -oE 'id [0-9]+' | head -n1 | awk '{print $2}' || true)"
        if [[ -n "$prog_id" ]]; then
            local map_ids
            map_ids="$(bpftool prog show id "$prog_id" 2>/dev/null | grep -oE 'map_ids [0-9,]+' | cut -d' ' -f2 | tr ',' ' ' || true)"
            for mid in $map_ids; do
                local mname
                mname="$(bpftool map show id "$mid" 2>/dev/null | grep -oE 'name [a-zA-Z0-9_]+' | awk '{print $2}' || true)"
                [[ -n "$mname" ]] && bpftool map pin id "$mid" "${PIN_DIR}/${mname}" 2>/dev/null || true
            done
        fi
    fi

    apply_config_maps
    echo -e "${MINT}✔ ArixShield Lite XDP attached on ${WHITE}${iface}${MINT} (mode: ${C2}${attached}${MINT})${NC}"
}

cmd_detach() {
    local iface
    iface="$(detect_iface)"
    ip link set dev "$iface" xdp off 2>/dev/null || true
    ip link set dev "$iface" xdpgeneric off 2>/dev/null || true
    rm -rf "$PIN_DIR"
    echo -e "${C2}● ArixShield Lite XDP detached from ${iface}.${NC}"
}

read_stat_idx() {
    local idx="$1"
    if command -v bpftool &>/dev/null && [[ -e "${PIN_DIR}/stats_map" ]]; then
        local key_hex
        key_hex="$(u32_to_hex_le "$idx")"
        bpftool -j map lookup pinned "${PIN_DIR}/stats_map" key $key_hex 2>/dev/null \
            | grep -oE '"value":[[:space:]]*[0-9]+' | awk -F: '{s+=$2} END{print s+0}' || echo 0
    else
        echo 0
    fi
}

read_top_ips() {
    command -v bpftool &>/dev/null || return 0
    [[ -e "${PIN_DIR}/rate_map" ]] || return 0

    if command -v python3 &>/dev/null; then
        bpftool -j map dump pinned "${PIN_DIR}/rate_map" 2>/dev/null | python3 -c '
import sys, json
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
rows = []
for item in data:
    k = item.get("key")
    v = item.get("value")
    if isinstance(k, list) and len(k) == 4:
        ip = ".".join(str(int(x, 16) if isinstance(x, str) else int(x)) for x in k)
    else:
        continue
    if isinstance(v, list) and len(v) >= 24:
        b = [int(x, 16) if isinstance(x, str) else int(x) for x in v]
        total = int.from_bytes(bytes(b[8:16]), "little")
        dropped = int.from_bytes(bytes(b[16:24]), "little")
    elif isinstance(item.get("formatted"), dict):
        fv = item["formatted"].get("value", {})
        total = int(fv.get("total_pkts", 0))
        dropped = int(fv.get("dropped_pkts", 0))
    else:
        continue
    if total > 0:
        rows.append((total, dropped, ip))
rows.sort(reverse=True)
for idx, (tot, drp, ip) in enumerate(rows[:8], 1):
    print(f"{idx}|{ip}|{tot}|{drp}")
' 2>/dev/null || true
    fi
}

draw_bar() {
    local val="$1" max="$2" width="${3:-30}" color="${4:-$C1}"
    [[ "$max" -le 0 ]] && max=1
    local filled=$(( val * width / max ))
    [[ "$filled" -gt "$width" ]] && filled=$width
    local empty=$(( width - filled ))
    local bar=""
    for ((i=0; i<filled; i++)); do bar+="█"; done
    for ((i=0; i<empty; i++)); do bar+="░"; done
    printf "${color}%s${NC}" "$bar"
}

spark_char() {
    local val="$1" max="$2"
    local chars=("▁" "▂" "▃" "▄" "▅" "▆" "▇" "█")
    [[ "$max" -le 0 ]] && max=1
    local idx=$(( val * 7 / max ))
    [[ "$idx" -lt 0 ]] && idx=0
    [[ "$idx" -gt 7 ]] && idx=7
    printf "%s" "${chars[$idx]}"
}

cmd_monitor() {
    local iface
    iface="$(detect_iface)"
    local pps_history=()
    local drop_history=()

    local prev_rx_pkts prev_rx_bytes prev_tx_bytes prev_drop
    prev_rx_pkts="$(cat "/sys/class/net/${iface}/statistics/rx_packets" 2>/dev/null || echo 0)"
    prev_rx_bytes="$(cat "/sys/class/net/${iface}/statistics/rx_bytes" 2>/dev/null || echo 0)"
    prev_tx_bytes="$(cat "/sys/class/net/${iface}/statistics/tx_bytes" 2>/dev/null || echo 0)"
    prev_drop="$(read_stat_idx 2)"

    trap 'echo -e "\n${NC}"; exit 0' INT TERM

    while true; do
        local key=""
        read -rsn1 -t 1 key || true
        case "$key" in
            b|B)
                echo ""
                read -rp "Enter IPv4 to Blacklist (XDP_DROP): " bl_ip
                [[ -n "$bl_ip" ]] && cmd_acl blacklist "$bl_ip" && sleep 1
                ;;
            w|W)
                echo ""
                read -rp "Enter IPv4 to Whitelist (XDP_PASS): " wl_ip
                [[ -n "$wl_ip" ]] && cmd_acl whitelist "$wl_ip" && sleep 1
                ;;
            u|U)
                echo ""
                read -rp "Enter IPv4 to Unblock: " ub_ip
                [[ -n "$ub_ip" ]] && cmd_acl unblock "$ub_ip" && sleep 1
                ;;
            a|A)
                if [[ "${AUTO_MITIGATE:-1}" == "0" ]]; then
                    cmd_auto_mitigate on >/dev/null
                else
                    cmd_auto_mitigate off >/dev/null
                fi
                ;;
            q|Q)
                echo -e "\n${NC}"
                exit 0
                ;;
        esac
        local cur_rx_pkts cur_rx_bytes cur_tx_bytes
        cur_rx_pkts="$(cat "/sys/class/net/${iface}/statistics/rx_packets" 2>/dev/null || echo 0)"
        cur_rx_bytes="$(cat "/sys/class/net/${iface}/statistics/rx_bytes" 2>/dev/null || echo 0)"
        cur_tx_bytes="$(cat "/sys/class/net/${iface}/statistics/tx_bytes" 2>/dev/null || echo 0)"

        local total_pkts passed_pkts drop_udp drop_syn drop_icmp drop_bl drop_mal
        total_pkts="$(read_stat_idx 0)"
        passed_pkts="$(read_stat_idx 1)"
        drop_udp="$(read_stat_idx 2)"
        drop_syn="$(read_stat_idx 3)"
        drop_icmp="$(read_stat_idx 4)"
        drop_bl="$(read_stat_idx 5)"
        drop_mal="$(read_stat_idx 6)"

        local total_drop=$((drop_udp + drop_syn + drop_icmp + drop_bl + drop_mal))
        local pps=$((cur_rx_pkts - prev_rx_pkts))
        local dpps=$((drop_udp - prev_drop))
        [[ $pps -lt 0 ]] && pps=0
        [[ $dpps -lt 0 ]] && dpps=0

        local rx_mbps tx_mbps
        rx_mbps="$(awk "BEGIN {printf \"%.2f\", ((${cur_rx_bytes} - ${prev_rx_bytes}) * 8) / 1000000}")"
        tx_mbps="$(awk "BEGIN {printf \"%.2f\", ((${cur_tx_bytes} - ${prev_tx_bytes}) * 8) / 1000000}")"

        prev_rx_pkts="$cur_rx_pkts"
        prev_rx_bytes="$cur_rx_bytes"
        prev_tx_bytes="$cur_tx_bytes"
        prev_drop="$drop_udp"

        pps_history+=("$pps")
        drop_history+=("$dpps")
        [[ ${#pps_history[@]} -gt 36 ]] && pps_history=("${pps_history[@]:1}")
        [[ ${#drop_history[@]} -gt 36 ]] && drop_history=("${drop_history[@]:1}")

        local max_pps=10
        for v in "${pps_history[@]}"; do [[ $v -gt $max_pps ]] && max_pps=$v; done
        local max_drop=10
        for v in "${drop_history[@]}"; do [[ $v -gt $max_drop ]] && max_drop=$v; done

        local pps_spark="" drop_spark=""
        for v in "${pps_history[@]}"; do pps_spark+="$(spark_char "$v" "$max_pps")"; done
        for v in "${drop_history[@]}"; do drop_spark+="$(spark_char "$v" "$max_drop")"; done

        local xdp_state="${RED}○ DETACHED${NC}"
        ip link show "$iface" 2>/dev/null | grep -q "xdp" && xdp_state="${MINT}● ACTIVE (XDP)${NC}"
        local auto_state="${MINT}ON${NC}"
        [[ "${AUTO_MITIGATE:-1}" == "0" ]] && auto_state="${C2}MONITOR-ONLY${NC}"

        clear
        echo -e ""
        echo -e " ${C1}◆ ARIXSHIELD LITE${NC} ${DARK}│${NC} ${WHITE}DDoS Mitigator & Live Traffic Graph${NC} ${DARK}│${NC} ${GRAY}Ctrl+C to exit${NC}"
        echo -e " ${DARK}╭─────────────────────────────────────────────────────────────────────────────╮${NC}"
        printf " ${DARK}│${NC}  ${GRAY}Interface :${NC} ${WHITE}%-12s${NC} ${GRAY}Status :${NC} %b  ${GRAY}Auto:${NC} %b\n" "$iface" "$xdp_state" "$auto_state"
        printf " ${DARK}│${NC}  ${GRAY}RX Rate   :${NC} ${MINT}%-7s Mbps${NC} ${GRAY}TX Rate:${NC} ${C2}%-7s Mbps${NC} ${GRAY}PPS:${NC} ${WHITE}%-10s${NC}\n" "$rx_mbps" "$tx_mbps" "$pps"
        echo -e " ${DARK}╰─────────────────────────────────────────────────────────────────────────────╯${NC}"
        echo -e ""
        echo -e " ${DARK}╭──${NC} ${C1}📊 LIVE PACKET & MITIGATION GRAPHS${NC} ${DARK}───────────────────────────────────────╮${NC}"
        printf " ${DARK}│${NC}  ${GRAY}RX PPS Trend  :${NC} ${MINT}%-36s${NC} ${GRAY}(peak: %s/s)${NC}\n" "$pps_spark" "$max_pps"
        printf " ${DARK}│${NC}  ${GRAY}UDP Drop Trend:${NC} ${RED}%-36s${NC} ${GRAY}(peak: %s/s)${NC}\n" "$drop_spark" "$max_drop"
        echo -e " ${DARK}├─────────────────────────────────────────────────────────────────────────────┤${NC}"

        local bar_max=$((total_drop > 0 ? total_drop : 1))
        printf " ${DARK}│${NC}  ${GRAY}UDP Floods    :${NC} "; draw_bar "$drop_udp" "$bar_max" 28 "$C1"; printf " ${WHITE}%10s pkts${NC}\n" "$drop_udp"
        printf " ${DARK}│${NC}  ${GRAY}SYN / Invalid :${NC} "; draw_bar "$drop_syn" "$bar_max" 28 "$C2"; printf " ${WHITE}%10s pkts${NC}\n" "$drop_syn"
        printf " ${DARK}│${NC}  ${GRAY}ICMP Floods   :${NC} "; draw_bar "$drop_icmp" "$bar_max" 28 "$MINT"; printf " ${WHITE}%10s pkts${NC}\n" "$drop_icmp"
        printf " ${DARK}│${NC}  ${GRAY}ACL Blacklist :${NC} "; draw_bar "$drop_bl" "$bar_max" 28 "$RED"; printf " ${WHITE}%10s pkts${NC}\n" "$drop_bl"
        printf " ${DARK}│${NC}  ${GRAY}Total Mitig.  :${NC} ${RED}%-12s${NC} ${GRAY}Passed:${NC} ${MINT}%-12s${NC} ${GRAY}Total:${NC} ${WHITE}%s${NC}\n" "$total_drop" "$passed_pkts" "$total_pkts"
        echo -e " ${DARK}╰─────────────────────────────────────────────────────────────────────────────╯${NC}"
        echo -e ""
        echo -e " ${DARK}╭──${NC} ${C2}🌐 TOP 8 SOURCE IPs (LIVE KERNEL rate_map)${NC} ${DARK}────────────────────────────────╮${NC}"
        printf " ${DARK}│${NC}  ${GRAY}%-3s %-18s %-14s %-14s %-16s${NC}\n" "#" "Source IP" "Total Pkts" "Dropped" "Action"
        local top_ips
        top_ips="$(read_top_ips)"
        if [[ -z "$top_ips" ]]; then
            printf " ${DARK}│${NC}  ${GRAY}%-68s${NC}\n" "Waiting for live IPv4 packets..."
        else
            while IFS='|' read -r r_idx r_ip r_tot r_drp; do
                local r_act="${MINT}PASSING${NC}"
                [[ "${r_drp:-0}" -gt 0 ]] && r_act="${RED}MITIGATING${NC}"
                printf " ${DARK}│${NC}  ${C2}%-3s${NC} ${WHITE}%-18s${NC} ${C1}%-14s${NC} ${RED}%-14s${NC} %b\n" "$r_idx" "$r_ip" "$r_tot" "$r_drp" "$r_act"
            done <<< "$top_ips"
        fi
        echo -e " ${DARK}╰─────────────────────────────────────────────────────────────────────────────╯${NC}"
        echo -e "  ${C1}[B]${NC} Blacklist IP   ${MINT}[W]${NC} Whitelist IP   ${C2}[U]${NC} Unblock IP   ${GRAY}[A]${NC} Auto-Mitigate   ${RED}[Q]${NC} Quit"
    done
}

persist_acl_conf() {
    local action="$1" ip="$2"
    [[ -f "$CONF_FILE" ]] || return 0
    local var="WHITELIST_IPS"
    [[ "$action" == "blacklist" ]] && var="BLACKLIST_IPS"

    local cur
    cur="$(grep -E "^${var}=" "$CONF_FILE" 2>/dev/null | cut -d'"' -f2 || true)"
    if [[ "$action" == "unblock" ]]; then
        for v in WHITELIST_IPS BLACKLIST_IPS; do
            local val
            val="$(grep -E "^${v}=" "$CONF_FILE" 2>/dev/null | cut -d'"' -f2 || true)"
            local updated
            updated="$(echo "$val" | tr ',' '\n' | grep -vx "$ip" | paste -sd',' - || true)"
            sed -i "s|^${v}=.*|${v}=\"${updated}\"|" "$CONF_FILE" 2>/dev/null || true
        done
    else
        if ! echo "$cur" | tr ',' '\n' | grep -qx "$ip"; then
            local next="${cur:+${cur},}${ip}"
            sed -i "s|^${var}=.*|${var}=\"${next}\"|" "$CONF_FILE" 2>/dev/null || true
        fi
    fi
}

cmd_acl() {
    local action="$1" ip="$2"
    local val="0x01"
    [[ "$action" == "blacklist" ]] && val="0x02"
    if [[ "$action" == "unblock" ]]; then
        bpftool map delete pinned "${PIN_DIR}/acl_map" key $(ip_to_hex_le "$ip") 2>/dev/null || true
        persist_acl_conf unblock "$ip"
        echo -e "${C2}● Removed ${ip} from ArixShield ACL.${NC}"
    else
        bpftool map update pinned "${PIN_DIR}/acl_map" key $(ip_to_hex_le "$ip") value "$val"
        persist_acl_conf "$action" "$ip"
        echo -e "${MINT}✔ Added ${ip} to ArixShield ${action}.${NC}"
    fi
}

cmd_auto_mitigate() {
    local mode="${1:-status}"
    case "$mode" in
        on|enable|1)
            if [[ -f "$CONF_FILE" ]]; then
                grep -q "^AUTO_MITIGATE=" "$CONF_FILE" && sed -i 's/^AUTO_MITIGATE=.*/AUTO_MITIGATE=1/' "$CONF_FILE" || echo "AUTO_MITIGATE=1" >> "$CONF_FILE"
                AUTO_MITIGATE=1
            fi
            apply_config_maps
            echo -e "${MINT}✔ Auto-Mitigate ENABLED (floods are dropped at XDP layer).${NC}"
            ;;
        off|disable|0)
            if [[ -f "$CONF_FILE" ]]; then
                grep -q "^AUTO_MITIGATE=" "$CONF_FILE" && sed -i 's/^AUTO_MITIGATE=.*/AUTO_MITIGATE=0/' "$CONF_FILE" || echo "AUTO_MITIGATE=0" >> "$CONF_FILE"
                AUTO_MITIGATE=0
            fi
            apply_config_maps
            echo -e "${C2}● Auto-Mitigate DISABLED (monitor-only mode; manual blacklist still active).${NC}"
            ;;
        *)
            if [[ "${AUTO_MITIGATE:-1}" == "1" ]]; then
                echo -e "${MINT}● Auto-Mitigate: ENABLED${NC}"
            else
                echo -e "${C2}○ Auto-Mitigate: DISABLED (monitor-only)${NC}"
            fi
            ;;
    esac
}

cmd_help() {
    echo -e ""
    echo -e " ${C1}◆ ARIXSHIELD LITE${NC} ${DARK}│${NC} ${WHITE}XDP / eBPF DDoS Mitigator & UDP Filter${NC}"
    echo -e " ${DARK}─────────────────────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${WHITE}Usage:${NC} ${C2}arixshield <command> [args]${NC}"
    echo -e ""
    echo -e "  ${C1}monitor${NC} | ${C1}graph${NC}           Open live RX/TX Mbps, PPS & mitigation graphs"
    echo -e "  ${C1}status${NC}                    Show XDP attachment status on primary NIC"
    echo -e "  ${C1}attach${NC} | ${C1}start${NC}            Attach XDP eBPF filter to primary NIC"
    echo -e "  ${C1}detach${NC} | ${C1}stop${NC}             Detach XDP filter from primary NIC"
    echo -e "  ${C1}auto-mitigate${NC} ${C2}<on|off>${NC}    Enable XDP_DROP auto-mitigation or monitor-only mode"
    echo -e "  ${C1}reload${NC}                    Hot-reload /etc/arixshield-lite/arixshield.conf"
    echo -e "  ${C1}whitelist${NC} ${C2}<ip>${NC}            Always allow IPv4 address (XDP_PASS)"
    echo -e "  ${C1}blacklist${NC} ${C2}<ip>${NC}            Drop IPv4 address at NIC driver level (XDP_DROP)"
    echo -e "  ${C1}unblock${NC} ${C2}<ip>${NC}              Remove IPv4 address from eBPF ACL map"
    echo -e "  ${C1}help${NC}                      Show this help message"
    echo -e ""
}

case "${1:-status}" in
    attach|start)   cmd_attach ;;
    detach|stop)    cmd_detach ;;
    monitor|graph)  cmd_monitor ;;
    reload)         apply_config_maps; echo -e "${MINT}✔ Reloaded ArixShield Lite config maps.${NC}" ;;
    auto-mitigate)  cmd_auto_mitigate "${2:-status}" ;;
    whitelist)      cmd_acl whitelist "${2:?Usage: arixshield whitelist <ip>}" ;;
    blacklist)      cmd_acl blacklist "${2:?Usage: arixshield blacklist <ip>}" ;;
    unblock)        cmd_acl unblock "${2:?Usage: arixshield unblock <ip>}" ;;
    help|-h|--help) cmd_help ;;
    status|*)
        iface="$(detect_iface)"
        echo -e "${C1}◆ ArixShield Lite${NC} | Interface: ${WHITE}${iface}${NC}"
        ip link show "$iface" | grep -E "mtu|xdp" || true
        ;;
esac
