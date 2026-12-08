#!/usr/bin/env bash
# ==============================================================================
# ArixShield Lite — Automated Installer / Updater / Uninstaller
# ==============================================================================
set -euo pipefail

REPO_URL="https://github.com/muditkumarprajapati/arixshield-lite.git"
INSTALL_DIR="/opt/arixshield-lite"

C1='\033[38;5;208m'
C2='\033[38;5;221m'
MINT='\033[38;5;48m'
RED='\033[38;5;196m'
WHITE='\033[1;38;5;255m'
GRAY='\033[38;5;244m'
DARK='\033[38;5;239m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}✘ Please run as root.${NC}"
    exit 1
fi

install_deps() {
    if command -v apt-get &>/dev/null; then
        apt-get update -qq
        apt-get install -y -qq clang llvm libbpf-dev iproute2 make git curl
        apt-get install -y -qq "linux-headers-$(uname -r)" 2>/dev/null || apt-get install -y -qq linux-libc-dev || true
        apt-get install -y -qq bpftool 2>/dev/null || apt-get install -y -qq linux-tools-common "linux-tools-$(uname -r)" linux-tools-generic 2>/dev/null || true
    elif command -v dnf &>/dev/null; then
        dnf install -y -q clang llvm libbpf-devel kernel-headers bpftool iproute make git curl
    fi
}

write_service() {
    cat << 'EOF_SVC' > /etc/systemd/system/arixshield.service
[Unit]
Description=ArixShield Lite XDP DDoS Mitigator
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/arixshield attach
ExecStop=/usr/local/bin/arixshield detach

[Install]
WantedBy=multi-user.target
EOF_SVC
    systemctl daemon-reload
    systemctl enable arixshield.service >/dev/null 2>&1 || true
}

do_install() {
    echo -e "\n${C1}◆ Installing ArixShield Lite (XDP / eBPF DDoS Mitigator)...${NC}"
    install_deps
    rm -rf "$INSTALL_DIR"
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
    cd "$INSTALL_DIR"
    make install
    write_service
    systemctl restart arixshield.service
    echo -e "\n${MINT}✔ ArixShield Lite installed and active!${NC}"
    echo -e " ${WHITE}Live Graphs :${NC} ${C1}arixshield monitor${NC}"
    echo -e " ${WHITE}Help Menu   :${NC} ${C2}arixshield help${NC}"
    echo -e " ${WHITE}Config File :${NC} /etc/arixshield-lite/arixshield.conf\n"
}

do_update() {
    echo -e "\n${C1}◆ Updating ArixShield Lite...${NC}"
    if [[ ! -d "${INSTALL_DIR}/.git" ]]; then
        echo -e "${C2}● Existing install not found — running fresh install...${NC}"
        do_install
        return
    fi
    cd "$INSTALL_DIR"
    git fetch --depth 1 origin main
    git reset --hard origin/main
    make clean && make install
    write_service
    systemctl restart arixshield.service
    echo -e "\n${MINT}✔ ArixShield Lite updated & reloaded (config preserved)!${NC}"
    echo -e " ${WHITE}Live Graphs :${NC} ${C1}arixshield monitor${NC}"
    echo -e " ${WHITE}Help Menu   :${NC} ${C2}arixshield help${NC}\n"
}

do_uninstall() {
    echo -e "\n${RED}◆ Uninstalling ArixShield Lite...${NC}"
    if [[ -x "/usr/local/bin/arixshield" ]]; then
        /usr/local/bin/arixshield detach 2>/dev/null || true
    fi
    systemctl stop arixshield.service 2>/dev/null || true
    systemctl disable arixshield.service 2>/dev/null || true
    rm -f /etc/systemd/system/arixshield.service
    systemctl daemon-reload 2>/dev/null || true
    rm -f /usr/local/bin/arixshield
    rm -rf "$INSTALL_DIR" /sys/fs/bpf/arixshield_lite
    read -rp "Remove config directory /etc/arixshield-lite? [y/N]: " rm_cfg
    if [[ "${rm_cfg:-n}" =~ ^[Yy]$ ]]; then
        rm -rf /etc/arixshield-lite
    fi
    echo -e "\n${MINT}✔ ArixShield Lite uninstalled cleanly.${NC}\n"
}

case "${1:-}" in
    --install)   do_install; exit 0 ;;
    --update)    do_update; exit 0 ;;
    --uninstall) do_uninstall; exit 0 ;;
esac

clear
echo -e ""
echo -e " ${C1}◆ ARIXSHIELD LITE${NC} ${DARK}│${NC} ${WHITE}XDP / eBPF DDoS Mitigator & UDP Filter${NC}"
echo -e " ${DARK}╭─────────────────────────────────────────────────────────────────────────────╮${NC}"
echo -e " ${DARK}│${NC}  ${C1}[1]${NC} ${WHITE}Install Arixshield-Lite${NC}                                                 ${DARK}│${NC}"
echo -e " ${DARK}│${NC}  ${C2}[2]${NC} ${WHITE}Update Arixshield-Lite${NC}                                                  ${DARK}│${NC}"
echo -e " ${DARK}│${NC}  ${RED}[3]${NC} ${WHITE}Uninstall Arixshield-Lite${NC}                                               ${DARK}│${NC}"
echo -e " ${DARK}│${NC}  ${GRAY}[0] Exit${NC}                                                                    ${DARK}│${NC}"
echo -e " ${DARK}╰─────────────────────────────────────────────────────────────────────────────╯${NC}"
echo -ne " ${C1}➜${NC} ${WHITE}Select Option${NC} ${GRAY}(0-3):${NC} "
read -r choice || true

case "$choice" in
    1) do_install ;;
    2) do_update ;;
    3) do_uninstall ;;
    0|*) echo -e "${GRAY}Exited.${NC}"; exit 0 ;;
esac
