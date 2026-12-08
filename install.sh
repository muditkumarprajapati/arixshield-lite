#!/usr/bin/env bash
# ==============================================================================
# ArixShield Lite — Automated Installer
# ==============================================================================
set -euo pipefail

REPO_URL="https://github.com/muditkumarprajapati/arixshield-lite.git"
INSTALL_DIR="/opt/arixshield-lite"

C1='\033[38;5;208m'
MINT='\033[38;5;48m'
RED='\033[38;5;196m'
WHITE='\033[1;38;5;255m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}✘ Please run as root.${NC}"
    exit 1
fi

echo -e "${C1}◆ Installing ArixShield Lite (XDP / eBPF DDoS Mitigator)...${NC}"

if command -v apt-get &>/dev/null; then
    apt-get update -qq
    apt-get install -y -qq clang llvm libbpf-dev iproute2 make git curl
    apt-get install -y -qq "linux-headers-$(uname -r)" 2>/dev/null || apt-get install -y -qq linux-libc-dev || true
    apt-get install -y -qq bpftool 2>/dev/null || apt-get install -y -qq linux-tools-common "linux-tools-$(uname -r)" linux-tools-generic 2>/dev/null || true
elif command -v dnf &>/dev/null; then
    dnf install -y -q clang llvm libbpf-devel kernel-headers bpftool iproute make git curl
fi

rm -rf "$INSTALL_DIR"
git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
cd "$INSTALL_DIR"
make install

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
systemctl enable --now arixshield.service

echo -e "\n${MINT}✔ ArixShield Lite installed and active!${NC}"
echo -e " ${WHITE}Live Graphs :${NC} ${C1}arixshield monitor${NC}"
echo -e " ${WHITE}Config File :${NC} /etc/arixshield-lite/arixshield.conf\n"
