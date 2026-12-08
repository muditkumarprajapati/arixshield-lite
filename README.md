<div align="center">

<img src="assets/poster.jpg" alt="ArixShield Lite — XDP / eBPF DDoS Mitigator & UDP Filter" width="100%" />

# 🛡️ ArixShield Lite — DDoS Mitigator

**Kernel-Level XDP / eBPF DDoS Protection, UDP Flood Filter & Live Traffic Monitor**  
*Built for Linux VPS, Game Servers, and Cloud Hosting Nodes by [Mudit Kumar Prajapati](https://muditkumar.net)*

[![License: MIT](https://img.shields.io/badge/License-MIT-F25C05?style=flat-square)](#)
[![Engine](https://img.shields.io/badge/Engine-XDP%20%2F%20eBPF-1D232A?style=flat-square&logo=linux&logoColor=white)](#architecture)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%20%7C%20Debian%20%7C%20AlmaLinux%20%7C%20Rocky-2563EB?style=flat-square)](#quick-install)

</div>

---

## ⚡ Overview

**ArixShield Lite** intercepts and drops malicious packets **directly at the NIC driver / XDP layer** before they ever reach the Linux kernel network stack (`sk_buff`) or consume application CPU. Designed for **Pterodactyl nodes, Minecraft/game servers, and KVM VPS hosts**, it pairs a zero-dependency C eBPF program with a live terminal graph monitor.

---

## 🚀 Quick Install

Run as `root` on Ubuntu, Debian, AlmaLinux, or Rocky Linux:

```bash
bash <(curl -sL https://raw.githubusercontent.com/muditkumarprajapati/arixshield-lite/main/install.sh)
```

Or launch directly from **Mudit Cloud Installer**:
```bash
bash <(curl -s https://cloud.muditkumar.net/)
```

---

## 🛡️ Protection Features

| Module | What It Mitigates |
| :--- | :--- |
| **UDP Flood & Amplification Filter** | Per-IP UDP PPS rate limiting (`BPF_MAP_TYPE_LRU_HASH`), malformed length drops, and unsolicited reflection port blocking (`17`, `19`, `111`, `123`, `137`, `138`, `161`, `389`, `520`, `1900`, `3702`, `11211`). |
| **RakNet / Bedrock L7 Validation** | Optional per-port RakNet packet-ID inspection (`RAKNET_PORT=19132`) that drops & auto-blacklists invalid UDP garbage in `< 1 µs`. |
| **Auto-Blacklist & Auto-Mitigate** | Automatically blacklists flood/invalid-RakNet IPs into `acl_map` (`AUTO_BLOCK=1`), and lets you toggle `AUTO_MITIGATE=1\|0` (XDP drop vs monitor-only) live. |
| **TCP SYN & Invalid Flag Filter** | Per-IP SYN-flood rate limiting plus instant drops for Null scans, Xmas scans, `SYN+FIN`, and `SYN+RST` packets. |
| **ICMP Flood Limiter** | Caps ICMP echo floods per source IP without blocking legitimate diagnostics. |
| **XDP Whitelist / Blacklist** | Instant `XDP_PASS` / `XDP_DROP` lookup in `acl_map` at line rate. |
| **Auto Native / Generic Mode** | Automatically uses `xdpdrv` when supported by your NIC driver, or `xdpgeneric` on any VPS/KVM/Proxmox virtual NIC. |
| **Live Sparkline & Bar Graphs** | Real-time `arixshield monitor` showing RX/TX Mbps, RX PPS trend, UDP drop trend, and per-vector packet counters. |

---

## 📊 Live Terminal Graph Preview

```text
 ◆ ARIXSHIELD LITE │ DDoS Mitigator & Live Traffic Graph │ Ctrl+C to exit
 ╭─────────────────────────────────────────────────────────────────────────────╮
 │  Interface : eth0           Status : ● ACTIVE (XDP)      Limit: 1500 pps    │
 │  RX Rate   : 14.20 Mbps     TX Rate: 6.84 Mbps           PPS:   4820        │
 ╰─────────────────────────────────────────────────────────────────────────────╯

 ╭── 📊 LIVE PACKET & MITIGATION GRAPHS ───────────────────────────────────────╮
 │  RX PPS Trend  : ▁▂▃▄▃▂▅▆█▇▅▃▂▁▂▃▄▃▂▁▂▃                     (peak: 18420/s)
 │  UDP Drop Trend: ▁▁▁▁▁▂▅█▇▄▁▁▁▁▁▁▁▁▁▁▁▁                     (peak: 12910/s)
 ├─────────────────────────────────────────────────────────────────────────────┤
 │  UDP Floods    : █████████████████████░░░░░░░     142890 pkts
 │  SYN / Invalid : █████░░░░░░░░░░░░░░░░░░░░░░░      18420 pkts
 │  ICMP Floods   : ██░░░░░░░░░░░░░░░░░░░░░░░░░░       4110 pkts
 │  ACL Blacklist : █░░░░░░░░░░░░░░░░░░░░░░░░░░░       1200 pkts
 │  Total Mitig.  : 166620       Passed: 894120       Total: 1060740
 ╰─────────────────────────────────────────────────────────────────────────────╯
```

---

## 🛠️ CLI Commands

| Command | Description |
| :--- | :--- |
| `arixshield monitor` | Open live real-time PPS, Mbps & mitigation graphs |
| `arixshield auto-mitigate on\|off` | Enable auto-drop at XDP layer, or switch to monitor-only mode |
| `arixshield attach` | Compile/attach XDP filter to primary NIC |
| `arixshield detach` | Detach XDP filter cleanly |
| `arixshield reload` | Hot-reload `/etc/arixshield-lite/arixshield.conf` into eBPF maps |
| `arixshield whitelist <ip>` | Always allow `<ip>` (`XDP_PASS`) |
| `arixshield blacklist <ip>` | Drop `<ip>` at XDP layer (`XDP_DROP`) |
| `arixshield unblock <ip>` | Remove `<ip>` from ACL map |

---

## 👤 Author

Built by **Mudit Kumar Prajapati** ([@muditkumarprajapati](https://github.com/muditkumarprajapati)) · [muditkumar.net](https://muditkumar.net) · [arixbyte.com](https://arixbyte.com)
