// SPDX-License-Identifier: MIT
// ArixShield Lite — High-Speed XDP / eBPF DDoS Mitigator & UDP Packet Filter
// Author: Mudit Kumar Prajapati (muditkumar.net)

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Minimal 8-byte ICMP header to avoid pulling userspace <sys/socket.h> / <gnu/stubs-32.h>
struct icmphdr_min {
    __u8 type;
    __u8 code;
    __sum16 checksum;
    __u32 un;
};

#define MAX_TRACKED_IPS 65536
#define NS_PER_SEC      1000000000ULL

enum stat_idx {
    STAT_TOTAL_PKTS = 0,
    STAT_PASSED_PKTS,
    STAT_DROPPED_UDP,
    STAT_DROPPED_SYN,
    STAT_DROPPED_ICMP,
    STAT_DROPPED_BLACKLIST,
    STAT_DROPPED_MALFORMED,
    STAT_MAX
};

enum cfg_idx {
    CFG_UDP_PPS_LIMIT = 0,
    CFG_SYN_PPS_LIMIT,
    CFG_ICMP_PPS_LIMIT,
    CFG_BLOCK_AMP_PORTS,
    CFG_AUTO_MITIGATE,
    CFG_AUTO_BLOCK,
    CFG_RAKNET_PORT,
    CFG_MAX
};

struct rate_state {
    __u64 window_start_ns;
    __u64 total_pkts;
    __u64 dropped_pkts;
    __u32 udp_count;
    __u32 syn_count;
    __u32 icmp_count;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CFG_MAX);
    __type(key, __u32);
    __type(value, __u32);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);   // IPv4 address (network byte order)
    __type(value, __u8);  // 1 = whitelist, 2 = blacklist
} acl_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_TRACKED_IPS);
    __type(key, __u32);
    __type(value, struct rate_state);
} rate_map SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
    __u64 *val = bpf_map_lookup_elem(&stats_map, &idx);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline __u32 get_cfg(__u32 idx, __u32 fallback) {
    __u32 *val = bpf_map_lookup_elem(&config_map, &idx);
    return (val && *val > 0) ? *val : fallback;
}

static __always_inline __u32 get_cfg_bool(__u32 idx, __u32 fallback) {
    __u32 *val = bpf_map_lookup_elem(&config_map, &idx);
    return val ? *val : fallback;
}

static __always_inline int is_amp_src_port(__u16 sport_host) {
    switch (sport_host) {
        case 17:    // QOTD
        case 19:    // Chargen
        case 111:   // Portmap
        case 123:   // NTP monlist
        case 137:   // NetBIOS-NS
        case 138:   // NetBIOS-DGM
        case 161:   // SNMP
        case 389:   // CLDAP
        case 520:   // RIP
        case 1900:  // SSDP
        case 3702:  // WS-Discovery
        case 11211: // Memcached
            return 1;
        default:
            return 0;
    }
}

static __always_inline int is_valid_raknet_pid(__u8 pid) {
    switch (pid) {
        case 0x00: case 0x01: case 0x02: case 0x05:
        case 0x07: case 0x09: case 0x13: case 0xc0:
            return 1;
        default:
            return (pid >= 0x80 && pid <= 0xFE) ? 1 : 0;
    }
}

static __always_inline void auto_block_ip(__u32 src_ip, __u32 auto_mitigate) {
    if (!auto_mitigate) return;
    if (get_cfg_bool(CFG_AUTO_BLOCK, 1) != 1) return;
    __u8 bl = 2;
    bpf_map_update_elem(&acl_map, &src_ip, &bl, BPF_NOEXIST);
}

SEC("xdp")
int arixshield_xdp_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    inc_stat(STAT_TOTAL_PKTS);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        inc_stat(STAT_DROPPED_MALFORMED);
        return XDP_DROP;
    }

    // Pass non-IPv4 traffic (ARP, IPv6 handled by host stack)
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        inc_stat(STAT_PASSED_PKTS);
        return XDP_PASS;
    }

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        inc_stat(STAT_DROPPED_MALFORMED);
        return XDP_DROP;
    }

    if (ip->ihl < 5) {
        inc_stat(STAT_DROPPED_MALFORMED);
        return XDP_DROP;
    }

    __u32 src_ip = ip->saddr;

    __u64 now = bpf_ktime_get_ns();
    struct rate_state *st = bpf_map_lookup_elem(&rate_map, &src_ip);
    struct rate_state new_st = {
        .window_start_ns = now,
        .total_pkts = 0,
        .dropped_pkts = 0,
        .udp_count = 0,
        .syn_count = 0,
        .icmp_count = 0,
        .pad = 0,
    };

    if (!st) {
        bpf_map_update_elem(&rate_map, &src_ip, &new_st, BPF_ANY);
        st = bpf_map_lookup_elem(&rate_map, &src_ip);
    } else if (now - st->window_start_ns >= NS_PER_SEC) {
        st->window_start_ns = now;
        st->udp_count = 0;
        st->syn_count = 0;
        st->icmp_count = 0;
    }

    if (st) {
        __sync_fetch_and_add(&st->total_pkts, 1);
    }

    // 1. ACL Check (Whitelist / Blacklist)
    __u8 *acl = bpf_map_lookup_elem(&acl_map, &src_ip);
    if (acl) {
        if (*acl == 1) {
            inc_stat(STAT_PASSED_PKTS);
            return XDP_PASS;
        }
        if (*acl == 2) {
            if (st) __sync_fetch_and_add(&st->dropped_pkts, 1);
            inc_stat(STAT_DROPPED_BLACKLIST);
            return XDP_DROP;
        }
    }

    if (!st) {
        inc_stat(STAT_PASSED_PKTS);
        return XDP_PASS;
    }

    void *l4 = (void *)ip + (ip->ihl * 4);
    __u32 auto_mitigate = get_cfg_bool(CFG_AUTO_MITIGATE, 1);

    // 2. UDP Filtering & Flood / Amplification Mitigation
    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end) {
            inc_stat(STAT_DROPPED_MALFORMED);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }

        __u16 sport = bpf_ntohs(udp->source);
        __u16 dport = bpf_ntohs(udp->dest);
        __u16 ulen  = bpf_ntohs(udp->len);

        // Drop invalid UDP length
        if (ulen < sizeof(*udp)) {
            if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
            inc_stat(STAT_DROPPED_UDP);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }

        // Drop common UDP amplification reflection vectors
        if (get_cfg_bool(CFG_BLOCK_AMP_PORTS, 1) == 1 && is_amp_src_port(sport)) {
            if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
            inc_stat(STAT_DROPPED_UDP);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }

        // RakNet / Minecraft Bedrock L7 Packet-ID validation on configured port (e.g. 19132)
        __u32 raknet_port = get_cfg_bool(CFG_RAKNET_PORT, 0);
        if (raknet_port > 0 && dport == (__u16)raknet_port) {
            __u8 *payload = (__u8 *)(udp + 1);
            if ((void *)(payload + 3) > data_end || !is_valid_raknet_pid(*payload)) {
                if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
                inc_stat(STAT_DROPPED_UDP);
                auto_block_ip(src_ip, auto_mitigate);
                return auto_mitigate ? XDP_DROP : XDP_PASS;
            }
        }

        __u32 udp_limit = get_cfg(CFG_UDP_PPS_LIMIT, 1500);
        __sync_fetch_and_add(&st->udp_count, 1);
        __u32 cur_udp = st->udp_count;
        if (cur_udp > udp_limit) {
            if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
            inc_stat(STAT_DROPPED_UDP);
            auto_block_ip(src_ip, auto_mitigate);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }
    }
    // 3. TCP SYN & Invalid Flag Filtering
    else if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end) {
            inc_stat(STAT_DROPPED_MALFORMED);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }

        // Drop Null scan, XMAS scan, SYN+FIN, SYN+RST
        __u8 flags = ((__u8 *)tcp)[13];
        if (flags == 0 || (tcp->fin && tcp->psh && tcp->urg) || (tcp->syn && tcp->fin) || (tcp->syn && tcp->rst)) {
            if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
            inc_stat(STAT_DROPPED_SYN);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }

        if (tcp->syn && !tcp->ack) {
            __u32 syn_limit = get_cfg(CFG_SYN_PPS_LIMIT, 250);
            __sync_fetch_and_add(&st->syn_count, 1);
            __u32 cur_syn = st->syn_count;
            if (cur_syn > syn_limit) {
                if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
                inc_stat(STAT_DROPPED_SYN);
                auto_block_ip(src_ip, auto_mitigate);
                return auto_mitigate ? XDP_DROP : XDP_PASS;
            }
        }
    }
    // 4. ICMP Flood Limiter
    else if (ip->protocol == IPPROTO_ICMP) {
        struct icmphdr_min *icmp = l4;
        if ((void *)(icmp + 1) > data_end) {
            inc_stat(STAT_DROPPED_MALFORMED);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }

        __u32 icmp_limit = get_cfg(CFG_ICMP_PPS_LIMIT, 30);
        __sync_fetch_and_add(&st->icmp_count, 1);
        __u32 cur_icmp = st->icmp_count;
        if (cur_icmp > icmp_limit) {
            if (auto_mitigate) __sync_fetch_and_add(&st->dropped_pkts, 1);
            inc_stat(STAT_DROPPED_ICMP);
            return auto_mitigate ? XDP_DROP : XDP_PASS;
        }
    }

    inc_stat(STAT_PASSED_PKTS);
    return XDP_PASS;
}

char _license[] SEC("license") = "MIT";
