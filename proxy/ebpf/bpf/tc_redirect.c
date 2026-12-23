//go:build ignore

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h> 
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char __license[] SEC("license") = "Dual MIT/GPL";

// 定义一个 Map 用来存储需要代理的 Source MAC 地址
// Key: MAC地址 (6字节，但bpf map key通常对齐到4/8字节，这里用u64存方便)
// Value: 任意 (u8)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);   // MAC地址作为 Key
    __type(value, __u8);
} mac_whitelist SEC(".maps");

// IP 白名单
// Key: IPv4地址 (u32, Network Byte Order)
// Value: 任意 (u8)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} ip_whitelist SEC(".maps");

// IPv6 白名单
// Key: IPv6地址 (16字节, Network Byte Order)
// Value: 任意 (u8)
struct ipv6_addr_key {
    __u8 addr[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct ipv6_addr_key);
    __type(value, __u8);
} ip6_whitelist SEC(".maps");

// Generic destination IPv4 LPM trie key.
// addr is in network byte order (matched bit-by-bit from index 0).
struct lpm_ipv4_key {
    __u32 prefixlen;
    __u8  addr[4];
};

// Generic destination IPv6 LPM trie key.
struct lpm_ipv6_key {
    __u32 prefixlen;
    __u8  addr[16];
};

// Destination CIDR bypass list (packets matching these prefixes stay direct).
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv4_key);
    __type(value, __u8);
} dst_bypass_cidr SEC(".maps");

// Destination IPv6 CIDR bypass list.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv6_key);
    __type(value, __u8);
} dst_bypass_cidr6 SEC(".maps");

// Destination CIDR match list (used when rule_mode == 2 / allowlist).
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv4_key);
    __type(value, __u8);
} dst_match_cidr SEC(".maps");

// Destination IPv6 CIDR match list (used when rule_mode == 2 / allowlist).
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv6_key);
    __type(value, __u8);
} dst_match_cidr6 SEC(".maps");

// 代理标记，Go 代码可以重写这个常量
volatile const __u32 proxy_mark = 0x1;
// Generic destination rule mode:
//   0 = all       (mark all traffic from whitelisted sources)
//   1 = bypass    (mark unless dst matches dst_bypass_cidr)
//   2 = allowlist (mark only if dst matches dst_match_cidr)
volatile const __u8 rule_mode = 0;
// Source filtering mode:
//   0 = whitelist only (default; require src MAC or src IP in whitelist maps)
//   1 = all sources    (match all clients on the attached interface)
volatile const __u8 allow_all_sources = 0;
// Whether UDP packets should be marked for TPROXY (0 = TCP only, 1 = TCP + UDP).
volatile const __u8 udp_enabled = 1;
// Verbose logging. Can be overridden from user-space.
volatile const __u8 verbose_mode = 0;

// 辅助函数：将6字节MAC转为u64 Key
static __always_inline __u64 mac_to_u64(__u8 *mac) {
    __u64 key = 0;
    /*
     * Pack MAC bytes into a u64 in big-endian order so that
     * mac[0] is the most-significant byte. This makes user-space
     * insertion of keys (when using the same packing) deterministic
     * and avoids ambiguity from memcpy and host endianness.
     */
    key = ((__u64)mac[0] << 40) |
          ((__u64)mac[1] << 32) |
          ((__u64)mac[2] << 24) |
          ((__u64)mac[3] << 16) |
          ((__u64)mac[4] << 8)  |
          ((__u64)mac[5] << 0);
    return key;
}

static __always_inline int is_reserved_ipv6(const __u8 addr[16]) {
    // ff00::/8 (multicast)
    if (addr[0] == 0xff) {
        return 1;
    }
    // fe80::/10 (link-local)
    if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80) {
        return 1;
    }
    // ::/128 (unspecified) and ::1/128 (loopback)
    if (addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 0 &&
        addr[4] == 0 && addr[5] == 0 && addr[6] == 0 && addr[7] == 0 &&
        addr[8] == 0 && addr[9] == 0 && addr[10] == 0 && addr[11] == 0 &&
        addr[12] == 0 && addr[13] == 0 && addr[14] == 0 &&
        (addr[15] == 0 || addr[15] == 1)) {
        return 1;
    }
    return 0;
}

SEC("classifier")
int tc_ingress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // 1. 解析 Ethernet Header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return TC_ACT_OK;
    }

    // 2. 分发 IPv4 与 IPv6（其他二层协议直接放行）
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        // 3. 解析 IPv4 Header
        struct iphdr *iph = (void *)(eth + 1);
        if ((void *)(iph + 1) > data_end) {
            return TC_ACT_OK;
        }

        // 4. 仅代理 TCP 与（当 udp_enabled != 0 时）UDP；ICMP/IGMP 等直接放行
        if (iph->protocol != IPPROTO_TCP) {
            if (!(iph->protocol == IPPROTO_UDP && udp_enabled)) {
                return TC_ACT_OK;
            }
        }

        // 5. MAC/IP 源地址白名单过滤
        if (!allow_all_sources) {
            __u64 mac_key = mac_to_u64(eth->h_source);
            __u8 *exists_mac = bpf_map_lookup_elem(&mac_whitelist, &mac_key);

            __u32 saddr = iph->saddr; // Network Byte Order
            __u8 *exists_ip = bpf_map_lookup_elem(&ip_whitelist, &saddr);

            int is_whitelisted = 0;
            if (exists_mac) is_whitelisted = 1;
            if (exists_ip) is_whitelisted = 1;

            if (verbose_mode) {
                bpf_printk("[vproxy] tc4: MAC=%llx IP=%x Listed=%d", mac_key, saddr, is_whitelisted);
            }

            if (!is_whitelisted) {
                return TC_ACT_OK;
            }
        }

        // 6. 排除特殊保留目的地址：0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3
        __u32 daddr_host = bpf_ntohl(iph->daddr);
        if ((daddr_host & 0xFF000000) == 0x00000000 ||
            (daddr_host & 0xFF000000) == 0x7F000000 ||
            (daddr_host & 0xFFFF0000) == 0xA9FE0000 ||
            (daddr_host & 0xE0000000) == 0xE0000000) {
            return TC_ACT_OK;
        }

        // 6b. Generic destination CIDR rule check (data-driven from user-space maps).
        if (rule_mode == 1) {
            struct lpm_ipv4_key dst_key = { .prefixlen = 32 };
            __builtin_memcpy(dst_key.addr, &iph->daddr, 4);
            if (bpf_map_lookup_elem(&dst_bypass_cidr, &dst_key)) {
                return TC_ACT_OK;
            }
        } else if (rule_mode == 2) {
            struct lpm_ipv4_key dst_key = { .prefixlen = 32 };
            __builtin_memcpy(dst_key.addr, &iph->daddr, 4);
            if (!bpf_map_lookup_elem(&dst_match_cidr, &dst_key)) {
                return TC_ACT_OK;
            }
        }

        skb->mark = proxy_mark;
        return TC_ACT_OK;
    }

    if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        // 3. 解析 IPv6 Header
        struct ipv6hdr *ip6h = (void *)(eth + 1);
        if ((void *)(ip6h + 1) > data_end) {
            return TC_ACT_OK;
        }

        // 4. 仅代理 TCP 与（当 udp_enabled != 0 时）UDP；ICMPv6 (NDP/RA/NS/NA) 等必须放行
        if (ip6h->nexthdr != IPPROTO_TCP) {
            if (!(ip6h->nexthdr == IPPROTO_UDP && udp_enabled)) {
                return TC_ACT_OK;
            }
        }

        // 5. MAC/IPv6 源地址白名单过滤
        if (!allow_all_sources) {
            __u64 mac_key = mac_to_u64(eth->h_source);
            __u8 *exists_mac = bpf_map_lookup_elem(&mac_whitelist, &mac_key);

            struct ipv6_addr_key saddr6 = {};
            __builtin_memcpy(saddr6.addr, &ip6h->saddr, 16);
            __u8 *exists_ip6 = bpf_map_lookup_elem(&ip6_whitelist, &saddr6);

            int is_whitelisted = 0;
            if (exists_mac) is_whitelisted = 1;
            if (exists_ip6) is_whitelisted = 1;

            if (verbose_mode) {
                bpf_printk("[vproxy] tc6: MAC=%llx Listed=%d", mac_key, is_whitelisted);
            }

            if (!is_whitelisted) {
                return TC_ACT_OK;
            }
        }

        // 6. 排除 IPv6 保留目的地址：::/128, ::1/128, fe80::/10, ff00::/8
        struct lpm_ipv6_key dst_key6 = { .prefixlen = 128 };
        __builtin_memcpy(dst_key6.addr, &ip6h->daddr, 16);
        if (is_reserved_ipv6(dst_key6.addr)) {
            return TC_ACT_OK;
        }

        // 6b. Generic destination IPv6 CIDR rule check.
        if (rule_mode == 1) {
            if (bpf_map_lookup_elem(&dst_bypass_cidr6, &dst_key6)) {
                return TC_ACT_OK;
            }
        } else if (rule_mode == 2) {
            if (!bpf_map_lookup_elem(&dst_match_cidr6, &dst_key6)) {
                return TC_ACT_OK;
            }
        }

        skb->mark = proxy_mark;
        return TC_ACT_OK;
    }

    return TC_ACT_OK;
}
