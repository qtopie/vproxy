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
//   0 = all/proxy (mark all non-LAN traffic; optionally bypass dst_bypass_cidr if bypass_enabled)
//   1 = bypass    (mark unless dst matches dst_bypass_cidr)
//   2 = allowlist (mark only if dst matches dst_match_cidr; if sniff_tcp_enabled, also mark TCP for SNI/Host sniffing)
//   3 = direct    (mark nothing; all traffic stays direct)
volatile const __u8 rule_mode = 0;
// Source filtering mode:
//   0 = whitelist only (require src MAC or src IP in whitelist maps)
//   1 = all sources    (match all clients on the attached interface)
volatile const __u8 allow_all_sources = 0;
// Whether UDP packets should be marked for TPROXY (0 = TCP only, 1 = TCP + UDP).
volatile const __u8 udp_enabled = 1;
// Whether dst_bypass_cidr / dst_bypass_cidr6 should also be checked in proxy/allowlist mode.
volatile const __u8 bypass_enabled = 0;
// When rule_mode == 2 (allowlist) and domain matching is configured, mark non-bypassed
// TCP packets so user-space can perform TLS SNI / HTTP Host sniffing.
volatile const __u8 sniff_tcp_enabled = 0;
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

// Always bypass LAN / private / loopback / link-local / multicast / reserved IPv4 ranges.
// Note: 198.18.0.0/15 (RFC 2544 benchmark / Fake-IP) is intentionally NOT bypassed.
static __always_inline int is_reserved_or_lan_ipv4(__u32 daddr_host) {
    // 0.0.0.0/8 (this network)
    if ((daddr_host & 0xFF000000) == 0x00000000) return 1;
    // 10.0.0.0/8 (RFC 1918)
    if ((daddr_host & 0xFF000000) == 0x0A000000) return 1;
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if ((daddr_host & 0xFFC00000) == 0x64400000) return 1;
    // 127.0.0.0/8 (loopback)
    if ((daddr_host & 0xFF000000) == 0x7F000000) return 1;
    // 169.254.0.0/16 (link-local)
    if ((daddr_host & 0xFFFF0000) == 0xA9FE0000) return 1;
    // 172.16.0.0/12 (RFC 1918)
    if ((daddr_host & 0xFFF00000) == 0xAC100000) return 1;
    // 192.168.0.0/16 (RFC 1918)
    if ((daddr_host & 0xFFFF0000) == 0xC0A80000) return 1;
    // 224.0.0.0/3 (multicast + reserved + broadcast)
    if ((daddr_host & 0xE0000000) == 0xE0000000) return 1;
    return 0;
}

static __always_inline int is_reserved_or_lan_ipv6(const __u8 addr[16]) {
    // ff00::/8 (multicast)
    if (addr[0] == 0xff) {
        return 1;
    }
    // fe80::/10 (link-local)
    if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80) {
        return 1;
    }
    // fc00::/7 (ULA / private IPv6)
    if ((addr[0] & 0xfe) == 0xfc) {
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
    // Direct mode: bypass everything in kernel with zero map lookups.
    if (rule_mode == 3) {
        return TC_ACT_OK;
    }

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
        __u8 proto = iph->protocol;
        if (proto != IPPROTO_TCP) {
            if (!(proto == IPPROTO_UDP && udp_enabled)) {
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

        // 6. 所有模式默认绕过局域网与保留目的地址
        __u32 daddr_host = bpf_ntohl(iph->daddr);
        if (is_reserved_or_lan_ipv4(daddr_host)) {
            return TC_ACT_OK;
        }

        // 6a. Fake-IP 段 (198.18.0.0/15) 始终优先打标，防止外部 bypass_cidr_file 误含 RFC 2544 导致域名分流失效
        if ((daddr_host & 0xFFFE0000) == 0xC6120000) {
            skb->mark = proxy_mark;
            return TC_ACT_OK;
        }

        struct lpm_ipv4_key dst_key = { .prefixlen = 32 };
        __builtin_memcpy(dst_key.addr, &iph->daddr, 4);

        // 6b. 若启用了 bypass_cidr（如中国 IP 列表），命中则直接放行
        if ((rule_mode == 1 || bypass_enabled) &&
            bpf_map_lookup_elem(&dst_bypass_cidr, &dst_key)) {
            return TC_ACT_OK;
        }

        // 6c. allowlist 模式：命中 dst_match_cidr 直接打标；
        //     若开启了域名嗅探，TCP 也交由用户态 SNI/Host 分流，UDP 仅代理已匹配目的。
        if (rule_mode == 2) {
            if (bpf_map_lookup_elem(&dst_match_cidr, &dst_key)) {
                skb->mark = proxy_mark;
                return TC_ACT_OK;
            }
            if (sniff_tcp_enabled && proto == IPPROTO_TCP) {
                skb->mark = proxy_mark;
                return TC_ACT_OK;
            }
            return TC_ACT_OK;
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
        __u8 proto = ip6h->nexthdr;
        if (proto != IPPROTO_TCP) {
            if (!(proto == IPPROTO_UDP && udp_enabled)) {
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

        // 6. 所有模式默认绕过 IPv6 局域网与保留目的地址
        struct lpm_ipv6_key dst_key6 = { .prefixlen = 128 };
        __builtin_memcpy(dst_key6.addr, &ip6h->daddr, 16);
        if (is_reserved_or_lan_ipv6(dst_key6.addr)) {
            return TC_ACT_OK;
        }

        // 6a. 若启用了 bypass_cidr6（如中国 IPv6 列表），命中则直接放行
        if ((rule_mode == 1 || bypass_enabled) &&
            bpf_map_lookup_elem(&dst_bypass_cidr6, &dst_key6)) {
            return TC_ACT_OK;
        }

        // 6b. allowlist 模式
        if (rule_mode == 2) {
            if (bpf_map_lookup_elem(&dst_match_cidr6, &dst_key6)) {
                skb->mark = proxy_mark;
                return TC_ACT_OK;
            }
            if (sniff_tcp_enabled && proto == IPPROTO_TCP) {
                skb->mark = proxy_mark;
                return TC_ACT_OK;
            }
            return TC_ACT_OK;
        }

        skb->mark = proxy_mark;
        return TC_ACT_OK;
    }

    return TC_ACT_OK;
}
