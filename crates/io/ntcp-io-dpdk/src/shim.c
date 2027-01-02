#define ALLOW_EXPERIMENTAL_API // rte_eth_dev_conf_get, rte_eth_read_clock.
#include "shim.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef NTCP_RX_POLL_WINDOW
#include <time.h>
#endif
#include <string.h>
#include <rte_branch_prediction.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_mempool.h>
#include <rte_errno.h>
#ifdef RTE_NET_MLX5
#include <rte_pmd_mlx5.h>
#endif

_Static_assert(sizeof(struct ntcp_rx_burst_slot) == 24, "RxBurstSlot size mismatch");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, data) == 0, "RxBurstSlot data offset");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, len) == 8, "RxBurstSlot len offset");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, l3_good) == 10, "RxBurstSlot l3_good offset");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, l4_good) == 11, "RxBurstSlot l4_good offset");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, slot_token) == 12, "RxBurstSlot slot_token offset");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, rss_hash) == 16, "RxBurstSlot rss_hash offset");
_Static_assert(offsetof(struct ntcp_rx_burst_slot, fdir_mark) == 20, "RxBurstSlot fdir_mark offset");
_Static_assert(NTCP_DPDK_MAX_PACKET_LEN == UINT16_MAX, "max packet len must match uint16_t data_len");
_Static_assert((RTE_MBUF_F_RX_IP_CKSUM_MASK | RTE_MBUF_F_RX_L4_CKSUM_MASK |
                RTE_MBUF_F_RX_RSS_HASH | RTE_MBUF_F_RX_FDIR_ID) <= UINT32_MAX,
               "RX offload flags must fit in uint32_t");
_Static_assert(sizeof(struct ntcp_rx_direct) == 16, "RxDirect size mismatch");
_Static_assert(offsetof(struct ntcp_rx_direct, data) == 0, "RxDirect data offset");
_Static_assert(offsetof(struct ntcp_rx_direct, rss_hash) == 8, "RxDirect rss_hash offset");
_Static_assert(offsetof(struct ntcp_rx_direct, length) == 12, "RxDirect length offset");
_Static_assert(offsetof(struct ntcp_rx_direct, rss_valid) == 14, "RxDirect rss_valid offset");
_Static_assert(NTCP_TX_ALLOC_CACHE >= 4, "alloc cache must support refill lookahead prefetches");
_Static_assert(_Alignof(struct rte_mbuf) >= 8, "rte_mbuf must be at least 8-byte aligned");
_Static_assert(sizeof(((struct rte_mbuf *)0)->pkt_len) == sizeof(uint32_t),
               "rte_mbuf.pkt_len must be uint32_t");
_Static_assert(sizeof(((struct rte_mbuf *)0)->data_len) == sizeof(uint16_t),
               "rte_mbuf.data_len must be uint16_t");
_Static_assert(sizeof(((struct rte_mbuf *)0)->ol_flags) == sizeof(uint64_t),
               "rte_mbuf.ol_flags must be uint64_t");
_Static_assert(sizeof(((struct rte_mbuf *)0)->tx_offload) == sizeof(uint64_t),
               "rte_mbuf.tx_offload must be uint64_t");
_Static_assert(offsetof(struct rte_mbuf, pkt_len) <= UINT16_MAX &&
               offsetof(struct rte_mbuf, pkt_len) % _Alignof(uint32_t) == 0,
               "rte_mbuf.pkt_len offset/alignment");
_Static_assert(offsetof(struct rte_mbuf, data_len) <= UINT16_MAX &&
               offsetof(struct rte_mbuf, data_len) % _Alignof(uint16_t) == 0,
               "rte_mbuf.data_len offset/alignment");
_Static_assert(offsetof(struct rte_mbuf, ol_flags) <= UINT16_MAX &&
               offsetof(struct rte_mbuf, ol_flags) % _Alignof(uint64_t) == 0,
               "rte_mbuf.ol_flags offset/alignment");
_Static_assert(offsetof(struct rte_mbuf, tx_offload) <= UINT16_MAX &&
               offsetof(struct rte_mbuf, tx_offload) % _Alignof(uint64_t) == 0,
               "rte_mbuf.tx_offload offset/alignment");
_Static_assert(sizeof(struct ntcp_mbuf_tx_layout) == 40, "MbufTxLayout size mismatch");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, pkt_len_off) == 0, "MbufTxLayout pkt_len_off");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, data_len_off) == 2, "MbufTxLayout data_len_off");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, ol_flags_off) == 4, "MbufTxLayout ol_flags_off");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, tx_offload_off) == 6, "MbufTxLayout tx_offload_off");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, tx_ipv4_flag) == 8, "MbufTxLayout tx_ipv4_flag");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, tx_ip_cksum_flag) == 16, "MbufTxLayout tx_ip_cksum_flag");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, tx_tcp_cksum_flag) == 24, "MbufTxLayout tx_tcp_cksum_flag");
_Static_assert(offsetof(struct ntcp_mbuf_tx_layout, l2_l3_offload_14_20) == 32, "MbufTxLayout l2_l3_offload_14_20");
_Static_assert(offsetof(struct ntcp_tx_stage, count) == 0, "TxStage count offset");
_Static_assert(offsetof(struct ntcp_tx_stage, alloc_count) == 2, "TxStage alloc_count offset");
_Static_assert(offsetof(struct ntcp_tx_stage, prepared) == 4, "TxStage prepared offset");
_Static_assert(offsetof(struct ntcp_tx_stage, port) == 6, "TxStage port offset");
_Static_assert(offsetof(struct ntcp_tx_stage, queue) == 8, "TxStage queue offset");
_Static_assert(offsetof(struct ntcp_tx_stage, default_data_off) == 10, "TxStage default_data_off offset");
_Static_assert(offsetof(struct ntcp_tx_stage, pkt_len_off) == 12, "TxStage pkt_len_off offset");
_Static_assert(offsetof(struct ntcp_tx_stage, data_len_off) == 14, "TxStage data_len_off offset");
_Static_assert(offsetof(struct ntcp_tx_stage, pool) == 16, "TxStage pool offset");
_Static_assert(offsetof(struct ntcp_tx_stage, pool_base_ol_flags) == 24, "TxStage pool_base_ol_flags offset");
_Static_assert(offsetof(struct ntcp_tx_stage, default_fast_ol_flags) == 32, "TxStage default_fast_ol_flags offset");
_Static_assert(offsetof(struct ntcp_tx_stage, default_tx_offload) == 40, "TxStage default_tx_offload offset");
_Static_assert(offsetof(struct ntcp_tx_stage, default_tx_flags) == 48, "TxStage default_tx_flags offset");
_Static_assert(offsetof(struct ntcp_tx_stage, ol_flags_off) == 50, "TxStage ol_flags_off offset");
_Static_assert(offsetof(struct ntcp_tx_stage, tx_offload_off) == 52, "TxStage tx_offload_off offset");
_Static_assert(sizeof(struct ntcp_tx_alloc_slot) == 16, "TxAllocSlot size mismatch");
_Static_assert(offsetof(struct ntcp_tx_alloc_slot, mbuf) == 0, "TxAllocSlot mbuf offset");
_Static_assert(offsetof(struct ntcp_tx_alloc_slot, data) == 8, "TxAllocSlot data offset");
_Static_assert(offsetof(struct ntcp_tx_stage, mbufs) == 64, "TxStage mbufs offset");
_Static_assert(offsetof(struct ntcp_tx_stage, alloc_slots) == 64 + sizeof(void *) * NTCP_TX_STAGE,
               "TxStage alloc_slots offset");
_Static_assert(offsetof(struct ntcp_tx_stage, stats) ==
               64 + sizeof(void *) * NTCP_TX_STAGE +
                   sizeof(struct ntcp_tx_alloc_slot) * NTCP_TX_ALLOC_CACHE,
               "TxStage stats offset");

int ntcp_dpdk_get_mtu(uint16_t port, uint16_t *mtu) {
    return rte_eth_dev_get_mtu(port, mtu);
}

int ntcp_dpdk_valid_port(uint16_t port) {
    return rte_eth_dev_is_valid_port(port);
}

// Host/PMD registers the standard field/flag during setup. Look up once per
// adapter, never register or reconfigure a live device on the packet path.
static int timestamp_lookup(const char *name, int *offset, uint64_t *flag) {
    struct rte_mbuf_dynfield field;
    int off = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, &field);
    if (off < 0) return -rte_errno;
    if (field.size != sizeof(rte_mbuf_timestamp_t) ||
        field.align != _Alignof(rte_mbuf_timestamp_t) || field.flags != 0)
        return -EINVAL;
    struct rte_mbuf_dynflag dynflag;
    int bit = rte_mbuf_dynflag_lookup(name, &dynflag);
    if (bit < 0) return -rte_errno;
    if (bit >= 64 || dynflag.flags != 0) return -EINVAL;
    *offset = off;
    *flag = UINT64_C(1) << bit;
    return 0;
}

int ntcp_dpdk_rx_timestamp_lookup(int *offset, uint64_t *flag) {
    return timestamp_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, offset, flag);
}

int ntcp_dpdk_tx_timestamp_lookup(int *offset, uint64_t *flag) {
    return timestamp_lookup(RTE_MBUF_DYNFLAG_TX_TIMESTAMP_NAME, offset, flag);
}

int ntcp_dpdk_rx_timestamp_status(uint16_t port, uint16_t queue,
                                   int *supported, int *enabled) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    *supported = !!(info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TIMESTAMP);
    // dev_conf_get is EXPERIMENTAL in 23.11; use the stable queue API.
    // Some PMDs do not implement it: unknown is not disabled or enabled.
    *enabled = -1;
    struct rte_eth_rxq_info qinfo;
    result = rte_eth_rx_queue_info_get(port, queue, &qinfo);
    if (result == -ENOTSUP) return 0;
    if (result < 0) return result;
    *enabled = !!(qinfo.conf.offloads & RTE_ETH_RX_OFFLOAD_TIMESTAMP);
    return 0;
}

void ntcp_dpdk_packet_free(void *packet) {
    rte_pktmbuf_free(packet);
}

void ntcp_dpdk_frame_free(void *packet) {
    // The receive path verified a direct mbuf with refcnt 1,
    // nb_segs 1 and next NULL. Only the frame owned it since then, and the
    // frame's cursors never modify the mbuf.
    rte_mbuf_raw_free(packet);
}

static int check_rx_offload(uint16_t port, uint16_t queue, uint64_t flag) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    if (queue >= info.nb_rx_queues) return -EINVAL;
    if (!(info.rx_offload_capa & flag)) return -ENOTSUP;
    struct rte_eth_conf conf;
    result = rte_eth_dev_conf_get(port, &conf);
    if (result < 0) return result;
    if (conf.rxmode.offloads & flag) return 0;
    struct rte_eth_rxq_info qinfo;
    result = rte_eth_rx_queue_info_get(port, queue, &qinfo);
    if (result < 0) return result;
    return (qinfo.conf.offloads & flag) ? 0 : -ENOTSUP;
}

static int check_tx_offload(uint16_t port, uint16_t queue, uint64_t flag) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    if (queue >= info.nb_tx_queues) return -EINVAL;
    if (!(info.tx_offload_capa & flag)) return -ENOTSUP;
    struct rte_eth_conf conf;
    result = rte_eth_dev_conf_get(port, &conf);
    if (result < 0) return result;
    if (conf.txmode.offloads & flag) return 0;
    struct rte_eth_txq_info qinfo;
    result = rte_eth_tx_queue_info_get(port, queue, &qinfo);
    if (result < 0) return result;
    return (qinfo.conf.offloads & flag) ? 0 : -ENOTSUP;
}

// Read-only check that an RX or TX offload is enabled on the port (every
// queue) or on `queue` itself; never configures a borrowed port.
int ntcp_dpdk_offload_check(uint16_t port, uint16_t queue, uint32_t kind) {
    switch (kind) {
    case NTCP_OFFLOAD_RX_TCP_CKSUM:
        return check_rx_offload(port, queue, RTE_ETH_RX_OFFLOAD_TCP_CKSUM);
    case NTCP_OFFLOAD_RX_IPV4_CKSUM:
        return check_rx_offload(port, queue, RTE_ETH_RX_OFFLOAD_IPV4_CKSUM);
    case NTCP_OFFLOAD_RX_TCP_LRO:
        return check_rx_offload(port, queue, RTE_ETH_RX_OFFLOAD_TCP_LRO);
    case NTCP_OFFLOAD_TX_TCP_CKSUM:
        return check_tx_offload(port, queue, RTE_ETH_TX_OFFLOAD_TCP_CKSUM);
    case NTCP_OFFLOAD_TX_IPV4_CKSUM:
        return check_tx_offload(port, queue, RTE_ETH_TX_OFFLOAD_IPV4_CKSUM);
    case NTCP_OFFLOAD_TX_FAST_FREE:
        return check_tx_offload(port, queue, RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE);
    case NTCP_OFFLOAD_TX_SEND_ON_TIMESTAMP:
        return check_tx_offload(port, queue, RTE_ETH_TX_OFFLOAD_SEND_ON_TIMESTAMP);
    default:
        return -EINVAL;
    }
}

enum { NTCP_L4_UNKNOWN, NTCP_L4_GOOD, NTCP_L4_BAD };

static inline int receive_header_check(const struct rte_mbuf *m, size_t capacity, int rx_lro) {
    // PacketIo carries bytes only: stripped VLAN/QinQ tags cannot be
    // reconstructed. Coalesced LRO frames are accepted only when `rx_lro`
    // is enabled and carry a nonzero segment size (`tso_segsz`).
    uint64_t forbidden = RTE_MBUF_F_RX_VLAN_STRIPPED | RTE_MBUF_F_RX_QINQ_STRIPPED;
    if (!rx_lro) {
        forbidden |= RTE_MBUF_F_RX_LRO;
    }
    if (m->ol_flags & forbidden)
        return -ENOTSUP;
    if (rx_lro && (m->ol_flags & RTE_MBUF_F_RX_LRO) && !m->tso_segsz)
        return -ENOTSUP;
    size_t total = m->pkt_len;
    if (total > NTCP_DPDK_MAX_PACKET_LEN || total > capacity)
        return -EMSGSIZE;
    return 0;
}

// Both callers have already checked nb_segs == 1.
static inline int receive_single_check(const struct rte_mbuf *m) {
    if (m->next || m->data_len != m->pkt_len ||
        (uint32_t)m->data_off + m->data_len > m->buf_len)
        return -EIO;
    return 0;
}

// Validate the entire chain before any of its bytes are used.
static int receive_check(const struct rte_mbuf *m, size_t capacity, int rx_lro) {
    int result = receive_header_check(m, capacity, rx_lro);
    if (result < 0) return result;
    if (m->nb_segs == 1) return receive_single_check(m);
    size_t total = m->pkt_len;
    size_t sum = 0;
    const struct rte_mbuf *segment = m;
    for (uint32_t i = 0; i < m->nb_segs; ++i) {
        if (!segment || segment->data_off > segment->buf_len ||
            segment->data_len > segment->buf_len - segment->data_off ||
            segment->data_len > total - sum)
            return -EIO;
        sum += segment->data_len;
        segment = segment->next;
    }
    if (segment || !m->nb_segs || sum != total)
        return -EIO;
    return 0;
}

// A burst can describe direct pool frames while the mbuf headers the PMD
// just filled are hot. A null view requests the usual chain check at
// delivery. All mbufs, including ones that check will reject, stay owned
// by the adapter until it dequeues or drops them.
static inline int direct_frame(struct rte_mbuf *m, const void *pool) {
    return m->nb_segs == 1 && RTE_MBUF_DIRECT(m) && m->pool == pool &&
           rte_mbuf_refcnt_read(m) == 1;
}

uint64_t **ntcp_dpdk_mark_cursor = NULL;
int ntcp_dpdk_mark_tx_in = 0;
struct ntcp_burst_times *ntcp_dpdk_burst_times = NULL;
static uint32_t mark_tx_refused = 0;

static inline uint64_t mark_rdtsc(void) {
#ifndef __x86_64__
#error "burst times and mark stretch require x86-64 RDTSC"
#endif
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi) : : "memory");
    return ((uint64_t)hi << 32) | lo;
}

static inline void mark_stretch_write(uint64_t **cursor, uint64_t *cur, uint32_t high) {
    uint64_t word = (uint64_t)(uint32_t)mark_rdtsc() | ((uint64_t)high << 32);
    *(volatile uint64_t *)cur = word;
    *cursor = cur + 1;
}

static inline uint16_t rx_burst(uint16_t port, uint16_t queue,
                                struct rte_mbuf **packets, uint16_t count) {
    struct ntcp_burst_times *times = ntcp_dpdk_burst_times;
    uint16_t received;
    if (unlikely(times != NULL)) {
        uint64_t t0 = mark_rdtsc();
        received = rte_eth_rx_burst(port, queue, packets, count);
        uint64_t dt = mark_rdtsc() - t0;
        if (unlikely(received > 64)) abort();
        times->bursts[received]++;
        times->ticks[received] += dt;
        if (times->empty_start) {
            uint64_t gap = (t0 - times->empty_start) / 16;
            times->empty_gaps[gap < 256 ? gap : 256]++;
        }
        times->empty_start = received ? 0 : t0;
    } else {
        received = rte_eth_rx_burst(port, queue, packets, count);
    }
    return received;
}

uint16_t ntcp_dpdk_receive_burst(uint16_t port, uint16_t queue,
                                 struct rte_mbuf **packets, uint16_t count,
                                 const void *pool, int l4_checksum, int rx_lro,
#ifdef NTCP_RX_POLL_WINDOW
                                 uint64_t *poll_start_ns,
#endif
                                 struct ntcp_rx_view *views) {
#ifdef NTCP_RX_POLL_WINDOW
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) abort();
#endif
    uint16_t received = rx_burst(port, queue, packets, count);
#ifdef NTCP_RX_POLL_WINDOW
    *poll_start_ns = (uint64_t)start.tv_sec * UINT64_C(1000000000) + start.tv_nsec;
#endif
    if (views) {
        for (uint16_t i = 0; i < received; ++i) {
            struct rte_mbuf *m = packets[i];
            if (direct_frame(m, pool) &&
                receive_header_check(m, NTCP_DPDK_MAX_PACKET_LEN, rx_lro) == 0 &&
                receive_single_check(m) == 0) {
                uint64_t ol = m->ol_flags;
                views[i].data = rte_pktmbuf_mtod(m, void *);
                views[i].length = m->data_len;
                views[i].tcp_segment_size =
                    (rx_lro && (ol & RTE_MBUF_F_RX_LRO)) ? m->tso_segsz : 0;
                uint8_t l3_status = NTCP_L4_UNKNOWN;
                switch (ol & RTE_MBUF_F_RX_IP_CKSUM_MASK) {
                case RTE_MBUF_F_RX_IP_CKSUM_GOOD: l3_status = NTCP_L4_GOOD; break;
                case RTE_MBUF_F_RX_IP_CKSUM_BAD: l3_status = NTCP_L4_BAD; break;
                default: break;
                }
                uint8_t l4_status = NTCP_L4_UNKNOWN;
                if (l4_checksum) {
                    switch (ol & RTE_MBUF_F_RX_L4_CKSUM_MASK) {
                    case RTE_MBUF_F_RX_L4_CKSUM_GOOD: l4_status = NTCP_L4_GOOD; break;
                    case RTE_MBUF_F_RX_L4_CKSUM_BAD: l4_status = NTCP_L4_BAD; break;
                    default: break;
                    }
                }
                views[i].l3_status = l3_status;
                views[i].l4_status = l4_status;
                views[i].rss_valid = (ol & RTE_MBUF_F_RX_RSS_HASH) ? 1 : 0;
                views[i].pad_ = 0;
                views[i].rss_hash = views[i].rss_valid ? m->hash.rss : 0;
                views[i].fdir_mark = (ol & RTE_MBUF_F_RX_FDIR_ID) ? m->hash.fdir.hi : 0;
            } else {
                views[i].data = NULL;
                views[i].tcp_segment_size = 0;
                views[i].rss_valid = 0;
                views[i].rss_hash = 0;
            }
        }
    }
    return received;
}

void ntcp_dpdk_fill_fast_path_slots(struct rte_mbuf *const *packets, uint16_t count,
                              const void *pool, int l3_checksum, int l4_checksum,
                              struct ntcp_rx_burst_slot *slots) {
    size_t n = count;
    if (unlikely(n == 0)) {
        return;
    }
    const uint64_t forbidden_ol =
        RTE_MBUF_F_INDIRECT | RTE_MBUF_F_EXTERNAL |
        RTE_MBUF_F_RX_VLAN_STRIPPED | RTE_MBUF_F_RX_QINQ_STRIPPED |
        RTE_MBUF_F_RX_LRO;
    const uint32_t l3_target = l3_checksum ? (uint32_t)RTE_MBUF_F_RX_IP_CKSUM_GOOD : 1u;
    const uint32_t l4_target = l4_checksum ? (uint32_t)RTE_MBUF_F_RX_L4_CKSUM_GOOD : 1u;

    for (size_t i = 0; i < n; ++i) {
        if (i + 4 < n) {
            const uint8_t *pf = (const uint8_t *)packets[i + 4];
            __builtin_prefetch(pf, 0, 3);
            __builtin_prefetch(pf + 64, 0, 3);
        }
        struct rte_mbuf *m = packets[i];
        uint64_t ol = m->ol_flags;
        uint32_t data_len = m->data_len;
        uint32_t end = (uint32_t)m->data_off + data_len;
        uint32_t bad32 =
            (m->pkt_len ^ data_len) |
            ((uint32_t)m->nb_segs ^ 1u) |
            ((uint32_t)rte_mbuf_refcnt_read(m) ^ 1u) |
            (((uint32_t)m->buf_len - end) >> 31);
        uint64_t bad =
            (ol & forbidden_ol) |
            ((uintptr_t)m->pool ^ (uintptr_t)pool) |
            (uintptr_t)m->next |
            (uint64_t)bad32;
        slots[i].slot_token = (uint32_t)i;
        if (likely(bad == 0)) {
            const uint8_t *data = (const uint8_t *)m->buf_addr + m->data_off;
            __builtin_prefetch(data, 0, 3);
            uint32_t ol32 = (uint32_t)ol;
            slots[i].data = data;
            slots[i].len = (uint16_t)data_len;
            slots[i].l3_good = (uint8_t)((ol32 & (uint32_t)RTE_MBUF_F_RX_IP_CKSUM_MASK) == l3_target);
            slots[i].l4_good = (uint8_t)((ol32 & (uint32_t)RTE_MBUF_F_RX_L4_CKSUM_MASK) == l4_target);
            slots[i].rss_hash =
                (-(uint32_t)((ol32 & (uint32_t)RTE_MBUF_F_RX_RSS_HASH) != 0)) & m->hash.rss;
            slots[i].fdir_mark =
                (-(uint32_t)((ol32 & (uint32_t)RTE_MBUF_F_RX_FDIR_ID) != 0)) & m->hash.fdir.hi;
        } else {
            slots[i].data = NULL;
            slots[i].len = 0;
            slots[i].l3_good = 0;
            slots[i].l4_good = 0;
            slots[i].rss_hash = 0;
            slots[i].fdir_mark = 0;
        }
    }
}

uint16_t ntcp_dpdk_receive_fast_path_burst(uint16_t port, uint16_t queue,
                                     struct rte_mbuf **packets, uint16_t count,
                                     const void *pool, int l3_checksum, int l4_checksum,
#ifdef NTCP_RX_POLL_WINDOW
                                     uint64_t *poll_start_ns,
#endif
                                     struct ntcp_rx_burst_slot *slots) {
#ifdef NTCP_RX_POLL_WINDOW
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) abort();
#endif
    uint16_t received = rx_burst(port, queue, packets, count);
#ifdef NTCP_RX_POLL_WINDOW
    *poll_start_ns = (uint64_t)start.tv_sec * UINT64_C(1000000000) + start.tv_nsec;
#endif
    if (received) {
        ntcp_dpdk_fill_fast_path_slots(packets, received, pool, l3_checksum, l4_checksum, slots);
    }
    return received;
}

void ntcp_dpdk_release_fast_path_burst(struct rte_mbuf **packets, uint16_t count) {
    struct rte_mbuf *to_free[32];
    uint16_t n = 0;
    for (uint16_t i = 0; i < count; ++i) {
        if (packets[i]) {
            to_free[n++] = packets[i];
            packets[i] = NULL;
            if (unlikely(n == 32)) {
                rte_pktmbuf_free_bulk(to_free, n);
                n = 0;
            }
        }
    }
    if (n) {
        rte_pktmbuf_free_bulk(to_free, n);
    }
}

static void receive_metadata(const struct rte_mbuf *m, int timestamp_offset,
                             uint64_t timestamp_flag, uint64_t *timestamp,
                             int *timestamp_valid, int l4_checksum, int rx_lro,
                             int *l4_status, uint16_t *tcp_segment_size,
                             uint32_t *rss_hash, uint8_t *rss_valid) {
    *timestamp = 0;
    *timestamp_valid = 0;
    *l4_status = NTCP_L4_UNKNOWN;
    *tcp_segment_size = (rx_lro && (m->ol_flags & RTE_MBUF_F_RX_LRO)) ? m->tso_segsz : 0;
    *rss_valid = (m->ol_flags & RTE_MBUF_F_RX_RSS_HASH) ? 1 : 0;
    *rss_hash = *rss_valid ? m->hash.rss : 0;
    if (timestamp_offset >= 0 && (m->ol_flags & timestamp_flag)) {
        *timestamp = *RTE_MBUF_DYNFIELD(m, timestamp_offset, rte_mbuf_timestamp_t *);
        *timestamp_valid = 1;
    }
    // Meaningful only with RX TCP checksum offload enabled. NONE (the
    // packet's checksum field is not final, its data verified) stays
    // unknown: the stack verifies the field itself.
    if (l4_checksum) {
        switch (m->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_MASK) {
        case RTE_MBUF_F_RX_L4_CKSUM_GOOD: *l4_status = NTCP_L4_GOOD; break;
        case RTE_MBUF_F_RX_L4_CKSUM_BAD: *l4_status = NTCP_L4_BAD; break;
        default: break;
        }
    }
}

int ntcp_dpdk_receive(void *packet, uint8_t *out,
                      size_t capacity, size_t *length, int timestamp_offset,
                      uint64_t timestamp_flag, uint64_t *timestamp, int *timestamp_valid,
                      int l4_checksum, int rx_lro, int *l4_status,
                      uint16_t *tcp_segment_size, uint32_t *rss_hash, uint8_t *rss_valid) {
    struct rte_mbuf *m = packet;
    *length = 0;
    *timestamp = 0;
    *timestamp_valid = 0;
    *l4_status = NTCP_L4_UNKNOWN;
    *tcp_segment_size = 0;
    *rss_hash = 0;
    *rss_valid = 0;
    int result = receive_check(m, capacity, rx_lro);
    if (result == 0) {
        size_t offset = 0;
        for (struct rte_mbuf *segment = m; segment; segment = segment->next) {
            memcpy(out + offset, rte_pktmbuf_mtod(segment, const void *), segment->data_len);
            offset += segment->data_len;
        }
        receive_metadata(m, timestamp_offset, timestamp_flag, timestamp, timestamp_valid,
                         l4_checksum, rx_lro, l4_status, tcp_segment_size, rss_hash, rss_valid);
        *length = m->pkt_len;
        result = 1;
    }
    // RX dequeue transferred this entire chain to us, even on rejection.
    rte_pktmbuf_free(m);
    return result;
}

struct ntcp_rx_direct ntcp_dpdk_receive_direct(void *packet, const void *pool, int rx_lro) {
    struct rte_mbuf *m = packet;
    struct ntcp_rx_direct out = { 0 };
    uint64_t ol = m->ol_flags;
    uint64_t forbidden =
        RTE_MBUF_F_INDIRECT | RTE_MBUF_F_EXTERNAL |
        RTE_MBUF_F_RX_VLAN_STRIPPED | RTE_MBUF_F_RX_QINQ_STRIPPED |
        (rx_lro ? 0 : RTE_MBUF_F_RX_LRO);
    uint32_t data_len = m->data_len;
    uint32_t end = (uint32_t)m->data_off + data_len;
    uint32_t bad_lro = (uint32_t)((ol & RTE_MBUF_F_RX_LRO) != 0) & (uint32_t)(m->tso_segsz == 0);
    uint32_t bad32 =
        (m->pkt_len ^ data_len) |
        ((uint32_t)m->nb_segs ^ 1u) |
        ((uint32_t)rte_mbuf_refcnt_read(m) ^ 1u) |
        (((uint32_t)m->buf_len - end) >> 31) |
        bad_lro;
    uint64_t bad =
        (ol & forbidden) |
        ((uintptr_t)m->pool ^ (uintptr_t)pool) |
        (uintptr_t)m->next |
        (uint64_t)bad32;
    if (likely(bad == 0)) {
        out.data = rte_pktmbuf_mtod(m, void *);
        out.length = (uint16_t)data_len;
        uint32_t rss_valid = (uint32_t)((ol & RTE_MBUF_F_RX_RSS_HASH) != 0);
        out.rss_valid = (uint8_t)rss_valid;
        out.rss_hash = (-rss_valid) & m->hash.rss;
    }
    return out;
}

int ntcp_dpdk_receive_meta(void *packet, const void *pool, int timestamp_offset,
                           uint64_t timestamp_flag, int l4_checksum, int rx_lro,
                           struct ntcp_rx_meta *out) {
    struct rte_mbuf *m = packet;
    int result = receive_check(m, NTCP_DPDK_MAX_PACKET_LEN, rx_lro);
    if (result < 0) {
        rte_pktmbuf_free(m);
        return result;
    }
    if (!direct_frame(m, pool)) {
        out->length = (uint16_t)m->pkt_len;
        return NTCP_DPDK_COPY;
    }
    receive_metadata(m, timestamp_offset, timestamp_flag, &out->timestamp,
                     &out->timestamp_valid, l4_checksum, rx_lro, &out->l4_status,
                     &out->tcp_segment_size, &out->rss_hash, &out->rss_valid);
    out->data = rte_pktmbuf_mtod(m, void *);
    out->length = m->data_len;
    return 1;
}

// What an element of `pool` takes (its object header, the element and its
// trailer: the memory one mbuf keeps from the pool), the per-lcore cache
// size, and the element count.
void ntcp_dpdk_pool_geometry(const void *pool, uint32_t *element, uint32_t *cache,
                             uint32_t *size) {
    const struct rte_mempool *mp = pool;
    *element = mp->header_size + mp->elt_size + mp->trailer_size;
    *cache = mp->cache_size;
    *size = mp->size;
}

uint16_t ntcp_dpdk_pool_room(const void *pool) {
    uint16_t room = rte_pktmbuf_data_room_size((struct rte_mempool *)pool);
    return room > RTE_PKTMBUF_HEADROOM ? (uint16_t)(room - RTE_PKTMBUF_HEADROOM) : 0;
}

#ifdef NTCP_TX_ACCEPTANCE
_Static_assert(sizeof(struct ntcp_tx_token) == 24, "StagedToken size");
_Static_assert(offsetof(struct ntcp_tx_token, core_generation) == 0, "StagedToken generation");
_Static_assert(offsetof(struct ntcp_tx_token, absolute_start) == 8, "StagedToken start");
_Static_assert(offsetof(struct ntcp_tx_token, core_index) == 16, "StagedToken index");
_Static_assert(offsetof(struct ntcp_tx_token, payload_len) == 20, "StagedToken length");
_Static_assert(offsetof(struct ntcp_tx_token, invalid) == 22, "StagedToken validity");
_Static_assert(offsetof(struct ntcp_tx_stage, tokens) == 1160, "TxStage tokens");
_Static_assert(offsetof(struct ntcp_tx_stage, appended) == 1928, "TxStage appended");
_Static_assert(offsetof(struct ntcp_tx_stage, recorder) == 1936, "TxStage recorder");
_Static_assert(sizeof(struct ntcp_tx_stage) == 1944, "TxStage size");

static inline uint64_t tx_return_tsc(void) {
#ifndef __x86_64__
#error "TX acceptance requires an ordered x86-64 TSC"
#endif
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc; lfence" : "=a" (lo), "=d" (hi) : : "memory");
    return ((uint64_t)hi << 32) | lo;
}

// Shared by Rust in-place and the three C appends. Count even before
// installation so an empty stage after a flush or discard cannot start a log.
void ntcp_dpdk_tx_append_token(struct ntcp_tx_stage *stage, uint16_t index,
                                const struct ntcp_tx_token *token) {
    stage->appended++;
    if (stage->recorder) {
        stage->tokens[index] = *token;
        if (unlikely(token->invalid)) ntcp_dpdk_tx_loss(stage->recorder);
    }
}
#endif

static inline void discard_unprepared(struct ntcp_tx_stage *stage) {
    uint16_t bad = stage->prepared;
    rte_pktmbuf_free((struct rte_mbuf *)stage->mbufs[bad]);
    stage->count--;
    if (bad < stage->count) {
        memmove(&stage->mbufs[bad], &stage->mbufs[bad + 1],
                (stage->count - bad) * sizeof(*stage->mbufs));
#ifdef NTCP_TX_ACCEPTANCE
        if (stage->recorder)
            memmove(&stage->tokens[bad], &stage->tokens[bad + 1],
                    (stage->count - bad) * sizeof(*stage->tokens));
#endif
    }
#ifdef NTCP_TX_ACCEPTANCE
    if (stage->recorder) ntcp_dpdk_tx_loss(stage->recorder);
#endif
}

__attribute__((noinline, cold))
static void prepare_staged_slow(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage) {
    while (stage->prepared < stage->count) {
        uint16_t to_prep = stage->count - stage->prepared;
        uint16_t prepped = rte_eth_tx_prepare(
            port, queue, (struct rte_mbuf **)&stage->mbufs[stage->prepared], to_prep);
        stage->prepared += prepped;
        if (stage->prepared < stage->count) {
            discard_unprepared(stage);
        }
    }
}

static inline void prepare_staged_pending(uint16_t port, uint16_t queue,
                                          struct ntcp_tx_stage *stage) {
    if (stage->prepared < stage->count) {
        uint16_t to_prep = stage->count - stage->prepared;
        uint16_t prepped = rte_eth_tx_prepare(
            port, queue, (struct rte_mbuf **)&stage->mbufs[stage->prepared], to_prep);
        stage->prepared += prepped;
        if (unlikely(prepped < to_prep)) {
            discard_unprepared(stage);
            if (stage->prepared < stage->count) {
                prepare_staged_slow(port, queue, stage);
            }
        }
    }
}

uint16_t ntcp_dpdk_tx_flush(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage) {
    prepare_staged_pending(port, queue, stage);
    if (unlikely(stage->count == 0)) {
        return 0;
    }
#ifdef NTCP_TX_ACCEPTANCE
    void *recorder = stage->recorder;
#endif
    uint16_t offered = stage->count;
    uint64_t **cursor = ntcp_dpdk_mark_cursor;
    if (unlikely(cursor != NULL)) {
        uint64_t *cur = *cursor;
        if (unlikely(cur != NULL && ntcp_dpdk_mark_tx_in)) {
            mark_stretch_write(cursor, cur, 3u | (11u << 2));
        }
    }
    uint16_t sent = rte_eth_tx_burst(port, queue, (struct rte_mbuf **)stage->mbufs,
                                     offered);
    if (unlikely(cursor != NULL)) {
        // Earlier flushes left stage->prepared == mark_tx_refused; discard_unprepared
        // only removes at index >= stage->prepared, never one of these.
        uint32_t head = mark_tx_refused;
        if (unlikely(head > offered || sent > offered || offered > 255u)) abort();
        mark_tx_refused = (uint32_t)(offered - sent);
        uint64_t *cur = *cursor;
        if (unlikely(cur != NULL)) {
            uint32_t high = 3u | (12u << 2) | ((uint32_t)offered << 8) |
                            ((uint32_t)sent << 16) | (head << 24);
            mark_stretch_write(cursor, cur, high);
        }
    }
#ifdef NTCP_TX_ACCEPTANCE
    if (sent && recorder) {
        uint64_t tsc = tx_return_tsc();
        // The PMD may already have freed every mbuf in the prefix.
        ntcp_dpdk_tx_accepted(recorder, stage->tokens, sent, tsc);
    }
#endif
    stage->stats.bursts++;
    stage->stats.packets += sent;
    stage->stats.accepted_per_burst[sent]++;
    stage->count -= sent;
    stage->prepared = stage->count;
    if (stage->count) {
        stage->stats.unaccepted_packets += stage->count;
        if (sent) {
            stage->stats.partial_bursts++;
            memmove(stage->mbufs, stage->mbufs + sent, stage->count * sizeof(*stage->mbufs));
#ifdef NTCP_TX_ACCEPTANCE
            if (recorder)
                memmove(stage->tokens, stage->tokens + sent, stage->count * sizeof(*stage->tokens));
#endif
        }
    }
    return stage->count;
}

// Staged mbufs that never reached the PMD, plus any bulk-allocated TX cache,
// freed with the adapter.
void ntcp_dpdk_tx_stage_free(struct ntcp_tx_stage *stage) {
    if (stage->count) {
#ifdef NTCP_TX_ACCEPTANCE
        if (stage->recorder) ntcp_dpdk_tx_loss(stage->recorder);
#endif
        rte_pktmbuf_free_bulk((struct rte_mbuf **)stage->mbufs, stage->count);
        stage->count = 0;
    }
    stage->prepared = 0;
    if (stage->alloc_count) {
        struct rte_mbuf *tmp[NTCP_TX_ALLOC_CACHE];
        uint16_t n = stage->alloc_count;
        for (uint16_t k = 0; k < n; ++k) {
            tmp[k] = (struct rte_mbuf *)stage->alloc_slots[k].mbuf;
        }
        rte_pktmbuf_free_bulk(tmp, n);
        stage->alloc_count = 0;
    }
}

void ntcp_dpdk_mbuf_tx_layout(struct ntcp_mbuf_tx_layout *out) {
    out->pkt_len_off = (uint16_t)offsetof(struct rte_mbuf, pkt_len);
    out->data_len_off = (uint16_t)offsetof(struct rte_mbuf, data_len);
    out->ol_flags_off = (uint16_t)offsetof(struct rte_mbuf, ol_flags);
    out->tx_offload_off = (uint16_t)offsetof(struct rte_mbuf, tx_offload);
    out->tx_ipv4_flag = RTE_MBUF_F_TX_IPV4;
    out->tx_ip_cksum_flag = RTE_MBUF_F_TX_IP_CKSUM;
    out->tx_tcp_cksum_flag = RTE_MBUF_F_TX_TCP_CKSUM;
    out->l2_l3_offload_14_20 =
        ((uint64_t)14u << RTE_MBUF_L2_LEN_OFS) | ((uint64_t)20u << RTE_MBUF_L3_LEN_OFS);
}

void ntcp_dpdk_tx_stage_init(struct ntcp_tx_stage *stage, uint16_t port,
                             uint16_t queue, void *pool) {
    memset(stage, 0, sizeof(*stage));
    mark_tx_refused = 0;
    struct rte_mempool *mp = (struct rte_mempool *)pool;
    const uint16_t data_room = rte_pktmbuf_data_room_size(mp);
    const uint16_t data_off =
        data_room < RTE_PKTMBUF_HEADROOM ? data_room : (uint16_t)RTE_PKTMBUF_HEADROOM;
    const uint64_t base_ol =
        (rte_pktmbuf_priv_flags(mp) & RTE_PKTMBUF_POOL_F_PINNED_EXT_BUF)
            ? RTE_MBUF_F_EXTERNAL
            : 0;
    stage->port = port;
    stage->queue = queue;
    stage->default_data_off = data_off;
    stage->pkt_len_off = (uint16_t)offsetof(struct rte_mbuf, pkt_len);
    stage->data_len_off = (uint16_t)offsetof(struct rte_mbuf, data_len);
    stage->pool = pool;
    stage->pool_base_ol_flags = base_ol;
    stage->default_fast_ol_flags = base_ol;
    stage->default_tx_offload = 0;
    stage->default_tx_flags = 0;
    stage->ol_flags_off = (uint16_t)offsetof(struct rte_mbuf, ol_flags);
    stage->tx_offload_off = (uint16_t)offsetof(struct rte_mbuf, tx_offload);
}

static inline uint64_t fast_tx_ol_flags(uint64_t base_ol, uint8_t csum_flags) {
    if (!csum_flags) {
        return base_ol;
    }
    uint64_t ol = base_ol | RTE_MBUF_F_TX_IPV4;
    if (csum_flags & NTCP_FAST_TX_IPV4_CSUM) ol |= RTE_MBUF_F_TX_IP_CKSUM;
    if (csum_flags & NTCP_FAST_TX_TCP_CSUM) ol |= RTE_MBUF_F_TX_TCP_CKSUM;
    return ol;
}

static inline uint64_t fast_tx_offload_val(uint8_t csum_flags) {
    return csum_flags
        ? (((uint64_t)14u << RTE_MBUF_L2_LEN_OFS) | ((uint64_t)20u << RTE_MBUF_L3_LEN_OFS))
        : 0;
}

static inline uint8_t *reset_tx_mbuf(struct rte_mbuf *m, uint64_t ol_flags,
                                     uint64_t tx_offload, uint16_t data_off) {
    m->pkt_len = 0;
    m->tx_offload = tx_offload;
    m->vlan_tci = 0;
    m->vlan_tci_outer = 0;
    m->port = RTE_MBUF_PORT_INVALID;
    m->ol_flags = ol_flags;
    m->packet_type = 0;
    m->data_off = data_off;
    m->data_len = 0;
    __rte_mbuf_sanity_check(m, 1);
    return (uint8_t *)m->buf_addr + data_off;
}

int ntcp_dpdk_refill_fast_path_tx_alloc(struct ntcp_tx_stage *stage, uint8_t csum_flags) {
    if (unlikely(stage->alloc_count != 0)) {
        return 1;
    }
    struct rte_mempool *mp = (struct rte_mempool *)stage->pool;
    struct ntcp_tx_alloc_slot *slots = stage->alloc_slots;
    const uint8_t want = csum_flags & (NTCP_FAST_TX_IPV4_CSUM | NTCP_FAST_TX_TCP_CSUM);
    const uint64_t ol_flags = fast_tx_ol_flags(stage->pool_base_ol_flags, want);
    const uint64_t tx_offload = fast_tx_offload_val(want);
    const uint16_t data_off = stage->default_data_off;
    struct rte_mbuf *tmp[NTCP_TX_ALLOC_CACHE];
    if (likely(rte_mbuf_raw_alloc_bulk(mp, tmp, NTCP_TX_ALLOC_CACHE) == 0)) {
        for (unsigned int k = 0; k < 4; ++k) {
            uint8_t *pf = (uint8_t *)tmp[k];
            __builtin_prefetch(pf, 1, 3);
            __builtin_prefetch(pf + 64, 1, 3);
        }
        for (unsigned int k = 0; k < NTCP_TX_ALLOC_CACHE - 4; ++k) {
            uint8_t *pf = (uint8_t *)tmp[k + 4];
            __builtin_prefetch(pf, 1, 3);
            __builtin_prefetch(pf + 64, 1, 3);
            struct rte_mbuf *m = tmp[k];
            slots[k].mbuf = m;
            slots[k].data = reset_tx_mbuf(m, ol_flags, tx_offload, data_off);
        }
        for (unsigned int k = NTCP_TX_ALLOC_CACHE - 4; k < NTCP_TX_ALLOC_CACHE; ++k) {
            struct rte_mbuf *m = tmp[k];
            slots[k].mbuf = m;
            slots[k].data = reset_tx_mbuf(m, ol_flags, tx_offload, data_off);
        }
        stage->default_tx_flags = want;
        stage->default_fast_ol_flags = ol_flags;
        stage->default_tx_offload = tx_offload;
        stage->alloc_count = NTCP_TX_ALLOC_CACHE;
        __builtin_prefetch(slots[NTCP_TX_ALLOC_CACHE - 1].data, 1, 3);
        __builtin_prefetch(slots[NTCP_TX_ALLOC_CACHE - 2].data, 1, 3);
        return 1;
    }
    struct rte_mbuf *m = rte_pktmbuf_alloc(mp);
    if (unlikely(!m)) {
        return 0;
    }
    m->ol_flags = ol_flags;
    m->tx_offload = tx_offload;
    slots[0].mbuf = m;
    slots[0].data = (uint8_t *)m->buf_addr + m->data_off;
    stage->default_tx_flags = want;
    stage->default_fast_ol_flags = ol_flags;
    stage->default_tx_offload = tx_offload;
    stage->alloc_count = 1;
    __builtin_prefetch(slots[0].data, 1, 3);
    return 1;
}

static inline void copy_small_tx_inline(uint8_t * restrict dst, const uint8_t * restrict src,
                                        size_t len) {
    if (likely(len >= 64)) {
        __builtin_memcpy(dst, src, 32);
        __builtin_memcpy(dst + 32, src + 32, 32);
        __builtin_memcpy(dst + len - 64, src + len - 64, 32);
        __builtin_memcpy(dst + len - 32, src + len - 32, 32);
    } else if (len >= 32) {
        __builtin_memcpy(dst, src, 32);
        __builtin_memcpy(dst + len - 32, src + len - 32, 32);
    } else if (len >= 16) {
        __builtin_memcpy(dst, src, 16);
        __builtin_memcpy(dst + len - 16, src + len - 16, 16);
    } else if (len >= 8) {
        __builtin_memcpy(dst, src, 8);
        __builtin_memcpy(dst + len - 8, src + len - 8, 8);
    } else if (len >= 4) {
        __builtin_memcpy(dst, src, 4);
        __builtin_memcpy(dst + len - 4, src + len - 4, 4);
    } else if (len >= 2) {
        __builtin_memcpy(dst, src, 2);
        dst[len - 1] = src[len - 1];
    } else {
        dst[0] = src[0];
    }
}

static inline void zero_small_pad(uint8_t *dst, size_t len) {
    // 1 <= len <= 59; keep stores <= 16B so no extra YMM register stays live.
    if (len >= 16) {
        __builtin_memset(dst, 0, 16);
        if (len > 32) {
            __builtin_memset(dst + 16, 0, 16);
            __builtin_memset(dst + len - 32, 0, 16);
        }
        __builtin_memset(dst + len - 16, 0, 16);
    } else if (len >= 8) {
        __builtin_memset(dst, 0, 8);
        __builtin_memset(dst + len - 8, 0, 8);
    } else if (len >= 4) {
        __builtin_memset(dst, 0, 4);
        __builtin_memset(dst + len - 4, 0, 4);
    } else if (len >= 2) {
        __builtin_memset(dst, 0, 2);
        dst[len - 1] = 0;
    } else if (len == 1) {
        dst[0] = 0;
    }
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((noipa))
#else
__attribute__((noinline))
#endif
static int flush_stage_and_return_ok(struct ntcp_tx_stage *stage) {
    ntcp_dpdk_tx_flush(stage->port, stage->queue, stage);
    return 1;
}

// Whether the stage takes one more packet. A full one is the rest of a
// burst the PMD took only part of, offered to it again first; checked
// before a packet is built, so a full TX ring costs no copy.
static inline int stage_room(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage) {
    return stage->count < NTCP_TX_STAGE ||
           ntcp_dpdk_tx_flush(port, queue, stage) < NTCP_TX_STAGE;
}

// `head` joins the stage, which stage_room found room in; the PMD owns it
// from here, and a stage it fills goes to the PMD at once.
static inline void stage_put_prepared(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
                                      struct rte_mbuf *head NTCP_TX_TOKEN_ARG) {
    uint16_t idx = stage->count;
    if (stage->prepared == idx) {
        stage->prepared = idx + 1;
    }
    stage->mbufs[idx] = head;
#ifdef NTCP_TX_ACCEPTANCE
    ntcp_dpdk_tx_append_token(stage, idx, token);
#endif
    idx++;
    stage->count = idx;
    if (unlikely(idx == NTCP_TX_STAGE)) {
        ntcp_dpdk_tx_flush(port, queue, stage);
    }
}

__attribute__((noinline))
static int transmit_fast_path_copy_staged_slow(struct ntcp_tx_stage *stage,
                                               const uint8_t *header, size_t header_length,
                                               const uint8_t *payload, size_t payload_length,
                                               uint32_t flags NTCP_TX_TOKEN_ARG) {
    uint16_t port = stage->port;
    uint16_t queue = stage->queue;
    if (unlikely(header_length > NTCP_DPDK_MAX_PACKET_LEN ||
                 payload_length > NTCP_DPDK_MAX_PACKET_LEN))
        return -EMSGSIZE;
    size_t total = header_length + payload_length;
    if (unlikely(!total))
        return -EINVAL;
    if (unlikely(total > NTCP_DPDK_MAX_PACKET_LEN))
        return -EMSGSIZE;
    size_t wire_len = total < 60 ? 60 : total;
    if (unlikely(!stage_room(port, queue, stage)))
        return 0;
    const uint8_t csum_flags =
        (uint8_t)(flags & (NTCP_FAST_TX_IPV4_CSUM | NTCP_FAST_TX_TCP_CSUM));
    if (stage->alloc_count == 0) {
        if (unlikely(!ntcp_dpdk_refill_fast_path_tx_alloc(stage, csum_flags))) {
            return NTCP_DPDK_NOMBUF;
        }
    }
    uint32_t rem = (uint32_t)stage->alloc_count - 1u;
    struct ntcp_tx_alloc_slot slot = stage->alloc_slots[rem];
    struct rte_mbuf *m = (struct rte_mbuf *)slot.mbuf;
    size_t room = rte_pktmbuf_tailroom(m);
    if (unlikely(wire_len > room)) {
        return -ENOTSUP;
    }
    stage->alloc_count = (uint16_t)rem;
    uint8_t *dst = slot.data;
    if (likely(rem > 0)) {
        __builtin_prefetch(stage->alloc_slots[rem - 1].data, 1, 3);
        if (likely(rem > 1)) {
            __builtin_prefetch(stage->alloc_slots[rem - 2].mbuf, 1, 3);
        }
    }
    if (header_length) {
        if (likely(header_length <= 128)) {
            copy_small_tx_inline(dst, header, header_length);
        } else {
            memcpy(dst, header, header_length);
        }
    }
    if (payload_length) {
        if (payload_length <= 128) {
            copy_small_tx_inline(dst + header_length, payload, payload_length);
        } else {
            memcpy(dst + header_length, payload, payload_length);
        }
    }
    if (total < wire_len) {
        zero_small_pad(dst + total, wire_len - total);
    }
    m->data_len = (uint16_t)wire_len;
    m->pkt_len = (uint32_t)wire_len;
    if (unlikely(csum_flags != stage->default_tx_flags)) {
        m->tx_offload = fast_tx_offload_val(csum_flags);
        m->ol_flags = fast_tx_ol_flags(stage->pool_base_ol_flags, csum_flags);
    }
    uint16_t idx = stage->count;
    if ((csum_flags == 0 || (flags & NTCP_FAST_TX_FAST_FREE)) &&
        stage->prepared == idx) {
        stage->prepared = idx + 1;
    }
    stage->mbufs[idx] = m;
#ifdef NTCP_TX_ACCEPTANCE
    ntcp_dpdk_tx_append_token(stage, idx, token);
#endif
    idx++;
    stage->count = idx;
    if (unlikely(idx == NTCP_TX_STAGE)) {
        return flush_stage_and_return_ok(stage);
    }
    return 1;
}

int ntcp_dpdk_transmit_fast_path_copy_staged(struct ntcp_tx_stage *stage,
                                       const uint8_t *header, size_t header_length,
                                       const uint8_t *payload, size_t payload_length,
                                       uint32_t flags NTCP_TX_TOKEN_ARG) {
    uint32_t alloc_n = stage->alloc_count;
    if (unlikely(header_length > 128u || payload_length > 128u ||
                 alloc_n == 0 || stage->count >= NTCP_TX_STAGE)) {
        return transmit_fast_path_copy_staged_slow(
            stage, header, header_length, payload, payload_length, flags NTCP_TX_TOKEN_PASS);
    }
    size_t total = header_length + payload_length;
    if (unlikely(total == 0)) {
        return -EINVAL;
    }
    uint32_t rem = alloc_n - 1u;
    struct ntcp_tx_alloc_slot slot = stage->alloc_slots[rem];
    struct rte_mbuf *m = (struct rte_mbuf *)slot.mbuf;
    uint16_t room = rte_pktmbuf_tailroom(m);
    if (unlikely((total < 60 ? 60u : total) > room)) {
        return -ENOTSUP;
    }
    stage->alloc_count = (uint16_t)rem;
    uint8_t *dst = slot.data;
    if (likely(header_length)) {
        copy_small_tx_inline(dst, header, header_length);
    }
    if (likely(payload_length)) {
        copy_small_tx_inline(dst + header_length, payload, payload_length);
    }
    uint32_t wire_len = (uint32_t)total;
    if (unlikely(total < 60)) {
        zero_small_pad(dst + total, 60 - total);
        wire_len = 60;
    }
    if (likely(rem > 0)) {
        __builtin_prefetch(stage->alloc_slots[rem - 1].data, 1, 3);
        if (likely(rem > 1)) {
            __builtin_prefetch(stage->alloc_slots[rem - 2].mbuf, 1, 3);
        }
    }
    m->data_len = (uint16_t)wire_len;
    m->pkt_len = wire_len;
    const uint8_t csum_flags =
        (uint8_t)(flags & (NTCP_FAST_TX_IPV4_CSUM | NTCP_FAST_TX_TCP_CSUM));
    if (unlikely(csum_flags != stage->default_tx_flags)) {
        m->tx_offload = fast_tx_offload_val(csum_flags);
        m->ol_flags = fast_tx_ol_flags(stage->pool_base_ol_flags, csum_flags);
    }
    uint16_t stage_n = stage->count;
    if ((csum_flags == 0 || (flags & NTCP_FAST_TX_FAST_FREE)) &&
        stage->prepared == stage_n) {
        stage->prepared = stage_n + 1;
    }
    stage->mbufs[stage_n] = m;
#ifdef NTCP_TX_ACCEPTANCE
    ntcp_dpdk_tx_append_token(stage, stage_n, token);
#endif
    stage_n++;
    stage->count = stage_n;
    if (unlikely(stage_n == NTCP_TX_STAGE)) {
        return flush_stage_and_return_ok(stage);
    }
    return 1;
}

#include <rte_ip.h>
#include <rte_tcp.h>

// Pure gate also exercised with injected configuration in the C fixture.
int ntcp_dpdk_tso_gate(uint64_t supported, uint64_t port_flags, uint64_t queue_flags,
                      uint16_t nb_seg, uint16_t nb_mtu_seg, uint16_t queue_desc,
                      uint16_t *limit) {
    const uint64_t required = RTE_ETH_TX_OFFLOAD_TCP_TSO |
        RTE_ETH_TX_OFFLOAD_TCP_CKSUM | RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
    uint64_t enabled = port_flags | queue_flags;
    if ((supported & required) != required || (enabled & required) != required ||
        !nb_seg || !nb_mtu_seg || !queue_desc) return -ENOTSUP;
    // ponytail: bound the whole chain by the per-MTU descriptor limit too.
    // This is conservative; count per-output-segment spans if needed later.
    *limit = RTE_MIN(RTE_MIN(nb_seg, nb_mtu_seg), queue_desc);
    if (!(supported & enabled & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)) *limit = 1;
    return 0;
}

int ntcp_dpdk_tso_check(uint16_t port, uint16_t queue, void *pool,
                        struct ntcp_tso_config *config) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    if (queue >= info.nb_tx_queues) return -EINVAL;
    struct rte_eth_conf conf;
    result = rte_eth_dev_conf_get(port, &conf);
    if (result < 0) return result;
    struct rte_eth_txq_info qinfo;
    result = rte_eth_tx_queue_info_get(port, queue, &qinfo);
    if (result < 0) return result; // Unknown actual configuration fails closed.
    result = ntcp_dpdk_tso_gate(info.tx_offload_capa, conf.txmode.offloads,
        qinfo.conf.offloads, info.tx_desc_lim.nb_seg_max,
        info.tx_desc_lim.nb_mtu_seg_max, qinfo.nb_desc, &config->max_descriptors);
    if (result < 0) return result;
    result = rte_eth_dev_get_mtu(port, &config->mtu);
    if (result < 0) return result;
    uint16_t room = rte_pktmbuf_data_room_size(pool);
    if (!config->mtu || room <= RTE_PKTMBUF_HEADROOM + 74) return -ENOTSUP;
    config->room = room - RTE_PKTMBUF_HEADROOM;
    return 0;
}

#include <stdlib.h>
#include <rte_malloc.h>
#include <rte_memory.h>

static int validate_iova_span(const void *p, size_t length, uint64_t *iova) {
    rte_iova_t base = rte_mem_virt2iova(p);
    // The external mbuf describes one contiguous IOVA span. Refuse fragmented
    // mappings rather than assuming that virtually contiguous implies DMA-safe.
    if (base == RTE_BAD_IOVA) return -1;
    for (size_t offset = 0; offset < length;) {
        const char *at = (const char *)p + offset;
        const struct rte_memseg *ms = rte_mem_virt2memseg(at, NULL);
        if (!ms || rte_mem_virt2iova(at) != base + offset)
            return -1;
        size_t left = (uintptr_t)ms->addr + ms->len - (uintptr_t)at;
        if (!left) return -1;
        offset += RTE_MIN(left, length - offset);
    }
    *iova = base;
    return 0;
}

void *ntcp_dpdk_payload_alloc(size_t length, uint64_t *iova) {
    if (!length || length > NTCP_DPDK_MAX_PACKET_LEN) return NULL;
    void *p = rte_zmalloc(NULL, length, RTE_CACHE_LINE_SIZE);
    if (!p) return NULL;
    if (validate_iova_span(p, length, iova) < 0) {
        rte_free(p);
        return NULL;
    }
    return p;
}
void ntcp_dpdk_payload_free(void *address) { rte_free(address); }

int ntcp_dpdk_reclaim(uint16_t port, uint16_t queue, uint32_t budget) {
    if (!budget) return 0; // DPDK zero means unbounded: never forward it.
    return rte_eth_tx_done_cleanup(port, queue, budget);
}
// Completions of a queue that frees sent mbufs on a later burst, without
// sending: mlx5's tx_descriptor_status runs its completion handler first
// (drivers/net/mlx5/mlx5_tx.c:270-279). It cannot count what it freed.
int ntcp_dpdk_reclaim_later_burst(uint16_t port, uint16_t queue) {
    int result = rte_eth_tx_descriptor_status(port, queue, 0);
    return result < 0 ? result : 0;
}
// The check of ntcp_dpdk_shared_check that failed, in `*stage`.
enum {
    NTCP_SHARED_INFO = 1, NTCP_SHARED_QUEUE, NTCP_SHARED_CONF, NTCP_SHARED_QUEUE_INFO,
    NTCP_SHARED_MULTI_SEGS_CAPA, NTCP_SHARED_MULTI_SEGS, NTCP_SHARED_LIMITS,
    NTCP_SHARED_FAST_FREE, NTCP_SHARED_ROOM, NTCP_SHARED_SEGMENTS, NTCP_SHARED_CLEANUP,
    NTCP_SHARED_DESCRIPTOR_STATUS,
};

// `later_burst`: the driver frees sent mbufs on a later burst (shared.rs
// tx_release), so idle TX is served by ntcp_dpdk_reclaim_later_burst and
// tx_done_cleanup is not consulted.
int ntcp_dpdk_shared_check(uint16_t port, uint16_t queue, void *pool, int later_burst,
                           uint16_t *limit, int *stage) {
    struct rte_eth_dev_info info;
    *stage = NTCP_SHARED_INFO;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    *stage = NTCP_SHARED_QUEUE;
    if (queue >= info.nb_tx_queues) return -EINVAL;
    struct rte_eth_conf conf;
    *stage = NTCP_SHARED_CONF;
    result = rte_eth_dev_conf_get(port, &conf);
    if (result < 0) return result;
    struct rte_eth_txq_info qinfo;
    *stage = NTCP_SHARED_QUEUE_INFO;
    result = rte_eth_tx_queue_info_get(port, queue, &qinfo);
    if (result < 0) return result;
    uint64_t offloads = conf.txmode.offloads | qinfo.conf.offloads;
    *stage = NTCP_SHARED_MULTI_SEGS_CAPA;
    if (!(info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)) return -ENOTSUP;
    *stage = NTCP_SHARED_MULTI_SEGS;
    if (!(offloads & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)) return -ENOTSUP;
    *stage = NTCP_SHARED_LIMITS;
    if (!info.tx_desc_lim.nb_seg_max || !info.tx_desc_lim.nb_mtu_seg_max || !qinfo.nb_desc)
        return -ENOTSUP;
    *stage = NTCP_SHARED_FAST_FREE;
    if (offloads & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) return -ENOTSUP;
    *stage = NTCP_SHARED_ROOM;
    if (rte_pktmbuf_data_room_size(pool) < RTE_PKTMBUF_HEADROOM + 134) return -ENOTSUP;
    *limit = RTE_MIN(RTE_MIN(info.tx_desc_lim.nb_seg_max,
                          info.tx_desc_lim.nb_mtu_seg_max), qinfo.nb_desc);
    *stage = NTCP_SHARED_SEGMENTS;
    if (*limit < 3) return -ENOTSUP;
    // Idle TX must progress without waiting for another packet to be sent.
    // This may reclaim a completed packet but never changes port settings.
    if (later_burst) {
        // The ethdev dummy (no tx_descriptor_status) returns -ENOTSUP.
        *stage = NTCP_SHARED_DESCRIPTOR_STATUS;
        return ntcp_dpdk_reclaim_later_burst(port, queue);
    }
    *stage = NTCP_SHARED_CLEANUP;
    result = ntcp_dpdk_reclaim(port, queue, 1);
    return result < 0 ? result : 0;
}

// Reference-counted tracker for external buffers a TX queue's device may still
// hold: starts at 1 for the adapter itself, plus 1 per in-flight lease mbuf or
// attached chunk until its free/recycle callback runs. Atomic so cross-thread
// `TxChunk` drops and port teardown after adapter drop are race-free.
struct ntcp_tx_out {
    _Alignas(RTE_CACHE_LINE_SIZE) uint64_t count; // Read by Rust: first (1 + live).
};
static inline void tx_out_get(struct ntcp_tx_out *o) {
    __atomic_fetch_add(&o->count, 1, __ATOMIC_RELAXED);
}
static inline void tx_out_put(struct ntcp_tx_out *o) {
    if (__atomic_fetch_sub(&o->count, 1, __ATOMIC_ACQ_REL) == 1)
        free(o);
}
void *ntcp_dpdk_tx_out_new(void) {
    struct ntcp_tx_out *o = aligned_alloc(_Alignof(struct ntcp_tx_out), sizeof(*o));
    if (o) o->count = 1;
    return o;
}
void ntcp_dpdk_tx_out_leave(void *out) {
    tx_out_put((struct ntcp_tx_out *)out);
}

struct ntcp_external {
    struct rte_mbuf_ext_shared_info shared;
    void *lease;
    ntcp_release_fn release;
    struct ntcp_tx_out *out;
};
static void external_free(void *address, void *opaque) {
    (void)address;
    struct ntcp_external *e = opaque;
    e->release(e->lease);
    tx_out_put(e->out);
    free(e);
}

// DMA-backed transmit chunk with embedded rte_mbuf_ext_shared_info so attaching
// an extbuf slice to an mbuf needs zero per-packet heap allocation (I10).
// Two-level refcount: refcnt starts at 1 for the TxChunk owner; each attached
// mbuf increments refcnt before rte_pktmbuf_attach_extbuf (which does not touch
// shinfo->refcnt in DPDK 26.03) and rte_pktmbuf_free/__rte_pktmbuf_free_extbuf
// decrements it. Whichever of TxChunk drop or the last mbuf free hits 0 calls
// recycle_cb(chunk, recycler, by_device).
struct ntcp_dpdk_chunk {
    struct rte_mbuf_ext_shared_info shared;
    uint64_t data_iova;
    void *recycler;
    ntcp_chunk_free_fn recycle_cb;
    struct ntcp_tx_out *out; // The queue it counts on, until recycled.
    uint32_t capacity;
    uint8_t data[] __rte_aligned(RTE_CACHE_LINE_SIZE);
};
_Static_assert(offsetof(struct ntcp_dpdk_chunk, data) % RTE_CACHE_LINE_SIZE == 0,
               "chunk data must be cache-line aligned");

static void chunk_recycle(struct ntcp_dpdk_chunk *c, int by_device) {
    if (c->out) {
        tx_out_put(c->out);
        c->out = NULL;
    }
    c->recycle_cb(c, c->recycler, by_device);
}

static void chunk_ext_free_cb(void *address, void *opaque) {
    (void)address;
    struct ntcp_dpdk_chunk *c = opaque;
    // Acquire barrier pairs with acq_rel decrements from other threads in case
    // rte_mbuf_ext_refcnt_update took its relaxed fast path on refcnt == 1.
    rte_atomic_thread_fence(rte_memory_order_acquire);
    // The owner has gone before, or its reference would be left.
    chunk_recycle(c, 1);
}

void *ntcp_dpdk_chunk_alloc(size_t capacity, void *recycler,
                            ntcp_chunk_free_fn recycle_cb, uint8_t **data_out) {
    if (!capacity || !recycle_cb || !data_out ||
        capacity > UINT32_MAX - sizeof(struct ntcp_dpdk_chunk))
        return NULL;
    // rte_malloc (not rte_zmalloc): chunks are append-only and written before read.
    struct ntcp_dpdk_chunk *c =
        rte_malloc(NULL, sizeof(*c) + capacity, RTE_CACHE_LINE_SIZE);
    if (!c) return NULL;
    uint64_t iova = 0;
    if (validate_iova_span(c->data, capacity, &iova) < 0) {
        rte_free(c);
        return NULL;
    }
    c->shared.free_cb = chunk_ext_free_cb;
    c->shared.fcb_opaque = c;
    rte_mbuf_ext_refcnt_set(&c->shared, 1);
    c->data_iova = iova;
    c->recycler = recycler;
    c->recycle_cb = recycle_cb;
    c->out = NULL;
    c->capacity = (uint32_t)capacity;
    *data_out = c->data;
    return c;
}

void ntcp_dpdk_chunk_reset(void *chunk, void *recycler, uint8_t **data_out) {
    struct ntcp_dpdk_chunk *c = chunk;
    c->recycler = recycler;
    rte_mbuf_ext_refcnt_set(&c->shared, 1);
    *data_out = c->data;
}

// The owner's reference. Not 0 if mbufs still have others.
int ntcp_dpdk_chunk_release(void *chunk) {
    struct ntcp_dpdk_chunk *c = chunk;
    if (rte_mbuf_ext_refcnt_update(&c->shared, -1) != 0) return 1;
    rte_atomic_thread_fence(rte_memory_order_acquire);
    chunk_recycle(c, 0);
    return 0;
}

void ntcp_dpdk_chunk_free(void *chunk) {
    rte_free(chunk);
}

uint16_t ntcp_dpdk_chunk_refcnt(const void *chunk) {
    const struct ntcp_dpdk_chunk *c = chunk;
    return rte_mbuf_ext_refcnt_read(&c->shared);
}

// Apply TX scheduling, TSO, or TCP checksum offload metadata to `head`, run
// rte_eth_tx_prepare when an offload is requested, and stage it, which the
// caller found room in. Always consumes `head` (staged on 1, or freed on
// error). tx_prepare runs per packet, so that its refusal stays a typed
// rejection before submission.
static int prepare_and_stage(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
                             struct rte_mbuf *head, const struct ntcp_tx_offload *offload NTCP_TX_TOKEN_ARG) {
    if (offload->timestamp_offset >= 0) {
        *RTE_MBUF_DYNFIELD(head, offload->timestamp_offset, rte_mbuf_timestamp_t *) =
            offload->timestamp;
        head->ol_flags |= offload->timestamp_flag;
    }
    if (offload->mss) {
        if (head->data_len < 14u + offload->l3 + offload->l4) {
            rte_pktmbuf_free(head);
            return -EINVAL;
        }
        head->l2_len = 14;
        head->l3_len = offload->l3;
        head->l4_len = offload->l4;
        head->tso_segsz = offload->mss;
        head->ol_flags |= RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_TCP_CKSUM;
        struct rte_tcp_hdr *tcp =
            rte_pktmbuf_mtod_offset(head, struct rte_tcp_hdr *, 14 + offload->l3);
        if (offload->l3 == 20) {
            head->ol_flags |= RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM;
            struct rte_ipv4_hdr *ip =
                rte_pktmbuf_mtod_offset(head, struct rte_ipv4_hdr *, 14);
            ip->hdr_checksum = 0;
            tcp->cksum = rte_ipv4_phdr_cksum(ip, head->ol_flags);
        } else {
            head->ol_flags |= RTE_MBUF_F_TX_IPV6;
            struct rte_ipv6_hdr *ip =
                rte_pktmbuf_mtod_offset(head, struct rte_ipv6_hdr *, 14);
            tcp->cksum = rte_ipv6_phdr_cksum(ip, head->ol_flags);
        }
        if (rte_eth_tx_prepare(port, queue, &head, 1) != 1) {
            int error = rte_errno ? -rte_errno : -EIO;
            rte_pktmbuf_free(head);
            return error;
        }
    } else if (offload->ipv4_csum || offload->tcp_csum) {
        if (head->data_len < 15u || !offload->l3) {
            rte_pktmbuf_free(head);
            return -EINVAL;
        }
        const uint8_t *hdr = rte_pktmbuf_mtod(head, const uint8_t *);
        head->l2_len = 14;
        head->l3_len = offload->l3;
        if (offload->ipv4_csum) {
            if ((hdr[14] >> 4) != 4) {
                rte_pktmbuf_free(head);
                return -EINVAL;
            }
            head->ol_flags |= RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM;
        }
        if (offload->tcp_csum) {
            head->ol_flags |= RTE_MBUF_F_TX_TCP_CKSUM |
                ((hdr[14] >> 4) == 4 ? RTE_MBUF_F_TX_IPV4 : RTE_MBUF_F_TX_IPV6);
        }
        if (rte_eth_tx_prepare(port, queue, &head, 1) != 1) {
            int error = rte_errno ? -rte_errno : -EIO;
            rte_pktmbuf_free(head);
            return error;
        }
    }
    if (unlikely(stage->prepared < stage->count)) {
        prepare_staged_pending(port, queue, stage);
    }
    stage_put_prepared(port, queue, stage, head NTCP_TX_TOKEN_PASS);
    return 1;
}

int ntcp_dpdk_packet_transmit_ext(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
    void *pool,
    const uint8_t *header, uint16_t header_length,
    const struct ntcp_ext_part *parts, uint16_t count,
    ntcp_release_fn shared_release,
    const struct ntcp_tx_offload *offload, void *out NTCP_TX_TOKEN_ARG) {
    struct rte_mbuf *head = NULL;
    struct ntcp_tx_out *o = out;
    uint16_t consumed = 0;
    int result = -EINVAL;
    size_t total = header_length;
    if (!header_length || !count || !offload) goto done;
    for (uint16_t i = 0; i < count; ++i) {
        if (!parts[i].length) goto done;
        if (parts[i].kind == NTCP_EXT_CHUNK) {
            const struct ntcp_dpdk_chunk *c = parts[i].handle;
            if (!c || (uint64_t)parts[i].offset + parts[i].length > c->capacity)
                goto done;
        } else if (parts[i].kind == NTCP_EXT_SHARED) {
            if (!parts[i].address || parts[i].iova == RTE_BAD_IOVA || !shared_release)
                goto done;
        } else {
            goto done;
        }
        total += parts[i].length;
    }
    if (total > NTCP_DPDK_MAX_PACKET_LEN) { result = -EMSGSIZE; goto done; }
    if (offload->mss) {
        if ((offload->l3 != 20 && offload->l3 != 40) || offload->l4 < 20 ||
            header_length < 14u + offload->l3 + offload->l4 ||
            total <= 14u + offload->l3 + offload->l4)
            goto done;
    }
    result = 0;
    if (!stage_room(port, queue, stage)) goto done;
    result = NTCP_DPDK_NOMBUF;
    head = rte_pktmbuf_alloc(pool);
    if (!head) goto done;
    void *dst = rte_pktmbuf_append(head, header_length);
    if (!dst) { result = -EINVAL; goto done; }
    memcpy(dst, header, header_length);
    struct rte_mbuf *tail = head;
    for (; consumed < count;) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        if (!m) { result = NTCP_DPDK_NOMBUF; goto done; }
        const struct ntcp_ext_part *p = &parts[consumed];
        if (p->kind == NTCP_EXT_CHUNK) {
            struct ntcp_dpdk_chunk *c = p->handle;
            if (rte_mbuf_ext_refcnt_read(&c->shared) == UINT16_MAX) {
                rte_pktmbuf_free(m);
                result = 0;
                goto done;
            }
            rte_mbuf_ext_refcnt_update(&c->shared, 1);
            // Counted once on the first queue that attaches this chunk; paired
            // 1-to-1 with `chunk_recycle`'s `tx_out_put(c->out)`.
            if (!c->out) {
                c->out = o;
                tx_out_get(o);
            }
            rte_pktmbuf_attach_extbuf(m, c->data + p->offset,
                                      c->data_iova + p->offset, p->length, &c->shared);
            m->data_off = 0;
            m->data_len = p->length;
            m->pkt_len = p->length;
            consumed++;
        } else {
            struct ntcp_external *e = calloc(1, sizeof(*e));
            if (!e) {
                rte_pktmbuf_free(m);
                result = 0;
                goto done;
            }
            e->lease = p->handle;
            e->release = shared_release;
            e->out = o;
            tx_out_get(o);
            e->shared.free_cb = external_free;
            e->shared.fcb_opaque = e;
            rte_mbuf_ext_refcnt_set(&e->shared, 1);
            rte_pktmbuf_attach_extbuf(m, (void *)p->address, p->iova, p->length, &e->shared);
            m->data_off = 0;
            m->data_len = p->length;
            m->pkt_len = p->length;
            consumed++;
        }
        if (head->nb_segs == RTE_MBUF_MAX_NB_SEGS) {
            rte_pktmbuf_free(m);
            result = -EINVAL;
            goto done;
        }
        tail->next = m;
        head->nb_segs++;
        head->pkt_len += m->data_len;
        tail = m;
    }
    // Ethernet padding for short non-TSO frames (never pad TSO aggregates).
    if (total < 60 && !offload->mss) {
        struct rte_mbuf *pad = rte_pktmbuf_alloc(pool);
        if (!pad) { result = NTCP_DPDK_NOMBUF; goto done; }
        dst = rte_pktmbuf_append(pad, (uint16_t)(60 - total));
        if (!dst) { rte_pktmbuf_free(pad); result = -EINVAL; goto done; }
        memset(dst, 0, 60 - total);
        if (head->nb_segs == RTE_MBUF_MAX_NB_SEGS) {
            rte_pktmbuf_free(pad);
            result = -EINVAL;
            goto done;
        }
        tail->next = pad;
        head->nb_segs++;
        head->pkt_len += pad->data_len;
        tail = pad;
    }
    result = prepare_and_stage(port, queue, stage, head, offload NTCP_TX_TOKEN_PASS);
    head = NULL;
done:
    rte_pktmbuf_free(head);
    for (; consumed < count; ++consumed) {
        if (parts[consumed].kind == NTCP_EXT_SHARED && shared_release)
            shared_release(parts[consumed].handle);
    }
    return result;
}

static int copy_bytes_into_chain(void *pool, struct rte_mbuf *head,
                                 struct rte_mbuf **cur_ptr, uint8_t **dst_ptr,
                                 size_t *cur_rem_ptr,
                                 const uint8_t *src, size_t rem) {
    struct rte_mbuf *cur = *cur_ptr;
    uint8_t *dst = *dst_ptr;
    size_t cur_rem = *cur_rem_ptr;
    while (rem > 0) {
        if (cur_rem == 0) {
            if (head->nb_segs == RTE_MBUF_MAX_NB_SEGS)
                return -EINVAL;
            struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
            if (!m) return NTCP_DPDK_NOMBUF;
            cur_rem = rte_pktmbuf_tailroom(m);
            if (!cur_rem) {
                rte_pktmbuf_free(m);
                return -EINVAL;
            }
            cur->next = m;
            head->nb_segs++;
            cur = m;
            dst = rte_pktmbuf_mtod(cur, uint8_t *);
        }
        size_t n = RTE_MIN(rem, cur_rem);
        memcpy(dst, src, n);
        dst += n;
        src += n;
        rem -= n;
        cur_rem -= n;
        cur->data_len += (uint16_t)n;
        cur->pkt_len += (uint32_t)n;
        if (cur != head)
            head->pkt_len += (uint32_t)n;
    }
    *cur_ptr = cur;
    *dst_ptr = dst;
    *cur_rem_ptr = cur_rem;
    return 0;
}

int ntcp_dpdk_packet_transmit_copy(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
    void *pool,
    const uint8_t *header, size_t header_length,
    const struct ntcp_copy_part *parts, size_t count,
    const struct ntcp_tx_offload *offload,
    uint16_t max_descriptors NTCP_TX_TOKEN_ARG) {
    if (!offload) return -EINVAL;
    size_t total = header_length;
    for (size_t i = 0; i < count; ++i) {
        if (parts[i].length > NTCP_DPDK_MAX_PACKET_LEN ||
            total > NTCP_DPDK_MAX_PACKET_LEN - parts[i].length)
            return -EMSGSIZE;
        total += parts[i].length;
    }
    if (!total) return -EINVAL;
    if (total > NTCP_DPDK_MAX_PACKET_LEN) return -EMSGSIZE;
    if (offload->mss) {
        if ((offload->l3 != 20 && offload->l3 != 40) || offload->l4 < 20 ||
            total <= 14u + offload->l3 + offload->l4)
            return -EINVAL;
    }
    if (!stage_room(port, queue, stage)) return 0;
    struct rte_mbuf *head = rte_pktmbuf_alloc(pool);
    if (!head) return NTCP_DPDK_NOMBUF;
    size_t room = rte_pktmbuf_tailroom(head);
    if (!room) {
        rte_pktmbuf_free(head);
        return -EINVAL;
    }
    if (offload->mss) {
        if (room < 14u + offload->l3 + offload->l4 ||
            (max_descriptors && (total + room - 1) / room > max_descriptors)) {
            rte_pktmbuf_free(head);
            return -EINVAL;
        }
    }
    // The complete frame normally fits in the head. Set its lengths once
    // and copy the spans without walking or updating a segment chain.
    size_t wire_len = (!offload->mss && offload->pad_min_eth) ? RTE_MAX(total, (size_t)60) : total;
    if (wire_len <= room) {
        uint8_t *dst = rte_pktmbuf_mtod(head, uint8_t *);
        if (header_length) {
            memcpy(dst, header, header_length);
            dst += header_length;
        }
        for (size_t i = 0; i < count; ++i) {
            if (parts[i].length) {
                memcpy(dst, parts[i].ptr, parts[i].length);
                dst += parts[i].length;
            }
        }
        if (total < wire_len) memset(dst, 0, wire_len - total);
        head->data_len = (uint16_t)wire_len;
        head->pkt_len = (uint32_t)wire_len;
        return prepare_and_stage(port, queue, stage, head, offload NTCP_TX_TOKEN_PASS);
    }
    struct rte_mbuf *cur = head;
    uint8_t *dst = rte_pktmbuf_mtod(head, uint8_t *);
    size_t cur_rem = room;
    int status = copy_bytes_into_chain(pool, head, &cur, &dst, &cur_rem,
                                       header, header_length);
    if (status != 0) {
        rte_pktmbuf_free(head);
        return status;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!parts[i].length) continue;
        status = copy_bytes_into_chain(pool, head, &cur, &dst, &cur_rem,
                                       parts[i].ptr, parts[i].length);
        if (status != 0) {
            rte_pktmbuf_free(head);
            return status;
        }
    }
    // Ethernet padding for short non-TSO frames (matches extbuf path).
    if (total < 60 && !offload->mss && offload->pad_min_eth) {
        static const uint8_t zero_pad[60] = {0};
        status = copy_bytes_into_chain(pool, head, &cur, &dst, &cur_rem,
                                       zero_pad, 60 - total);
        if (status != 0) {
            rte_pktmbuf_free(head);
            return status;
        }
    }
    return prepare_and_stage(port, queue, stage, head, offload NTCP_TX_TOKEN_PASS);
}

// Host setup. Unlike everything above, these functions own EAL, ports, pools
// and flows; Rust (host.rs) sequences them and guarantees teardown order.
#include <rte_bus.h>
#include <rte_dev.h>
#include <rte_eal.h>
#include <rte_flow.h>
#include <rte_lcore.h>
#include <rte_mempool.h>

int ntcp_dpdk_eal_init(int argc, char **argv) {
    // Pins the calling thread to the main lcore. Never retried by the caller.
    int result = rte_eal_init(argc, argv);
    return result < 0 ? -rte_errno : result;
}
unsigned ntcp_dpdk_main_lcore(void) { return rte_get_main_lcore(); }
// UINT32_MAX (LCORE_ID_ANY) means the calling thread is not an EAL thread.
unsigned ntcp_dpdk_lcore_id(void) { return rte_lcore_id(); }
int ntcp_dpdk_thread_register(void) {
    return rte_thread_register() < 0 ? -rte_errno : 0;
}
void ntcp_dpdk_thread_unregister(void) { rte_thread_unregister(); }

static int find_port(const char *devargs, uint16_t *port, unsigned *count) {
    struct rte_dev_iterator iterator;
    uint16_t id;
    *count = 0;
    RTE_ETH_FOREACH_MATCHING_DEV(id, devargs, &iterator) {
        *port = id;
        ++*count;
    }
    return 0;
}

// Find (probing if needed) exactly one ethdev port for devargs and take
// exclusive ethdev ownership of it, so no other owner can configure it.
int ntcp_dpdk_port_claim(const char *devargs, uint64_t *owner, uint16_t *port) {
    unsigned count;
    find_port(devargs, port, &count);
    if (!count) {
        int result = rte_dev_probe(devargs);
        // Already probed but without a matching port is reported below.
        if (result < 0 && result != -EEXIST) return result;
        find_port(devargs, port, &count);
    }
    if (!count) return -ENODEV;
    if (count > 1) return -EINVAL; // Ambiguous: name one port's devargs.
    int result = rte_eth_dev_owner_new(owner);
    if (result < 0) return result;
    struct rte_eth_dev_owner claim = { .id = *owner };
    snprintf(claim.name, sizeof(claim.name), "ntcp");
    result = rte_eth_dev_owner_set(*port, &claim);
    if (result < 0) {
        rte_eth_dev_owner_delete(*owner);
        *owner = 0;
    }
    // rte_eth_dev_owner_set fails with EPERM for one reason only: the port
    // already has another owner. That is contention, not missing privilege, so
    // report EBUSY (ResourceBusy) rather than send callers to check privileges.
    return result == -EPERM ? -EBUSY : result;
}

#ifdef NTCP_ARRIVAL_LOG
int ntcp_dpdk_supports_arrival_stamps(const char *devargs, int *clock_result) {
    uint64_t owner;
    uint16_t port;
    int result = ntcp_dpdk_port_claim(devargs, &owner, &port);
    if (result != 0) return result;

    struct rte_eth_dev_info info;
    result = rte_eth_dev_info_get(port, &info);
    if (result == 0) {
        uint64_t clock;
        *clock_result = (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TIMESTAMP)
            ? rte_eth_read_clock(port, &clock) : -ENOTSUP;
    }
    int cleanup = rte_eth_dev_owner_delete(owner);
    return cleanup != 0 ? cleanup : result;
}
#endif

static void flow_message(const struct rte_flow_error *error, char *message, size_t capacity) {
    snprintf(message, capacity, "%s", error->message ? error->message : "");
}

// Bifurcated PMDs (mlx5) must enter isolated mode before configuration.
int ntcp_dpdk_port_isolate(uint16_t port, char *message, size_t capacity) {
    struct rte_flow_error error = {0};
    int result = rte_flow_isolate(port, 1, &error);
    if (result < 0) flow_message(&error, message, capacity);
    return result;
}

int ntcp_dpdk_port_socket(uint16_t port) { return rte_eth_dev_socket_id(port); }

void *ntcp_dpdk_pool_create(const char *name, uint32_t count, uint16_t data_size,
                            int socket, int *error) {
    if ((uint32_t)data_size + RTE_PKTMBUF_HEADROOM > UINT16_MAX) {
        *error = -EINVAL;
        return NULL;
    }
    // A queue's pool is used by one worker lcore. The cache only amortises
    // ring access (testpmd uses 250); flush thresholds require 1.5x <= count.
    unsigned cache = RTE_MIN(256u, count / 2);
    struct rte_mempool *pool = rte_pktmbuf_pool_create(name, count, cache, 0,
        (uint16_t)(data_size + RTE_PKTMBUF_HEADROOM), socket);
    *error = pool ? 0 : -rte_errno;
    return pool;
}

unsigned ntcp_dpdk_pool_in_use(const void *pool) {
    return rte_mempool_in_use_count(pool);
}

// Freeing a pool with outstanding mbufs would leave live references to freed
// memory. Retain (leak) it instead; returns 1 if freed, 0 if retained.
int ntcp_dpdk_pool_free(void *pool) {
    if (!rte_mempool_full(pool)) return 0;
    rte_mempool_free(pool);
    return 1;
}

enum {
    NTCP_STAGE_INFO = 1, NTCP_STAGE_QUEUES, NTCP_STAGE_TIMESTAMP, NTCP_STAGE_SCATTER,
    NTCP_STAGE_MULTI_SEGS, NTCP_STAGE_CONFIGURE, NTCP_STAGE_DESCRIPTORS,
    NTCP_STAGE_RSS, NTCP_STAGE_RSS_KEY,
};

// The hash types ntcp's flow ownership is defined over: TCP over addresses and
// ports, fragments (which carry no ports past the first) over addresses.
static const uint64_t ntcp_rss_hf = RTE_ETH_RSS_NONFRAG_IPV4_TCP | RTE_ETH_RSS_IPV4 |
    RTE_ETH_RSS_FRAG_IPV4;

// Configure queue pairs for the borrowed adapter's RX contract: complete,
// untransformed frames. Only TIMESTAMP (requested) and SCATTER (needed for
// frames larger than one mbuf) are enabled on RX; nothing strips or merges.
int ntcp_dpdk_port_configure(uint16_t port, const struct ntcp_port_config *config,
                             uint16_t *rx_desc, uint16_t *tx_desc, int *stage,
                             uint8_t *key_size, uint8_t *tcp_segmentation,
                             uint8_t *checksums) {
    struct rte_eth_dev_info info;
    *stage = NTCP_STAGE_INFO;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    *stage = NTCP_STAGE_QUEUES;
    if (!config->queues || config->queues > info.max_rx_queues ||
        config->queues > info.max_tx_queues) return -EINVAL;
    uint64_t rx = 0, tx = 0;
    if (config->rx_timestamps) {
        *stage = NTCP_STAGE_TIMESTAMP;
        if (!(info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TIMESTAMP)) return -ENOTSUP;
        rx |= RTE_ETH_RX_OFFLOAD_TIMESTAMP;
    }
    // Same L2 overhead rule as ethdev's MTU validation.
    uint32_t overhead = info.max_mtu != UINT16_MAX && info.max_rx_pktlen > info.max_mtu ?
        info.max_rx_pktlen - info.max_mtu : RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN;
    int large = (uint32_t)config->mtu + overhead > config->mbuf_data_size;
    if (large) {
        *stage = NTCP_STAGE_SCATTER;
        if (!(info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER)) return -ENOTSUP;
        rx |= RTE_ETH_RX_OFFLOAD_SCATTER;
    }
    *checksums = 0;
    // When fast_free_rpc is requested (and neither TSO nor multi-segment
    // frames are required), omit MULTI_SEGS and enable MBUF_FAST_FREE along
    // with IPv4/TCP checksum offloads (unlocking mlx5_tx_burst_sc_empw).
    int fast_free = config->fast_free_tx && !config->tcp_segmentation && !large;
    if (fast_free) {
        if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) {
            tx |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
            *checksums |= 16;
        }
    } else if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) {
        // The adapter chains any frame longer than one mbuf, and explicit
        // zero-copy needs chains: enable multi-segment TX whenever supported,
        // require it when MTU-sized frames cannot fit one mbuf.
        tx |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
    } else if (large) {
        *stage = NTCP_STAGE_MULTI_SEGS;
        return -ENOTSUP;
    }
    // TCP segmentation, when requested and the device offers it with the
    // checksum offloads that fill each segment's checksums
    // (ntcp_dpdk_tso_gate). Only mbufs that ask for them, by their ol_flags
    // (ntcp_dpdk_tso_transmit), are segmented or checksummed.
    const uint64_t segmentation = RTE_ETH_TX_OFFLOAD_TCP_TSO |
        RTE_ETH_TX_OFFLOAD_TCP_CKSUM | RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
    *tcp_segmentation = config->tcp_segmentation &&
        (info.tx_offload_capa & segmentation) == segmentation;
    if (*tcp_segmentation) tx |= segmentation;
    // Checksum offloads on RX/TX whenever the device offers them and the
    // host asks (checksum_offload or fast_free_rpc).
    // Bits of *checksums: 0=RX TCP, 1=TX TCP, 2=RX IPv4, 3=TX IPv4,
    // 4=TX MBUF_FAST_FREE, 5=RX TCP LRO.
    int csum_req = config->checksum_offload || fast_free;
    if (csum_req && (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TCP_CKSUM)) {
        rx |= RTE_ETH_RX_OFFLOAD_TCP_CKSUM;
        *checksums |= 1;
    }
    if (csum_req && (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_CKSUM)) {
        tx |= RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
        *checksums |= 2;
    }
    if (csum_req && (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM)) {
        rx |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
        *checksums |= 4;
    }
    if (csum_req && (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM)) {
        tx |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
        *checksums |= 8;
    }
    int rx_lro = config->tcp_lro && (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TCP_LRO);
    if (rx_lro) {
        rx |= RTE_ETH_RX_OFFLOAD_TCP_LRO;
        if (info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER) {
            rx |= RTE_ETH_RX_OFFLOAD_SCATTER;
        }
        *checksums |= 32;
    }
    // Without RSS a queue receives only what flows steer to it (or queue 0's
    // default traffic), so each worker sees exactly its own connections. With
    // RSS, unsteered traffic is spread by the device's hash and redirection
    // table, which the caller reads back (ntcp_dpdk_rss_query) to know where
    // each flow lands. The algorithm stays the PMD default (mlx5: Toeplitz).
    struct rte_eth_conf conf = {0};
    conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
    *key_size = info.hash_key_size;
    // A key is checked even with one queue, where it goes unused, so that a
    // wrong one never passes silently.
    *stage = NTCP_STAGE_RSS_KEY;
    if (config->rss_key && config->rss_key_len != info.hash_key_size) return -EINVAL;
    if (config->rss && config->queues > 1) {
        *stage = NTCP_STAGE_RSS;
        uint64_t hf = ntcp_rss_hf & info.flow_type_rss_offloads;
        if (!hf) return -ENOTSUP;
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        conf.rx_adv_conf.rss_conf.rss_hf = hf;
        // NULL leaves the key to the PMD. ethdev keeps this pointer in the
        // device configuration and some PMDs read it again at start.
        conf.rx_adv_conf.rss_conf.rss_key = (uint8_t *)config->rss_key;
        conf.rx_adv_conf.rss_conf.rss_key_len = config->rss_key ? config->rss_key_len : 0;
    }
    conf.rxmode.mtu = config->mtu;
    conf.rxmode.offloads = rx;
    if (rx_lro) {
        uint32_t max_lro = info.max_lro_pkt_size
            ? RTE_MIN(info.max_lro_pkt_size, (uint32_t)NTCP_DPDK_MAX_PACKET_LEN)
            : (uint32_t)NTCP_DPDK_MAX_PACKET_LEN;
        // mlx5 LRO expects 256-byte aligned max_lro_pkt_size (e.g. 65280).
        max_lro &= ~UINT32_C(255);
        conf.rxmode.max_lro_pkt_size = max_lro ? max_lro : 256;
    }
    conf.txmode.mq_mode = RTE_ETH_MQ_TX_NONE;
    conf.txmode.offloads = tx;
    *stage = NTCP_STAGE_CONFIGURE;
    result = rte_eth_dev_configure(port, config->queues, config->queues, &conf);
    if (result < 0) return result;
    *stage = NTCP_STAGE_DESCRIPTORS;
    *rx_desc = config->rx_desc;
    *tx_desc = config->tx_desc;
    return rte_eth_dev_adjust_nb_rx_tx_desc(port, rx_desc, tx_desc);
}

// Queue offloads stay zero: port-level offloads already apply to every queue.
int ntcp_dpdk_port_queue_setup(uint16_t port, uint16_t queue, uint16_t rx_desc,
                               uint16_t tx_desc, int socket, void *pool) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    struct rte_eth_rxconf rxconf = info.default_rxconf;
    rxconf.offloads = 0;
    result = rte_eth_rx_queue_setup(port, queue, rx_desc, socket, &rxconf, pool);
    if (result < 0) return result;
    struct rte_eth_txconf txconf = info.default_txconf;
    txconf.offloads = 0;
    return rte_eth_tx_queue_setup(port, queue, tx_desc, socket, &txconf);
}

// Per-queue hardware counters on PMDs that count every queue in counter 0
// until queue i is mapped to counter i (ixgbe). Before start: ixgbe writes the
// saved mapping at every start. 16 is ethdev's RTE_ETHDEV_QUEUE_STAT_CNTRS
// (ethdev_driver.h only) and the counter count of ixgbe and txgbe, which mask
// or refuse a higher index. -ENOTSUP (no op: mlx5, ring, null) and -ENOSYS
// (ixgbe 82598, txgbe VF) mean there is nothing to map.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations" // No replacement.
int ntcp_dpdk_port_queue_stats_map(uint16_t port, uint16_t queues) {
    for (uint16_t i = 0; i < queues && i < 16; i++) {
        int result = rte_eth_dev_set_rx_queue_stats_mapping(port, i, i);
        if (!result) result = rte_eth_dev_set_tx_queue_stats_mapping(port, i, i);
        if (result == -ENOTSUP || result == -ENOSYS) return 0;
        if (result < 0) return result;
    }
    return 0;
}
#pragma GCC diagnostic pop

int ntcp_dpdk_port_start(uint16_t port) { return rte_eth_dev_start(port); }

// The port's receive buffer shortage (rte_eth_stats rx_nombuf, imissed).
// ethdev control calls are not thread-safe: the caller serializes them per
// port (mlx5 updates its imissed wrap state here).
int ntcp_dpdk_port_stats(uint16_t port, uint64_t *rx_nombuf, uint64_t *imissed) {
    struct rte_eth_stats stats;
    int result = rte_eth_stats_get(port, &stats);
    if (result < 0) return result;
    if (result != 0) return -EIO;
    *rx_nombuf = stats.rx_nombuf;
    *imissed = stats.imissed;
    return 0;
}

// Whether the port measures imissed: 1, 0 if not, or a negative errno.
// mlx5 counts out_of_buffer with the port's DevX q-counter; without one its
// imissed is not measured (ntcp's DPDK patch reports it 0 rather than the
// kernel's port-global sysfs counter). Other PMDs count imissed
// themselves. device gets the port's device name, NUL-terminated within
// capacity.
int ntcp_dpdk_port_imissed_measured(uint16_t port, char *device, size_t capacity) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    snprintf(device, capacity, "%s", info.device ? rte_dev_name(info.device) : "");
#ifdef RTE_NET_MLX5
    if (info.driver_name && (strcmp(info.driver_name, "mlx5_pci") == 0 ||
                             strcmp(info.driver_name, "mlx5_auxiliary") == 0))
        return rte_pmd_mlx5_out_of_buffer_measured(port);
#endif
    return 1;
}

// Teardown after every queue user and flow is gone: stop, close (releases the
// port), drop ownership, and detach the device once it has no ethdev port
// left, so a later claim can probe it again. Best effort; nothing to report.
void ntcp_dpdk_port_release(uint16_t port, uint64_t owner, int started) {
    struct rte_eth_dev_info info;
    struct rte_device *device = rte_eth_dev_info_get(port, &info) == 0 ? info.device : NULL;
    if (started) rte_eth_dev_stop(port);
    rte_eth_dev_close(port);
    rte_eth_dev_owner_delete(owner);
    if (device && rte_eth_find_next_of(0, device) == RTE_MAX_ETHPORTS)
        rte_dev_remove(device);
}

int ntcp_dpdk_read_clock(uint16_t port, uint64_t *clock) {
    return rte_eth_read_clock(port, clock);
}

// The default (index 0) address, as the device reports it now. Copied out
// as bytes: Rust does not mirror struct rte_ether_addr.
int ntcp_dpdk_port_mac(uint16_t port, uint8_t mac[6]) {
    struct rte_ether_addr address;
    int result = rte_eth_macaddr_get(port, &address);
    if (result < 0) return result;
    memcpy(mac, address.addr_bytes, RTE_ETHER_ADDR_LEN);
    return 0;
}

// The ethdev driver name (dev_info.driver_name), NUL-terminated within
// capacity.
int ntcp_dpdk_port_driver(uint16_t port, char *name, size_t capacity) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    snprintf(name, capacity, "%s", info.driver_name ? info.driver_name : "");
    return 0;
}

// ETH / IPV4 (exact destination[, protocol]) [/ TCP or UDP, any header] ->
// QUEUE at priority. dst is in network byte order; l4 is 0 (no L4 item),
// IPPROTO_TCP or IPPROTO_UDP; proto is 0 (any) or l4, matched as the IPv4
// next_proto_id under a full mask. ixgbe ignores an L4 item without spec
// and mask, so only proto tells its rules apart (cons_parse_ntuple_filter).
// With flow NULL the rule is only validated, otherwise created into *flow.
// Returns 0 or a negative errno; on failure *priority_refused tells whether
// the PMD refused the priority attribute (RTE_FLOW_ERROR_TYPE_ATTR_PRIORITY).
int ntcp_dpdk_flow_ipv4(uint16_t port, uint32_t dst, uint8_t l4, uint8_t proto,
                        uint32_t priority, uint16_t queue, void **flow,
                        int *priority_refused, char *message, size_t capacity) {
    if (l4 != 0 && l4 != IPPROTO_TCP && l4 != IPPROTO_UDP) return -EINVAL;
    if (proto != 0 && proto != l4) return -EINVAL;
    struct rte_flow_attr attr = { .ingress = 1, .priority = priority };
    struct rte_flow_item_ipv4 spec = {0}, mask = {0};
    spec.hdr.dst_addr = dst;
    mask.hdr.dst_addr = UINT32_MAX;
    spec.hdr.next_proto_id = proto;
    mask.hdr.next_proto_id = proto ? UINT8_MAX : 0;
    struct rte_flow_item pattern[] = {
        { .type = RTE_FLOW_ITEM_TYPE_ETH },
        { .type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = &spec, .mask = &mask },
        { .type = l4 == IPPROTO_TCP   ? RTE_FLOW_ITEM_TYPE_TCP
                  : l4 == IPPROTO_UDP ? RTE_FLOW_ITEM_TYPE_UDP
                                      : RTE_FLOW_ITEM_TYPE_END },
        { .type = RTE_FLOW_ITEM_TYPE_END },
    };
    struct rte_flow_action_queue target = { .index = queue };
    struct rte_flow_action actions[] = {
        { .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &target },
        { .type = RTE_FLOW_ACTION_TYPE_END },
    };
    struct rte_flow_error flow_error = {0};
    int result;
    if (flow) {
        *flow = rte_flow_create(port, &attr, pattern, actions, &flow_error);
        result = *flow ? 0 : -rte_errno;
    } else {
        result = rte_flow_validate(port, &attr, pattern, actions, &flow_error);
    }
    *priority_refused = result < 0 && flow_error.type == RTE_FLOW_ERROR_TYPE_ATTR_PRIORITY;
    if (result < 0) flow_message(&flow_error, message, capacity);
    return result;
}

// ETH / IPV4 (exact destination) / TCP (destination port under mask) ->
// QUEUE. dst and dst_port are in network byte order, mask in host order.
// Validated first, so a PMD that cannot match this pattern refuses it before
// anything is installed (stage 1); stage 2 is the creation itself. Priority
// 0, ahead of the address rules Port::steer_ipv4 installs at 1 where the PMD
// takes priorities (at 0 where it refuses them, and rte_flow leaves the
// overlap undefined).
void *ntcp_dpdk_flow_tcp_port(uint16_t port, uint32_t dst, uint16_t dst_port,
                              uint16_t mask, uint16_t queue, int *error, int *stage,
                              char *message, size_t capacity) {
    struct rte_flow_attr attr = { .ingress = 1 };
    struct rte_flow_item_ipv4 ip_spec = {0}, ip_mask = {0};
    ip_spec.hdr.dst_addr = dst;
    ip_mask.hdr.dst_addr = UINT32_MAX;
    struct rte_flow_item_tcp tcp_spec = {0}, tcp_mask = {0};
    tcp_spec.hdr.dst_port = dst_port;
    tcp_mask.hdr.dst_port = rte_cpu_to_be_16(mask);
    struct rte_flow_item pattern[] = {
        { .type = RTE_FLOW_ITEM_TYPE_ETH },
        { .type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = &ip_spec, .mask = &ip_mask },
        { .type = RTE_FLOW_ITEM_TYPE_TCP, .spec = &tcp_spec, .mask = &tcp_mask },
        { .type = RTE_FLOW_ITEM_TYPE_END },
    };
    struct rte_flow_action_queue target = { .index = queue };
    struct rte_flow_action actions[] = {
        { .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &target },
        { .type = RTE_FLOW_ACTION_TYPE_END },
    };
    struct rte_flow_error flow_error = {0};
    *stage = 1;
    int result = rte_flow_validate(port, &attr, pattern, actions, &flow_error);
    if (result < 0) {
        *error = result;
        flow_message(&flow_error, message, capacity);
        return NULL;
    }
    *stage = 2;
    struct rte_flow *flow = rte_flow_create(port, &attr, pattern, actions, &flow_error);
    *error = flow ? 0 : -rte_errno;
    if (!flow) flow_message(&flow_error, message, capacity);
    return flow;
}

// ETH / IPV4 (exact src, dst) / TCP (exact sport, dport) -> MARK(mark) + QUEUE(queue).
// Addresses and ports are in network byte order. Returns the rte_flow handle or NULL
// when unsupported or creation fails (caller falls back cleanly to software demux).
void *ntcp_dpdk_flow_fast_path_mark(uint16_t port, uint32_t src_ip_be, uint32_t dst_ip_be,
                              uint16_t src_port_be, uint16_t dst_port_be,
                              uint32_t mark, uint16_t queue) {
    if (mark == 0 || mark > 0x00ffffffu) {
        return NULL;
    }
    struct rte_flow_attr attr = { .ingress = 1, .priority = 0 };
    struct rte_flow_item_ipv4 ip_spec = {0}, ip_mask = {0};
    ip_spec.hdr.src_addr = src_ip_be;
    ip_mask.hdr.src_addr = UINT32_MAX;
    ip_spec.hdr.dst_addr = dst_ip_be;
    ip_mask.hdr.dst_addr = UINT32_MAX;
    struct rte_flow_item_tcp tcp_spec = {0}, tcp_mask = {0};
    tcp_spec.hdr.src_port = src_port_be;
    tcp_mask.hdr.src_port = UINT16_MAX;
    tcp_spec.hdr.dst_port = dst_port_be;
    tcp_mask.hdr.dst_port = UINT16_MAX;
    struct rte_flow_item pattern[] = {
        { .type = RTE_FLOW_ITEM_TYPE_ETH },
        { .type = RTE_FLOW_ITEM_TYPE_IPV4, .spec = &ip_spec, .mask = &ip_mask },
        { .type = RTE_FLOW_ITEM_TYPE_TCP, .spec = &tcp_spec, .mask = &tcp_mask },
        { .type = RTE_FLOW_ITEM_TYPE_END },
    };
    struct rte_flow_action_mark mark_action = { .id = mark };
    struct rte_flow_action_queue queue_action = { .index = queue };
    struct rte_flow_action actions[] = {
        { .type = RTE_FLOW_ACTION_TYPE_MARK, .conf = &mark_action },
        { .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &queue_action },
        { .type = RTE_FLOW_ACTION_TYPE_END },
    };
    struct rte_flow_error flow_error = {0};
    return rte_flow_create(port, &attr, pattern, actions, &flow_error);
}

int ntcp_dpdk_flow_destroy(uint16_t port, void *flow) {
    struct rte_flow_error error;
    return rte_flow_destroy(port, flow, &error);
}

int ntcp_dpdk_rss_sizes(uint16_t port, uint16_t *key_size, uint16_t *reta_size) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    *key_size = info.hash_key_size;
    *reta_size = info.reta_size;
    return 0;
}

enum { NTCP_RSS_IPV4_TCP = 1, NTCP_RSS_IPV4 = 2, NTCP_RSS_FRAG_IPV4 = 4 };

// The hash function is passed to Rust as DPDK's value; host.rs names these.
_Static_assert(RTE_ETH_HASH_FUNCTION_DEFAULT == 0 && RTE_ETH_HASH_FUNCTION_TOEPLITZ == 1 &&
    RTE_ETH_HASH_FUNCTION_SIMPLE_XOR == 2 && RTE_ETH_HASH_FUNCTION_SYMMETRIC_TOEPLITZ == 3 &&
    RTE_ETH_HASH_FUNCTION_SYMMETRIC_TOEPLITZ_SORT == 4, "hash function values changed");

static struct rte_eth_rss_reta_entry64 *reta_groups(uint16_t length) {
    size_t groups = (length + RTE_ETH_RETA_GROUP_SIZE - 1) / RTE_ETH_RETA_GROUP_SIZE;
    struct rte_eth_rss_reta_entry64 *table = calloc(groups, sizeof(*table));
    if (!table) return NULL;
    for (uint16_t i = 0; i < length; ++i)
        table[i / RTE_ETH_RETA_GROUP_SIZE].mask |= UINT64_C(1) << (i % RTE_ETH_RETA_GROUP_SIZE);
    return table;
}

// The key, granted hash types, hash function and the whole redirection
// table in effect. Returns -ENOSPC (sizes set) if a buffer is smaller than
// the device's, and -ENOTSUP if the device reports no key or no table.
// ethdev presets the function to DEFAULT, which a PMD that does not report
// it (mlx5) leaves.
int ntcp_dpdk_rss_query(uint16_t port, uint8_t *key, uint16_t key_capacity,
                        uint16_t *reta, uint16_t reta_capacity, uint16_t *key_len,
                        uint16_t *reta_len, uint8_t *hash, uint32_t *algorithm) {
    struct rte_eth_dev_info info;
    int result = rte_eth_dev_info_get(port, &info);
    if (result < 0) return result;
    *key_len = info.hash_key_size;
    *reta_len = info.reta_size;
    if (!info.hash_key_size || !info.reta_size) return -ENOTSUP;
    if (info.hash_key_size > key_capacity || info.reta_size > reta_capacity) return -ENOSPC;
    struct rte_eth_rss_conf conf = { .rss_key = key, .rss_key_len = info.hash_key_size };
    result = rte_eth_dev_rss_hash_conf_get(port, &conf);
    if (result < 0) return result;
    // Some PMDs report the key length they used, others leave it as passed.
    if (!conf.rss_key_len || conf.rss_key_len > info.hash_key_size) return -EIO;
    *key_len = conf.rss_key_len;
    *algorithm = (uint32_t)conf.algorithm;
    *hash = (conf.rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_TCP ? NTCP_RSS_IPV4_TCP : 0) |
        (conf.rss_hf & RTE_ETH_RSS_IPV4 ? NTCP_RSS_IPV4 : 0) |
        (conf.rss_hf & RTE_ETH_RSS_FRAG_IPV4 ? NTCP_RSS_FRAG_IPV4 : 0);
    struct rte_eth_rss_reta_entry64 *table = reta_groups(info.reta_size);
    if (!table) return -ENOMEM;
    result = rte_eth_dev_rss_reta_query(port, table, info.reta_size);
    if (result == 0)
        for (uint16_t i = 0; i < info.reta_size; ++i)
            reta[i] = table[i / RTE_ETH_RETA_GROUP_SIZE].reta[i % RTE_ETH_RETA_GROUP_SIZE];
    free(table);
    return result;
}

// Replaces every entry; ethdev checks each against the RX queue count.
int ntcp_dpdk_rss_reta_update(uint16_t port, const uint16_t *reta, uint16_t length) {
    struct rte_eth_rss_reta_entry64 *table = reta_groups(length);
    if (!table) return -ENOMEM;
    for (uint16_t i = 0; i < length; ++i)
        table[i / RTE_ETH_RETA_GROUP_SIZE].reta[i % RTE_ETH_RETA_GROUP_SIZE] = reta[i];
    int result = rte_eth_dev_rss_reta_update(port, table, length);
    free(table);
    return result;
}

#define NTCP_SHIM_STR1(x) #x
#define NTCP_SHIM_STR(x) NTCP_SHIM_STR1(x)

#ifdef __OPTIMIZE__
#define NTCP_SHIM_OPT NTCP_SHIM_STR(__OPTIMIZE__)
#else
#define NTCP_SHIM_OPT "0"
#endif

#ifdef __OPTIMIZE_SIZE__
#define NTCP_SHIM_OPT_SIZE NTCP_SHIM_STR(__OPTIMIZE_SIZE__)
#else
#define NTCP_SHIM_OPT_SIZE "0"
#endif

#ifdef __NO_INLINE__
#define NTCP_SHIM_NO_INLINE NTCP_SHIM_STR(__NO_INLINE__)
#else
#define NTCP_SHIM_NO_INLINE "0"
#endif

#ifdef __SSE4_2__
#define NTCP_SHIM_SSE4_2 NTCP_SHIM_STR(__SSE4_2__)
#else
#define NTCP_SHIM_SSE4_2 "0"
#endif

#ifdef __AVX2__
#define NTCP_SHIM_AVX2 NTCP_SHIM_STR(__AVX2__)
#else
#define NTCP_SHIM_AVX2 "0"
#endif

#ifdef __AVX512F__
#define NTCP_SHIM_AVX512F NTCP_SHIM_STR(__AVX512F__)
#else
#define NTCP_SHIM_AVX512F "0"
#endif

#ifdef __AVX512BW__
#define NTCP_SHIM_AVX512BW NTCP_SHIM_STR(__AVX512BW__)
#else
#define NTCP_SHIM_AVX512BW "0"
#endif

#ifdef __AVX512VL__
#define NTCP_SHIM_AVX512VL NTCP_SHIM_STR(__AVX512VL__)
#else
#define NTCP_SHIM_AVX512VL "0"
#endif

#ifdef __BMI2__
#define NTCP_SHIM_BMI2 NTCP_SHIM_STR(__BMI2__)
#else
#define NTCP_SHIM_BMI2 "0"
#endif

#if defined(__clang__)
#define NTCP_SHIM_CC "clang"
#define NTCP_SHIM_CC_VER \
    NTCP_SHIM_STR(__clang_major__) "." NTCP_SHIM_STR(__clang_minor__) "." \
    NTCP_SHIM_STR(__clang_patchlevel__)
#elif defined(__GNUC__)
#define NTCP_SHIM_CC "gcc"
#ifdef __GNUC_PATCHLEVEL__
#define NTCP_SHIM_CC_VER \
    NTCP_SHIM_STR(__GNUC__) "." NTCP_SHIM_STR(__GNUC_MINOR__) "." \
    NTCP_SHIM_STR(__GNUC_PATCHLEVEL__)
#else
#define NTCP_SHIM_CC_VER NTCP_SHIM_STR(__GNUC__) "." NTCP_SHIM_STR(__GNUC_MINOR__) ".0"
#endif
#else
#define NTCP_SHIM_CC "unknown"
#define NTCP_SHIM_CC_VER "unknown"
#endif

static const char ntcp_dpdk_shim_build_info_str[] =
    "optimized=" NTCP_SHIM_OPT
    " opt_size=" NTCP_SHIM_OPT_SIZE
    " no_inline=" NTCP_SHIM_NO_INLINE
    " sse4_2=" NTCP_SHIM_SSE4_2
    " avx2=" NTCP_SHIM_AVX2
    " avx512f=" NTCP_SHIM_AVX512F
    " avx512bw=" NTCP_SHIM_AVX512BW
    " avx512vl=" NTCP_SHIM_AVX512VL
    " bmi2=" NTCP_SHIM_BMI2
    " cc=" NTCP_SHIM_CC
    " cc_ver=" NTCP_SHIM_CC_VER;

const char *ntcp_dpdk_shim_build_info(void) {
    return ntcp_dpdk_shim_build_info_str;
}
