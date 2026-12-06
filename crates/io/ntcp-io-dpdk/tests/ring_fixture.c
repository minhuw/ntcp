#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <rte_errno.h>
#include <unistd.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_eth_ring.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_ring.h>

static struct rte_ring *rx, *tx;
static struct rte_mempool *pool, *other_pool;
static struct rte_mbuf *held[1023];
static struct rte_mbuf *shared_ref_mbuf;
static unsigned held_count;
static uint16_t port;

int ntcp_test_init(void) {
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    if (sched_getaffinity(0, sizeof(cpus), &cpus)) return -1;
    int cpu;
    for (cpu = 0; cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &cpus); ++cpu) {}
    char mapping[64], prefix[64];
    snprintf(mapping, sizeof(mapping), "--lcores=0@%d", cpu);
    snprintf(prefix, sizeof(prefix), "--file-prefix=ntcp-ring-%d", (int)getpid());
    char *args[] = {"ntcp-test", mapping, "--no-huge", "--no-pci", "--in-memory",
                    prefix, "--no-telemetry", "-m", "64"};
    if (rte_eal_init(RTE_DIM(args), args) < 0) return -2;
    // Room past one 32-packet RX burst, so packets can stay queued behind
    // an adapter's prefetch.
    rx = rte_ring_create("ntcp_rx", 64, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
    tx = rte_ring_create("ntcp_tx", 8, SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
    pool = rte_pktmbuf_pool_create("ntcp_pool", 1023, 0, 0, 256, SOCKET_ID_ANY);
    if (!rx || !tx || !pool) {
        fprintf(stderr, "ring fixture allocation: %s\n", rte_strerror(rte_errno));
        return -3;
    }
    int id = rte_eth_from_rings("ntcp_ring", &rx, 1, &tx, 1, SOCKET_ID_ANY);
    if (id < 0) return -4;
    port = (uint16_t)id;
    struct rte_eth_conf conf = {0};
    if (rte_eth_dev_configure(port, 1, 1, &conf) ||
        rte_eth_rx_queue_setup(port, 0, 32, SOCKET_ID_ANY, NULL, pool) ||
        rte_eth_tx_queue_setup(port, 0, 8, SOCKET_ID_ANY, NULL) ||
        rte_eth_dev_start(port)) return -5;
    return port;
}
void *ntcp_test_pool(void) { return pool; }
unsigned ntcp_test_available(void) { return rte_mempool_avail_count(pool); }
unsigned ntcp_test_loopback(void) {
    struct rte_mbuf *m;
    assert(rte_ring_dequeue(tx, (void **)&m) == 0);
    for (struct rte_mbuf *s = m; s; s = s->next) assert(s->ol_flags == 0);
    unsigned segments = m->nb_segs;
    assert(rte_ring_enqueue(rx, m) == 0);
    return segments;
}
void ntcp_test_register_timestamp(void) {
    int offset;
    uint64_t flag;
    assert(rte_mbuf_dyn_rx_timestamp_register(&offset, &flag) == 0);
    int again;
    uint64_t again_flag;
    assert(rte_mbuf_dyn_rx_timestamp_register(&again, &again_flag) == 0);
    assert(again == offset && again_flag == flag);
}
void ntcp_test_timestamp(uint64_t value, int valid, int corrupt) {
    int offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
    int bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, NULL);
    assert(offset >= 0 && bit >= 0);
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    void *bytes = rte_pktmbuf_append(m, 64);
    assert(bytes);
    memset(bytes, 0x42, 64);
    *RTE_MBUF_DYNFIELD(m, offset, rte_mbuf_timestamp_t *) = value;
    // Deliberately leave a stale field value when flag is absent.
    m->ol_flags = valid ? UINT64_C(1) << bit : 0;
    if (corrupt) m->pkt_len = 63;
    assert(rte_ring_enqueue(rx, m) == 0);
}
// 64 octets of 0x42 on the rx ring with the RX L4 checksum flags of
// `kind`: 0 UNKNOWN, 1 GOOD, 2 BAD, 3 NONE.
void ntcp_test_l4_checksum(unsigned kind) {
    static const uint64_t flags[] = {
        RTE_MBUF_F_RX_L4_CKSUM_UNKNOWN, RTE_MBUF_F_RX_L4_CKSUM_GOOD,
        RTE_MBUF_F_RX_L4_CKSUM_BAD, RTE_MBUF_F_RX_L4_CKSUM_NONE,
    };
    assert(kind < RTE_DIM(flags));
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    void *bytes = rte_pktmbuf_append(m, 64);
    assert(bytes);
    memset(bytes, 0x42, 64);
    m->ol_flags = flags[kind];
    assert(rte_ring_enqueue(rx, m) == 0);
}
unsigned ntcp_test_tx_count(void) { return rte_ring_count(tx); }
unsigned ntcp_test_rx_count(void) { return rte_ring_count(rx); }
void ntcp_test_transformed(unsigned kind) {
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    assert(rte_pktmbuf_append(m, 64));
    switch (kind) {
    case 0:
        m->ol_flags = RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;
        m->vlan_tci = 42;
        break;
    case 1:
        // Outer-only stripping can leave the inner VLAN in the bytes.
        m->ol_flags = RTE_MBUF_F_RX_QINQ | RTE_MBUF_F_RX_QINQ_STRIPPED;
        m->vlan_tci_outer = 43;
        m->vlan_tci = 42;
        break;
    case 2:
        m->ol_flags = RTE_MBUF_F_RX_LRO;
        m->tso_segsz = 32;
        break;
    default: assert(0);
    }
    assert(rte_ring_enqueue(rx, m) == 0);
}
void ntcp_test_corrupt(void) {
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    assert(rte_pktmbuf_append(m, 8));
    m->pkt_len = 7; // Valid allocation/chain, inconsistent packet metadata.
    assert(rte_ring_enqueue(rx, m) == 0);
}
void ntcp_test_corrupt_bounds(void) {
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    uint16_t over = (uint16_t)(m->buf_len - m->data_off + 1);
    m->data_len = over;
    m->pkt_len = over; // data_len == pkt_len, but data_off + data_len > buf_len.
    assert(rte_ring_enqueue(rx, m) == 0);
}
void ntcp_test_corrupt_next(void) {
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    struct rte_mbuf *extra = rte_pktmbuf_alloc(pool);
    assert(m && extra);
    assert(rte_pktmbuf_append(m, 64));
    assert(rte_pktmbuf_append(extra, 16));
    m->next = extra; // nb_segs stays 1, violating single-segment invariant.
    assert(rte_ring_enqueue(rx, m) == 0);
}
void ntcp_test_shared_ref(uint8_t fill, unsigned length) {
    assert(!shared_ref_mbuf);
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    void *bytes = rte_pktmbuf_append(m, (uint16_t)length);
    assert(bytes);
    memset(bytes, fill, length);
    rte_mbuf_refcnt_update(m, 1);
    assert(rte_mbuf_refcnt_read(m) == 2);
    shared_ref_mbuf = m;
    assert(rte_ring_enqueue(rx, m) == 0);
}
unsigned ntcp_test_release_shared_ref(void) {
    assert(shared_ref_mbuf);
    unsigned refcnt = rte_mbuf_refcnt_read(shared_ref_mbuf);
    rte_pktmbuf_free(shared_ref_mbuf);
    shared_ref_mbuf = NULL;
    return refcnt;
}
void ntcp_test_other_pool(uint8_t fill, unsigned length) {
    if (!other_pool) {
        other_pool = rte_pktmbuf_pool_create("ntcp_other_pool", 63, 0, 0, 256, SOCKET_ID_ANY);
        assert(other_pool);
    }
    struct rte_mbuf *m = rte_pktmbuf_alloc(other_pool);
    assert(m);
    void *bytes = rte_pktmbuf_append(m, (uint16_t)length);
    assert(bytes);
    memset(bytes, fill, length);
    assert(rte_ring_enqueue(rx, m) == 0);
}
unsigned ntcp_test_other_pool_available(void) {
    return other_pool ? rte_mempool_avail_count(other_pool) : 0;
}
void ntcp_test_hold(unsigned leave) {
    while (rte_mempool_avail_count(pool) > leave) {
        held[held_count] = rte_pktmbuf_alloc(pool);
        assert(held[held_count]);
        ++held_count;
    }
}
void ntcp_test_release(void) {
    while (held_count) rte_pktmbuf_free(held[--held_count]);
}
void ntcp_test_finish(void) {
    ntcp_test_release();
    if (shared_ref_mbuf) {
        rte_pktmbuf_free(shared_ref_mbuf);
        shared_ref_mbuf = NULL;
    }
    struct rte_mbuf *m;
    while (rte_ring_dequeue(tx, (void **)&m) == 0) rte_pktmbuf_free(m);
    while (rte_ring_dequeue(rx, (void **)&m) == 0) rte_pktmbuf_free(m);
    assert(rte_mempool_avail_count(pool) == 1023);
    assert(rte_eth_dev_stop(port) == 0);
    assert(rte_eth_dev_close(port) == 0);
    rte_ring_free(rx);
    rte_ring_free(tx);
    rte_mempool_free(pool);
    if (other_pool) {
        assert(rte_mempool_avail_count(other_pool) == 63);
        rte_mempool_free(other_pool);
        other_pool = NULL;
    }
    assert(rte_eal_cleanup() == 0);
}

// Deterministic mbuf encoding evidence only: the ring PMD never schedules.
void ntcp_test_register_tx_timestamp(void) {
    int offset;
    uint64_t flag;
    assert(rte_mbuf_dyn_tx_timestamp_register(&offset, &flag) == 0);
}
void ntcp_test_check_scheduled(uint64_t value, unsigned length) {
    int offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
    int bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_TX_TIMESTAMP_NAME, NULL);
    assert(offset >= 0 && bit >= 0);
    struct rte_mbuf *m;
    assert(rte_ring_dequeue(tx, (void **)&m) == 0);
    assert(m->ol_flags == (UINT64_C(1) << bit));
    assert(*RTE_MBUF_DYNFIELD(m, offset, rte_mbuf_timestamp_t *) == value);
    assert(m->pkt_len == length);
    for (struct rte_mbuf *s = m; s; s = s->next) {
        if (s != m) assert(s->ol_flags == 0);
        const unsigned char *bytes = rte_pktmbuf_mtod(s, const unsigned char *);
        for (unsigned i = 0; i < s->data_len; ++i) assert(bytes[i] == 7);
    }
    rte_pktmbuf_free(m);
}

// Read-only independent observation of the real borrowed ring port.
int ntcp_test_mtu(uint16_t port) {
    uint16_t mtu;
    int result = rte_eth_dev_get_mtu(port, &mtu);
    return result < 0 ? result : mtu;
}
int ntcp_test_emsgsize(void) { return EMSGSIZE; }

#include <rte_ip.h>
#include <rte_tcp.h>
extern int ntcp_dpdk_tso_gate(uint64_t, uint64_t, uint64_t, uint16_t, uint16_t, uint16_t, uint16_t *);
void ntcp_test_tso_gate(void) {
    const uint64_t req = RTE_ETH_TX_OFFLOAD_TCP_TSO | RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
        RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
    uint16_t limit = 0;
    assert(ntcp_dpdk_tso_gate(req, req, 0, 8, 4, 16, &limit) == 0 && limit == 1);
    uint64_t multi = req | RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
    assert(ntcp_dpdk_tso_gate(multi, 0, multi, 8, 4, 16, &limit) == 0 && limit == 4);
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t bit = UINT64_C(1) << i;
        if (!(req & bit)) continue;
        assert(ntcp_dpdk_tso_gate(req & ~bit, req, 0, 8, 4, 16, &limit) == -ENOTSUP);
        assert(ntcp_dpdk_tso_gate(req, req & ~bit, 0, 8, 4, 16, &limit) == -ENOTSUP);
    }
    assert(ntcp_dpdk_tso_gate(multi, multi, 0, 0, 4, 16, &limit) == -ENOTSUP);
    assert(ntcp_dpdk_tso_gate(multi, multi, 0, 8, 0, 16, &limit) == -ENOTSUP);
    assert(ntcp_dpdk_tso_gate(multi, multi, 0, 8, 4, 0, &limit) == -ENOTSUP);
}
static void check_tso(struct rte_mbuf *m, unsigned l3, unsigned l4, unsigned mss,
                      unsigned length) {
    assert(m->pkt_len == length && m->l2_len == 14 && m->l3_len == l3);
    assert(m->l4_len == l4 && m->tso_segsz == mss);
    uint64_t expected = RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_TCP_CKSUM |
        (l3 == 20 ? RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM : RTE_MBUF_F_TX_IPV6);
    assert(m->ol_flags == expected);
    struct rte_tcp_hdr *tcp = rte_pktmbuf_mtod_offset(m, struct rte_tcp_hdr *, 14 + l3);
    uint16_t seed;
    // Independently zero pseudo-header length (the SDK helper omits it for TSO).
    if (l3 == 20) {
        struct rte_ipv4_hdr ip = *rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr *, 14);
        assert(ip.hdr_checksum == 0);
        ip.total_length = rte_cpu_to_be_16(20);
        seed = rte_ipv4_phdr_cksum(&ip, 0);
    } else {
        struct rte_ipv6_hdr ip = *rte_pktmbuf_mtod_offset(m, struct rte_ipv6_hdr *, 14);
        ip.payload_len = 0;
        seed = rte_ipv6_phdr_cksum(&ip, 0);
    }
    assert(tcp->cksum == seed);
    unsigned bytes = 0, segments = 0;
    for (struct rte_mbuf *s = m; s; s = s->next) {
        if (s != m) assert(s->ol_flags == 0);
        bytes += s->data_len; segments++;
    }
    assert(bytes == length && segments == m->nb_segs);
}
void ntcp_test_check_tso(unsigned l3, unsigned l4, unsigned mss, unsigned length) {
    struct rte_mbuf *m;
    assert(rte_ring_dequeue(tx, (void **)&m) == 0);
    check_tso(m, l3, l4, mss, length);
    rte_pktmbuf_free(m);
}
// A TCP checksum offload request: its metadata, the checksum field holding
// the pseudo-header sum (rte_ipv4_phdr_cksum / rte_ipv6_phdr_cksum, what
// PMDs that need it prepare), and then the checksum the device writes,
// completed in `frame` (the copy of the mbuf's bytes) and checked.
static unsigned checksummed;
unsigned ntcp_test_checksummed(void) { return checksummed; }
static void complete_checksum(const struct rte_mbuf *m, uint8_t *frame) {
    unsigned l3 = m->l3_len;
    assert(m->l2_len == 14 && (l3 == 40 || (l3 >= 20 && l3 <= 60 && l3 % 4 == 0)));
    uint64_t family = l3 == 40 && frame[14] >> 4 == 6 ? RTE_MBUF_F_TX_IPV6 : RTE_MBUF_F_TX_IPV4;
    assert(m->ol_flags == (RTE_MBUF_F_TX_TCP_CKSUM | family));
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(frame + 14 + l3);
    unsigned l4;
    if (family == RTE_MBUF_F_TX_IPV4) {
        const struct rte_ipv4_hdr *ip = (const struct rte_ipv4_hdr *)(frame + 14);
        assert(tcp->cksum == rte_ipv4_phdr_cksum(ip, 0));
        l4 = rte_be_to_cpu_16(ip->total_length) - l3;
    } else {
        const struct rte_ipv6_hdr *ip = (const struct rte_ipv6_hdr *)(frame + 14);
        assert(tcp->cksum == rte_ipv6_phdr_cksum(ip, 0));
        l4 = rte_be_to_cpu_16(ip->payload_len);
    }
    tcp->cksum = (uint16_t)~rte_raw_cksum(tcp, l4);
    if (family == RTE_MBUF_F_TX_IPV4)
        assert(rte_ipv4_udptcp_cksum_verify((const struct rte_ipv4_hdr *)(frame + 14), tcp) == 0);
    else
        assert(rte_ipv6_udptcp_cksum_verify((const struct rte_ipv6_hdr *)(frame + 14), tcp) == 0);
    ++checksummed;
}

// One transmitted frame copied into `out`, its length, or 0 when the tx ring
// is empty; `*mss` is its TSO segment size, 0 for an ordinary frame. A TSO
// chain's offload metadata is checked as ntcp_test_check_tso checks it, and
// a checksum offload request's as complete_checksum does, which fills in
// the checksum.
unsigned ntcp_test_take(uint8_t *out, unsigned cap, unsigned *mss) {
    struct rte_mbuf *m;
    if (rte_ring_dequeue(tx, (void **)&m)) return 0;
    unsigned length = m->pkt_len;
    assert(length <= cap);
    const void *bytes = rte_pktmbuf_read(m, 0, length, out);
    if (bytes != out) memcpy(out, bytes, length);
    *mss = 0;
    if (m->ol_flags & RTE_MBUF_F_TX_TCP_SEG) {
        unsigned l3 = m->l3_len;
        check_tso(m, l3, (out[14 + l3 + 12] >> 4) * 4u, m->tso_segsz, length);
        *mss = m->tso_segsz;
    } else {
        if (m->ol_flags & RTE_MBUF_F_TX_TCP_CKSUM) complete_checksum(m, out);
        else assert(m->ol_flags == 0);
        for (struct rte_mbuf *s = m->next; s; s = s->next) assert(s->ol_flags == 0);
    }
    rte_pktmbuf_free(m);
    return length;
}
// `frame` on the rx ring, in a chain of pool mbufs: 0, or -1 without room.
int ntcp_test_inject(const uint8_t *frame, unsigned length) {
    struct rte_mbuf *head = NULL, *tail = NULL;
    for (unsigned offset = 0; offset < length;) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        if (!m) { rte_pktmbuf_free(head); return -1; }
        unsigned chunk = RTE_MIN(length - offset, (unsigned)rte_pktmbuf_tailroom(m));
        memcpy(rte_pktmbuf_append(m, (uint16_t)chunk), frame + offset, chunk);
        if (!head) head = m;
        else { tail->next = m; head->nb_segs++; head->pkt_len += chunk; }
        tail = m;
        offset += chunk;
    }
    if (rte_ring_enqueue(rx, head)) { rte_pktmbuf_free(head); return -1; }
    return 0;
}

// Inspect the original external payload addresses, then perform actual mbuf
// reclamation. This is ownership/pointer evidence, not physical NIC evidence.
void ntcp_test_check_shared(const void *first, unsigned first_len,
                            const void *second, unsigned second_len,
                            unsigned header_length, unsigned total_length) {
    struct rte_mbuf *m;
    assert(rte_ring_dequeue(tx, (void **)&m) == 0);
    assert(m->pkt_len == (total_length < 60 ? 60 : total_length));
    assert(m->data_len == header_length);
    struct rte_mbuf *s = m->next;
    assert(s && (s->ol_flags & RTE_MBUF_F_EXTERNAL));
    assert(rte_pktmbuf_mtod(s, const void *) == first && s->data_len == first_len);
    if (second_len) {
        s = s->next;
        assert(s && (s->ol_flags & RTE_MBUF_F_EXTERNAL));
        assert(rte_pktmbuf_mtod(s, const void *) == second && s->data_len == second_len);
    }
    s = s->next;
    if (total_length < 60) {
        assert(s && s->data_len == 60 - total_length);
        const uint8_t *pad = rte_pktmbuf_mtod(s, const uint8_t *);
        for (unsigned i = 0; i < s->data_len; ++i) assert(pad[i] == 0);
        s = s->next;
    }
    assert(!s);
    rte_pktmbuf_free(m);
}

// `length` octets of 0x5a on the rx ring in an mbuf of the fixture's pool
// attached to an external buffer (as mlx5 MPRQ attaches a stride of its
// multi-packet buffer), whose release ntcp_test_external_freed counts.
static uint8_t external[512];
static unsigned external_freed;
static void external_free(void *address, void *opaque) {
    (void)address;
    (void)opaque;
    ++external_freed;
}
unsigned ntcp_test_external_freed(void) { return external_freed; }
void ntcp_test_external(unsigned length) {
    static struct rte_mbuf_ext_shared_info shared;
    assert(length <= sizeof(external));
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert(m);
    memset(external, 0x5a, sizeof(external));
    shared.free_cb = external_free;
    shared.fcb_opaque = NULL;
    rte_mbuf_ext_refcnt_set(&shared, 1);
    rte_pktmbuf_attach_extbuf(m, external, rte_mem_virt2iova(external), sizeof(external),
                              &shared);
    m->data_off = 0;
    m->data_len = (uint16_t)length;
    m->pkt_len = length;
    assert(rte_ring_enqueue(rx, m) == 0);
}
// What an mbuf of the fixture's pool keeps from it: its mempool header,
// element and trailer.
unsigned ntcp_test_element(void) {
    return pool->header_size + pool->elt_size + pool->trailer_size;
}

// Stage 3b test helpers: inspect dequeued TX mbufs without freeing them
// immediately so callers can drop TxChunk / DpdkChunkSource while the NIC's
// mbuf still holds its extbuf refcount, verify bytes remain intact, then free.
struct ntcp_test_tx_seg {
    const void *data;
    uint16_t len;
    uint8_t external;
};

struct ntcp_test_tx_info {
    uint32_t pkt_len;
    uint16_t nb_segs;
    uint16_t l2_len;
    uint16_t l3_len;
    uint16_t l4_len;
    uint16_t tso_segsz;
    uint64_t ol_flags;
    uint64_t timestamp;
    int has_timestamp;
};

void *ntcp_test_tx_dequeue(struct ntcp_test_tx_info *info,
                           struct ntcp_test_tx_seg *segs,
                           unsigned seg_cap) {
    struct rte_mbuf *m;
    if (rte_ring_dequeue(tx, (void **)&m) != 0) return NULL;
    memset(info, 0, sizeof(*info));
    info->pkt_len = m->pkt_len;
    info->nb_segs = m->nb_segs;
    info->l2_len = m->l2_len;
    info->l3_len = m->l3_len;
    info->l4_len = m->l4_len;
    info->tso_segsz = m->tso_segsz;
    info->ol_flags = m->ol_flags;
    int ts_off = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
    int ts_bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_TX_TIMESTAMP_NAME, NULL);
    if (ts_off >= 0 && ts_bit >= 0 && (m->ol_flags & (UINT64_C(1) << ts_bit))) {
        info->has_timestamp = 1;
        info->timestamp = *RTE_MBUF_DYNFIELD(m, ts_off, rte_mbuf_timestamp_t *);
    }
    unsigned idx = 0;
    for (struct rte_mbuf *s = m; s; s = s->next) {
        if (idx < seg_cap) {
            segs[idx].data = rte_pktmbuf_mtod(s, const void *);
            segs[idx].len = s->data_len;
            segs[idx].external = (s->ol_flags & RTE_MBUF_F_EXTERNAL) ? 1 : 0;
        }
        ++idx;
    }
    assert(idx == m->nb_segs);
    return m;
}

unsigned ntcp_test_tx_read(const void *mbuf, uint8_t *out, unsigned cap) {
    const struct rte_mbuf *m = mbuf;
    assert(m->pkt_len <= cap);
    const void *bytes = rte_pktmbuf_read(m, 0, m->pkt_len, out);
    if (bytes != out) memcpy(out, bytes, m->pkt_len);
    return m->pkt_len;
}

void ntcp_test_tx_verify_tso(void *mbuf, unsigned l3, unsigned l4, unsigned mss,
                             unsigned length) {
    struct rte_mbuf *m = mbuf;
    assert(m->pkt_len == length && m->l2_len == 14 && m->l3_len == l3);
    assert(m->l4_len == l4 && m->tso_segsz == mss);
    uint64_t expected = RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_TCP_CKSUM |
        (l3 == 20 ? RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM : RTE_MBUF_F_TX_IPV6);
    assert(m->ol_flags == expected);
    struct rte_tcp_hdr *tcp = rte_pktmbuf_mtod_offset(m, struct rte_tcp_hdr *, 14 + l3);
    uint16_t seed;
    if (l3 == 20) {
        struct rte_ipv4_hdr ip = *rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr *, 14);
        assert(ip.hdr_checksum == 0);
        ip.total_length = rte_cpu_to_be_16(20);
        seed = rte_ipv4_phdr_cksum(&ip, 0);
    } else {
        struct rte_ipv6_hdr ip = *rte_pktmbuf_mtod_offset(m, struct rte_ipv6_hdr *, 14);
        ip.payload_len = 0;
        seed = rte_ipv6_phdr_cksum(&ip, 0);
    }
    assert(tcp->cksum == seed);
    unsigned bytes = 0, segments = 0;
    for (struct rte_mbuf *s = m; s; s = s->next) {
        if (s != m) assert((s->ol_flags & ~RTE_MBUF_F_EXTERNAL) == 0);
        bytes += s->data_len;
        segments++;
    }
    assert(bytes == length && segments == m->nb_segs);
}

void ntcp_test_tx_verify_checksum(const void *mbuf, uint8_t *out, unsigned cap) {
    const struct rte_mbuf *m = mbuf;
    assert(m->pkt_len <= cap);
    const void *bytes = rte_pktmbuf_read(m, 0, m->pkt_len, out);
    if (bytes != out) memcpy(out, bytes, m->pkt_len);
    complete_checksum(m, out);
}

void ntcp_test_tx_free(void *mbuf) {
    rte_pktmbuf_free((struct rte_mbuf *)mbuf);
}

int ntcp_test_inject_lro_rss(const uint8_t *frame, unsigned length, uint16_t lro_mss,
                             uint32_t rss_hash, int rss_valid, int l4_good) {
    struct rte_mbuf *head = rte_pktmbuf_alloc(pool);
    if (!head) return -1;
    size_t offset = 0;
    struct rte_mbuf *tail = head;
    while (offset < length) {
        struct rte_mbuf *m = offset == 0 ? head : rte_pktmbuf_alloc(pool);
        if (!m) {
            rte_pktmbuf_free(head);
            return -2;
        }
        size_t room = rte_pktmbuf_tailroom(m);
        size_t chunk = length - offset < room ? length - offset : room;
        memcpy(rte_pktmbuf_mtod(m, void *), frame + offset, chunk);
        m->data_len = (uint16_t)chunk;
        m->pkt_len = (uint32_t)chunk;
        if (m != head) {
            tail->next = m;
            head->nb_segs++;
            head->pkt_len += (uint32_t)chunk;
            tail = m;
        }
        offset += chunk;
    }
    if (lro_mss) {
        head->ol_flags |= RTE_MBUF_F_RX_LRO;
        head->tso_segsz = lro_mss;
    }
    if (rss_valid) {
        head->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
        head->hash.rss = rss_hash;
    }
    if (l4_good) {
        head->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_GOOD;
    }
    if (rte_ring_enqueue(rx, head) != 0) {
        rte_pktmbuf_free(head);
        return -3;
    }
    return 0;
}
