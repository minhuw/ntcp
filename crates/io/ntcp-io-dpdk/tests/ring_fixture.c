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
#include "../src/shim.h"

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
static struct rte_mbuf *copy_of(const uint8_t *frame, unsigned length) {
    struct rte_mbuf *head = NULL, *tail = NULL;
    for (unsigned offset = 0; offset < length;) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        if (!m) { rte_pktmbuf_free(head); return NULL; }
        unsigned chunk = RTE_MIN(length - offset, (unsigned)rte_pktmbuf_tailroom(m));
        memcpy(rte_pktmbuf_append(m, (uint16_t)chunk), frame + offset, chunk);
        if (!head) head = m;
        else { tail->next = m; head->nb_segs++; head->pkt_len += chunk; }
        tail = m;
        offset += chunk;
    }
    return head;
}
int ntcp_test_inject(const uint8_t *frame, unsigned length) {
    struct rte_mbuf *m = copy_of(frame, length);
    if (!m) return -1;
    if (rte_ring_enqueue(rx, m)) { rte_pktmbuf_free(m); return -1; }
    return 0;
}
// The same with a receive timestamp. Without `valid` the field has the value and the flag is off.
void ntcp_test_inject_stamped(const uint8_t *frame, unsigned length, uint64_t value, int valid) {
    int offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
    int bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, NULL);
    assert(offset >= 0 && bit >= 0);
    struct rte_mbuf *m = copy_of(frame, length);
    assert(m);
    *RTE_MBUF_DYNFIELD(m, offset, rte_mbuf_timestamp_t *) = value;
    if (valid) m->ol_flags |= UINT64_C(1) << bit;
    assert(rte_ring_enqueue(rx, m) == 0);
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

// Exhaustive direct verification of ntcp_dpdk_fill_fast_path_slots across
// count=0..=64, all (l3_checksum, l4_checksum) modes, poison-filled slots,
// trailing guard slot, and mixed valid/invalid/multi-seg/csum/RSS/FDIR mbufs.
void ntcp_test_fill_fast_path_slots_matrix(void) {
    if (!other_pool) {
        other_pool = rte_pktmbuf_pool_create("ntcp_other_pool", 63, 0, 0, 256, SOCKET_ID_ANY);
        assert(other_pool);
    }
    const unsigned avail0 = rte_mempool_avail_count(pool);
    const unsigned other_avail0 = rte_mempool_avail_count(other_pool);

    static const uint64_t ip_flags[4] = {
        RTE_MBUF_F_RX_IP_CKSUM_UNKNOWN,
        RTE_MBUF_F_RX_IP_CKSUM_BAD,
        RTE_MBUF_F_RX_IP_CKSUM_GOOD,
        RTE_MBUF_F_RX_IP_CKSUM_NONE,
    };
    static const uint64_t l4_flags[4] = {
        RTE_MBUF_F_RX_L4_CKSUM_UNKNOWN,
        RTE_MBUF_F_RX_L4_CKSUM_BAD,
        RTE_MBUF_F_RX_L4_CKSUM_GOOD,
        RTE_MBUF_F_RX_L4_CKSUM_NONE,
    };
    static uint8_t ext_buf[128];
    static struct rte_mbuf_ext_shared_info ext_shinfo[64];

    for (int l3_en = 0; l3_en <= 1; ++l3_en) {
        for (int l4_en = 0; l4_en <= 1; ++l4_en) {
            for (uint16_t count = 0; count <= 64; ++count) {
                struct rte_mbuf *pkts[64] = {0};
                struct rte_mbuf *extra_free[64] = {0};
                unsigned extra_n = 0;
                uint8_t expect_valid[64] = {0};
                const uint8_t *expect_data[64] = {0};
                uint16_t expect_len[64] = {0};
                uint8_t expect_l3[64] = {0};
                uint8_t expect_l4[64] = {0};
                uint32_t expect_rss[64] = {0};
                uint32_t expect_fdir[64] = {0};
                // Track mbufs whose refcnt/fields were mutated so cleanup restores them safely.
                struct rte_mbuf *shared_refs[64] = {0};
                unsigned shared_n = 0;
                struct rte_mbuf *indirect_mbufs[64] = {0};
                unsigned indirect_n = 0;

                for (uint16_t i = 0; i < count; ++i) {
                    // Mix valid (~60%) and every invalid class (~40%), rotating with count.
                    unsigned kind = (i + count) % 27;
                    if (kind < 16) {
                        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
                        assert(m);
                        uint16_t len;
                        if (kind == 0) {
                            len = 0; // Valid zero-length mbuf.
                        } else if (kind == 1) {
                            len = (uint16_t)(m->buf_len - m->data_off); // Exact buf_len boundary.
                        } else {
                            len = (uint16_t)(16 + (i % 96));
                        }
                        if (len) {
                            assert(rte_pktmbuf_append(m, len));
                        }
                        unsigned ip_idx = kind & 3;
                        unsigned l4_idx = (kind >> 2) & 3;
                        int has_rss = (i % 2) == 0;
                        int has_fdir = (i % 3) == 0;
                        uint64_t ol = ip_flags[ip_idx] | l4_flags[l4_idx];
                        // Always write non-zero hash fields to verify masking when flags absent.
                        uint32_t rss_val = 0x10203000u + (uint32_t)i * 17u + (uint32_t)count;
                        uint32_t fdir_val = 0x00abc000u + (uint32_t)i * 31u + (uint32_t)count;
                        m->hash.rss = rss_val;
                        m->hash.fdir.hi = fdir_val;
                        if (has_rss) ol |= RTE_MBUF_F_RX_RSS_HASH;
                        if (has_fdir) ol |= RTE_MBUF_F_RX_FDIR_ID;
                        m->ol_flags = ol;

                        pkts[i] = m;
                        expect_valid[i] = 1;
                        expect_data[i] = rte_pktmbuf_mtod(m, const uint8_t *);
                        expect_len[i] = len;
                        expect_l3[i] = (l3_en && ip_idx == 2) ? 1 : 0;
                        expect_l4[i] = (l4_en && l4_idx == 2) ? 1 : 0;
                        expect_rss[i] = has_rss ? rss_val : 0;
                        expect_fdir[i] = has_fdir ? fdir_val : 0;
                    } else {
                        unsigned bad_kind = kind - 16; // 0..10 (11 invalid classes)
                        struct rte_mbuf *m = NULL;
                        switch (bad_kind) {
                        case 0: { // Multi-segment (nb_segs == 2)
                            m = rte_pktmbuf_alloc(pool);
                            struct rte_mbuf *m2 = rte_pktmbuf_alloc(pool);
                            assert(m && m2);
                            assert(rte_pktmbuf_append(m, 64));
                            assert(rte_pktmbuf_append(m2, 32));
                            m->next = m2;
                            m->nb_segs = 2;
                            m->pkt_len = 96;
                            break;
                        }
                        case 1: { // External buffer (RTE_MBUF_F_EXTERNAL)
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            ext_shinfo[i].free_cb = external_free;
                            ext_shinfo[i].fcb_opaque = NULL;
                            rte_mbuf_ext_refcnt_set(&ext_shinfo[i], 1);
                            rte_pktmbuf_attach_extbuf(m, ext_buf, rte_mem_virt2iova(ext_buf),
                                                      sizeof(ext_buf), &ext_shinfo[i]);
                            m->data_off = 0;
                            m->data_len = 64;
                            m->pkt_len = 64;
                            break;
                        }
                        case 2: { // Indirect / cloned (RTE_MBUF_F_INDIRECT)
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            m->ol_flags |= RTE_MBUF_F_INDIRECT;
                            indirect_mbufs[indirect_n++] = m;
                            break;
                        }
                        case 3: { // Wrong mempool
                            m = rte_pktmbuf_alloc(other_pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            break;
                        }
                        case 4: { // Shared refcnt == 2
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            rte_mbuf_refcnt_update(m, 1);
                            shared_refs[shared_n++] = m;
                            break;
                        }
                        case 5: { // VLAN stripped
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            m->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;
                            break;
                        }
                        case 6: { // QinQ stripped
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            m->ol_flags |= RTE_MBUF_F_RX_QINQ | RTE_MBUF_F_RX_QINQ_STRIPPED;
                            break;
                        }
                        case 7: { // RX LRO
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            m->ol_flags |= RTE_MBUF_F_RX_LRO;
                            m->tso_segsz = 32;
                            break;
                        }
                        case 8: { // pkt_len != data_len (including > 65535)
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            assert(rte_pktmbuf_append(m, 64));
                            m->pkt_len = (i & 1) ? 70000u : 63u;
                            break;
                        }
                        case 9: { // Corrupt next != NULL with nb_segs == 1
                            m = rte_pktmbuf_alloc(pool);
                            struct rte_mbuf *extra = rte_pktmbuf_alloc(pool);
                            assert(m && extra);
                            assert(rte_pktmbuf_append(m, 64));
                            m->next = extra;
                            extra_free[extra_n++] = extra;
                            break;
                        }
                        case 10: { // Corrupt data_off + data_len > buf_len
                            m = rte_pktmbuf_alloc(pool);
                            assert(m);
                            uint16_t over = (uint16_t)(m->buf_len - m->data_off + 1);
                            m->data_len = over;
                            m->pkt_len = over;
                            break;
                        }
                        default:
                            assert(0);
                        }
                        // Also set GOOD csum + RSS + FDIR flags on invalid mbufs to verify
                        // they still zero out completely!
                        m->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_L4_CKSUM_GOOD |
                                       RTE_MBUF_F_RX_RSS_HASH | RTE_MBUF_F_RX_FDIR_ID;
                        m->hash.rss = 0xdeadbeefu;
                        m->hash.fdir.hi = 0x00123456u;
                        pkts[i] = m;
                        expect_valid[i] = 0;
                    }
                }

                struct ntcp_rx_burst_slot slots[65];
                memset(slots, 0xaa, sizeof(slots));
                struct ntcp_rx_burst_slot guard;
                memset(&guard, 0xaa, sizeof(guard));

                ntcp_dpdk_fill_fast_path_slots(pkts, count, pool, l3_en, l4_en, slots);

                for (uint16_t i = 0; i < count; ++i) {
                    assert(slots[i].slot_token == i);
                    if (expect_valid[i]) {
                        assert(slots[i].data == expect_data[i]);
                        assert(slots[i].len == expect_len[i]);
                        assert(slots[i].l3_good == expect_l3[i]);
                        assert(slots[i].l4_good == expect_l4[i]);
                        assert(slots[i].rss_hash == expect_rss[i]);
                        assert(slots[i].fdir_mark == expect_fdir[i]);
                    } else {
                        assert(slots[i].data == NULL);
                        assert(slots[i].len == 0);
                        assert(slots[i].l3_good == 0);
                        assert(slots[i].l4_good == 0);
                        assert(slots[i].rss_hash == 0);
                        assert(slots[i].fdir_mark == 0);
                    }
                }
                // Guard slot right past `count` must remain completely untouched.
                assert(memcmp(&slots[count], &guard, sizeof(guard)) == 0);

                // Clean up every mbuf without leaks.
                for (unsigned k = 0; k < indirect_n; ++k) {
                    indirect_mbufs[k]->ol_flags &= ~RTE_MBUF_F_INDIRECT;
                }
                for (unsigned k = 0; k < shared_n; ++k) {
                    rte_pktmbuf_free(shared_refs[k]);
                }
                for (uint16_t i = 0; i < count; ++i) {
                    if (pkts[i]->nb_segs == 1 && pkts[i]->next != NULL) {
                        pkts[i]->next = NULL; // Freed separately via extra_free.
                    }
                    rte_pktmbuf_free(pkts[i]);
                }
                for (unsigned k = 0; k < extra_n; ++k) {
                    rte_pktmbuf_free(extra_free[k]);
                }
            }
        }
    }

    assert(rte_mempool_avail_count(pool) == avail0);
    assert(rte_mempool_avail_count(other_pool) == other_avail0);
}

// Spy hook on rte_eth_fp_ops[port].tx_pkt_prepare to verify batched
// rte_eth_tx_prepare call counts, zero double-prepares, and rejection cleanup.
static eth_tx_prep_t saved_tx_prepare;
static uint32_t spy_prepare_calls;
static uint32_t spy_prepare_pkts;
static uint32_t spy_prepare_max_burst;
static int spy_reject_first_byte = -1;
static struct rte_mbuf *spy_seen_mbufs[128];
static uint32_t spy_seen_count;
static uint32_t spy_double_prepares;

static uint16_t test_tx_prepare_spy(void *txq, struct rte_mbuf **tx_pkts, uint16_t nb_pkts) {
    (void)txq;
    spy_prepare_calls++;
    if (nb_pkts > spy_prepare_max_burst) {
        spy_prepare_max_burst = nb_pkts;
    }
    for (uint16_t i = 0; i < nb_pkts; ++i) {
        struct rte_mbuf *m = tx_pkts[i];
        if (spy_reject_first_byte >= 0 && m->data_len > 0) {
            const uint8_t *b = rte_pktmbuf_mtod(m, const uint8_t *);
            if (b[0] == (uint8_t)spy_reject_first_byte) {
                rte_errno = EINVAL;
                return i;
            }
        }
        for (uint32_t s = 0; s < spy_seen_count; ++s) {
            if (spy_seen_mbufs[s] == m) {
                spy_double_prepares++;
            }
        }
        if (spy_seen_count < RTE_DIM(spy_seen_mbufs)) {
            spy_seen_mbufs[spy_seen_count++] = m;
        }
        spy_prepare_pkts++;
    }
    return nb_pkts;
}

void ntcp_test_tx_prepare_spy_install(uint16_t port_id) {
    assert(saved_tx_prepare == NULL);
    saved_tx_prepare = rte_eth_fp_ops[port_id].tx_pkt_prepare;
    spy_prepare_calls = 0;
    spy_prepare_pkts = 0;
    spy_prepare_max_burst = 0;
    spy_reject_first_byte = -1;
    spy_seen_count = 0;
    spy_double_prepares = 0;
    rte_eth_fp_ops[port_id].tx_pkt_prepare = test_tx_prepare_spy;
}

void ntcp_test_tx_prepare_spy_reset(void) {
    spy_prepare_calls = 0;
    spy_prepare_pkts = 0;
    spy_prepare_max_burst = 0;
    spy_reject_first_byte = -1;
    spy_seen_count = 0;
    spy_double_prepares = 0;
}

void ntcp_test_tx_prepare_spy_set_reject_byte(int byte_val) {
    spy_reject_first_byte = byte_val;
}

void ntcp_test_tx_prepare_spy_stats(uint32_t *calls, uint32_t *pkts,
                                    uint32_t *max_burst, uint32_t *double_prepares) {
    *calls = spy_prepare_calls;
    *pkts = spy_prepare_pkts;
    *max_burst = spy_prepare_max_burst;
    *double_prepares = spy_double_prepares;
}

void ntcp_test_tx_prepare_spy_remove(uint16_t port_id) {
    assert(saved_tx_prepare != NULL);
    rte_eth_fp_ops[port_id].tx_pkt_prepare = saved_tx_prepare;
    saved_tx_prepare = NULL;
}

// Counts the calls of the driver's tx_pkt_burst that took at least one packet.
static eth_tx_burst_t saved_tx_burst;
static unsigned spy_bursts_taken;

#ifdef NTCP_TX_ACCEPTANCE
// Substitute only the ring PMD callback. The real prepare, burst, counters and
// compaction run in the shim. Invalidate accepted pointers before returning.
static uint16_t take_limit;
static uint8_t expected_marker;
static uint64_t release_tsc;
static uint16_t release_prefix(void *txq, struct rte_mbuf **packets, uint16_t count) {
    (void)txq;
    uint16_t sent = RTE_MIN(count, take_limit);
    for (uint16_t i = 0; i < sent; ++i) {
        struct rte_mbuf *m = packets[i];
        uint8_t marker = *rte_pktmbuf_mtod(m, const uint8_t *);
        assert(marker == expected_marker);
        expected_marker++;
        rte_pktmbuf_free(m);
        packets[i] = NULL;
    }
    // Last observation on the pinned EAL owner before returning the prefix.
    // A timestamp taken before rte_eth_tx_burst cannot reach this lower bound.
    if (sent) {
        uint32_t lo, hi;
        __asm__ volatile("lfence; rdtsc; lfence" : "=a" (lo), "=d" (hi) : : "memory");
        release_tsc = ((uint64_t)hi << 32) | lo;
    }
    return sent;
}
void ntcp_test_tx_release_install(uint16_t port_id) {
    assert(!saved_tx_burst && port_id == port);
    saved_tx_burst = rte_eth_fp_ops[port_id].tx_pkt_burst;
    take_limit = 0;
    expected_marker = 0xa1;
    release_tsc = 0;
    rte_eth_fp_ops[port_id].tx_pkt_burst = release_prefix;
}
void ntcp_test_tx_release_limit(uint16_t limit) { take_limit = limit; }
uint64_t ntcp_test_tx_release_tsc(void) { return release_tsc; }
#endif

static uint16_t test_tx_burst_spy(void *txq, struct rte_mbuf **packets, uint16_t count) {
    uint16_t taken = saved_tx_burst(txq, packets, count);
    spy_bursts_taken += taken != 0;
    return taken;
}
void ntcp_test_tx_burst_spy_install(uint16_t port_id) {
    assert(saved_tx_burst == NULL);
    saved_tx_burst = rte_eth_fp_ops[port_id].tx_pkt_burst;
    spy_bursts_taken = 0;
    rte_eth_fp_ops[port_id].tx_pkt_burst = test_tx_burst_spy;
}
unsigned ntcp_test_tx_burst_spy_taken(void) { return spy_bursts_taken; }
void ntcp_test_tx_burst_spy_remove(uint16_t port_id) {
    assert(saved_tx_burst != NULL);
    rte_eth_fp_ops[port_id].tx_pkt_burst = saved_tx_burst;
    saved_tx_burst = NULL;
}

int ntcp_test_inject_indirect(const uint8_t *frame, unsigned length,
                              uint32_t rss_hash, int rss_valid) {
    struct rte_mbuf *direct = rte_pktmbuf_alloc(pool);
    struct rte_mbuf *ind = rte_pktmbuf_alloc(pool);
    if (!direct || !ind) {
        rte_pktmbuf_free(direct);
        rte_pktmbuf_free(ind);
        return -1;
    }
    if (length > rte_pktmbuf_tailroom(direct)) {
        rte_pktmbuf_free(ind);
        rte_pktmbuf_free(direct);
        return -2;
    }
    memcpy(rte_pktmbuf_mtod(direct, void *), frame, length);
    direct->data_len = (uint16_t)length;
    direct->pkt_len = length;
    rte_pktmbuf_attach(ind, direct);
    rte_pktmbuf_free(direct);
    if (rss_valid) {
        ind->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
        ind->hash.rss = rss_hash;
    }
    if (rte_ring_enqueue(rx, ind) != 0) {
        rte_pktmbuf_free(ind);
        return -3;
    }
    return 0;
}

int ntcp_test_inject_ol_flags(const uint8_t *frame, unsigned length,
                              uint64_t ol_flags, uint16_t tso_segsz) {
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    if (!m) return -1;
    if (length > rte_pktmbuf_tailroom(m)) {
        rte_pktmbuf_free(m);
        return -2;
    }
    memcpy(rte_pktmbuf_mtod(m, void *), frame, length);
    m->data_len = (uint16_t)length;
    m->pkt_len = length;
    m->ol_flags |= ol_flags;
    m->tso_segsz = tso_segsz;
    if (rte_ring_enqueue(rx, m) != 0) {
        rte_pktmbuf_free(m);
        return -3;
    }
    return 0;
}
