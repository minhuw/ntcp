#ifndef NTCP_DPDK_SHIM_H
#define NTCP_DPDK_SHIM_H
#include <stddef.h>
#include <stdint.h>
#define NTCP_DPDK_MAX_PACKET_LEN 65535u
// The transmit calls return 1 when the packet was staged for the PMD, 0
// when the stage was full and the PMD took none of it (or, shared, a heap
// allocation failed), NTCP_DPDK_NOMBUF when the pool had no mbuf for it,
// and a negative errno when the packet was refused. Nothing is kept on 0
// or NTCP_DPDK_NOMBUF: the caller may retry.
#define NTCP_DPDK_NOMBUF 2
// Prepared mbufs of one TX queue, oldest first, that go to the PMD in one
// rte_eth_tx_burst when the stage fills or at ntcp_dpdk_tx_flush: one
// doorbell for a burst, as Linux's xmit_more. What the PMD does not take
// stays staged, in order, for the next flush.
#define NTCP_TX_STAGE 32
#define NTCP_TX_ALLOC_CACHE 32
// Rust's TxQueueStats. Only the thread owning this queue updates it.
struct ntcp_tx_queue_stats {
    uint64_t bursts, packets, nonempty_flushes, empty_flushes;
    uint64_t partial_bursts, unaccepted_packets, cleanup_polls, descriptor_status_polls;
    uint64_t accepted_per_burst[NTCP_TX_STAGE + 1];
};
struct ntcp_tx_stage {
    uint16_t count;
    uint16_t alloc_count;
    void *mbufs[NTCP_TX_STAGE];
    void *alloc_cache[NTCP_TX_ALLOC_CACHE];
    struct ntcp_tx_queue_stats stats;
};
uint16_t ntcp_dpdk_tx_flush(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage);
void ntcp_dpdk_tx_stage_free(struct ntcp_tx_stage *stage);
// ntcp_dpdk_receive_meta: the mbuf is to be copied, not held.
#define NTCP_DPDK_COPY 2
int ntcp_dpdk_get_mtu(uint16_t port, uint16_t *mtu);
int ntcp_dpdk_valid_port(uint16_t port);
int ntcp_dpdk_tx_timestamp_lookup(int *offset, uint64_t *flag);
int ntcp_dpdk_tx_scheduling_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_rx_timestamp_lookup(int *offset, uint64_t *flag);
int ntcp_dpdk_rx_timestamp_status(uint16_t port, uint16_t queue,
                                   int *supported, int *enabled);
struct rte_mbuf;
struct ntcp_rx_view {
    void *data;
    uint16_t length;
    uint16_t tcp_segment_size;
    uint8_t l3_status;
    uint8_t l4_status;
    uint8_t rss_valid;
    uint8_t pad_;
    uint32_t rss_hash;
    uint32_t fdir_mark;
};
struct ntcp_rx_burst_slot {
    const uint8_t *data;
    uint16_t len;
    uint8_t l3_good;
    uint8_t l4_good;
    uint32_t slot_token;
    uint32_t rss_hash;
    uint32_t fdir_mark;
};
uint16_t ntcp_dpdk_receive_burst(uint16_t port, uint16_t queue,
                                 struct rte_mbuf **packets, uint16_t count,
                                 const void *pool, int l4_checksum, int rx_lro,
#ifdef NTCP_RX_POLL_WINDOW
                                 uint64_t *poll_start_ns,
#endif
                                 struct ntcp_rx_view *views);
void ntcp_dpdk_fill_fast_path_slots(struct rte_mbuf *const *packets, uint16_t count,
                              const void *pool, int l3_checksum, int l4_checksum,
                              struct ntcp_rx_burst_slot *slots);
uint16_t ntcp_dpdk_receive_fast_path_burst(uint16_t port, uint16_t queue,
                                     struct rte_mbuf **packets, uint16_t count,
                                     const void *pool, int l3_checksum, int l4_checksum,
#ifdef NTCP_RX_POLL_WINDOW
                                     uint64_t *poll_start_ns,
#endif
                                     struct ntcp_rx_burst_slot *slots);
void ntcp_dpdk_release_fast_path_burst(struct rte_mbuf **packets, uint16_t count);
void ntcp_dpdk_packet_free(void *packet);
void ntcp_dpdk_frame_free(void *packet);
int ntcp_dpdk_rx_checksum_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_rx_ipv4_checksum_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_rx_lro_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_tx_ipv4_checksum_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_fast_free_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_receive(void *packet, uint8_t *out,
                      size_t capacity, size_t *length, int timestamp_offset,
                      uint64_t timestamp_flag, uint64_t *timestamp, int *timestamp_valid,
                      int l4_checksum, int rx_lro, int *l4_status,
                      uint16_t *tcp_segment_size, uint32_t *rss_hash, uint8_t *rss_valid);
struct ntcp_rx_meta {
    void *data;
    uint64_t timestamp;
    int timestamp_valid, l4_status;
    uint32_t rss_hash;
    uint16_t length;
    uint16_t tcp_segment_size;
    uint8_t rss_valid;
};
int ntcp_dpdk_receive_meta(void *packet, const void *pool, int timestamp_offset,
                           uint64_t timestamp_flag, int l4_checksum, int rx_lro,
                           struct ntcp_rx_meta *out);
int ntcp_dpdk_promote_fast_path_slot(void *packet, const void *pool, int l4_checksum, int rx_lro,
                               struct ntcp_rx_meta *out);
int ntcp_dpdk_transmit_fast_path_copy_staged(uint16_t port, uint16_t queue,
                                       struct ntcp_tx_stage *stage, void *pool,
                                       const uint8_t *header, size_t header_length,
                                       const uint8_t *payload, size_t payload_length,
                                       uint8_t ipv4_csum, uint8_t tcp_csum,
                                       uint8_t fast_free_tx);
uint16_t ntcp_dpdk_flush_fast_path_staged(uint16_t port, uint16_t queue,
                                    struct ntcp_tx_stage *stage);
void ntcp_dpdk_pool_geometry(const void *pool, uint32_t *element, uint32_t *cache,
                             uint32_t *size);
uint16_t ntcp_dpdk_pool_room(const void *pool);
int ntcp_dpdk_tx_checksum_check(uint16_t port, uint16_t queue);
int ntcp_dpdk_transmit(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage, void *pool,
                       const uint8_t *packet, size_t length, int timestamp_offset,
                       uint64_t timestamp_flag, uint64_t timestamp, uint16_t l3);
struct ntcp_tso_config { uint16_t mtu, room, max_descriptors; };
int ntcp_dpdk_tso_check(uint16_t port, uint16_t queue, void *pool, struct ntcp_tso_config *config);
int ntcp_dpdk_tso_transmit(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage, void *pool,
    const uint8_t *packet, size_t length, uint16_t l3, uint16_t mss,
    const struct ntcp_tso_config *config);

struct ntcp_shared_segment {
    const void *address;
    uint64_t iova;
    uint16_t length;
    void *lease;
};
typedef void (*ntcp_release_fn)(void *);
void *ntcp_dpdk_payload_alloc(size_t length, uint64_t *iova);
void ntcp_dpdk_payload_free(void *address);
int ntcp_dpdk_reclaim(uint16_t port, uint16_t queue, uint32_t budget);
int ntcp_dpdk_reclaim_later_burst(uint16_t port, uint16_t queue);
// A TX queue's count of external buffers out (shim.c struct ntcp_tx_out).
void *ntcp_dpdk_tx_out_new(void);
void ntcp_dpdk_tx_out_leave(void *out);
int ntcp_dpdk_shared_check(uint16_t port, uint16_t queue, void *pool, int later_burst,
                           uint16_t *limit, int *stage);
// Takes every lease, including on rejection or allocation failure.
int ntcp_dpdk_shared_transmit(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
    void *pool,
    const uint8_t *header, uint16_t header_length,
    const struct ntcp_shared_segment *segments, uint16_t count,
    ntcp_release_fn release, void *out);

typedef void (*ntcp_chunk_free_fn)(void *chunk, void *recycler);
void *ntcp_dpdk_chunk_alloc(size_t capacity, void *recycler,
                            ntcp_chunk_free_fn recycle_cb, uint8_t **data_out);
void ntcp_dpdk_chunk_reset(void *chunk, void *recycler, uint8_t **data_out);
void ntcp_dpdk_chunk_release(void *chunk);
void ntcp_dpdk_chunk_free(void *chunk);
uint16_t ntcp_dpdk_chunk_refcnt(const void *chunk);

struct ntcp_tx_offload {
    int timestamp_offset;
    uint64_t timestamp_flag;
    uint64_t timestamp;
    uint16_t l3;
    uint16_t l4;
    uint16_t mss;
    uint8_t ipv4_csum;
    uint8_t tcp_csum;
};

enum {
    NTCP_EXT_CHUNK = 0,
    NTCP_EXT_SHARED = 1,
};

struct ntcp_ext_part {
    uint8_t kind;
    uint16_t length;
    uint32_t offset;
    void *handle;
    const void *address;
    uint64_t iova;
};

struct ntcp_copy_part {
    const uint8_t *ptr;
    size_t length;
};

// Takes every NTCP_EXT_SHARED lease, including on rejection or allocation
// failure. NTCP_EXT_CHUNK entries bump the chunk's embedded extbuf refcnt
// without per-packet heap allocation.
int ntcp_dpdk_packet_transmit_ext(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
    void *pool,
    const uint8_t *header, uint16_t header_length,
    const struct ntcp_ext_part *parts, uint16_t count,
    ntcp_release_fn shared_release,
    const struct ntcp_tx_offload *offload, void *out);

int ntcp_dpdk_packet_transmit_copy(uint16_t port, uint16_t queue, struct ntcp_tx_stage *stage,
    void *pool,
    const uint8_t *header, size_t header_length,
    const struct ntcp_copy_part *parts, size_t count,
    const struct ntcp_tx_offload *offload,
    uint16_t max_descriptors);

// Host setup: owns EAL, ports, pools and flows (see host.rs for ordering).
int ntcp_dpdk_eal_init(int argc, char **argv);
unsigned ntcp_dpdk_main_lcore(void);
unsigned ntcp_dpdk_lcore_id(void);
int ntcp_dpdk_thread_register(void);
void ntcp_dpdk_thread_unregister(void);
int ntcp_dpdk_port_claim(const char *devargs, uint64_t *owner, uint16_t *port);
int ntcp_dpdk_port_isolate(uint16_t port, char *message, size_t capacity);
int ntcp_dpdk_port_socket(uint16_t port);
void *ntcp_dpdk_pool_create(const char *name, uint32_t count, uint16_t data_size,
                            int socket, int *error);
unsigned ntcp_dpdk_pool_in_use(const void *pool);
int ntcp_dpdk_pool_free(void *pool);
struct ntcp_port_config {
    uint16_t queues, rx_desc, tx_desc, mtu, mbuf_data_size;
    uint8_t rx_timestamps, rss, rss_key_len, tcp_segmentation, checksum_offload, fast_free_tx,
            tcp_lro;
    // Must stay valid until the port is closed: ethdev keeps the pointer.
    const uint8_t *rss_key;
};
int ntcp_dpdk_port_configure(uint16_t port, const struct ntcp_port_config *config,
                             uint16_t *rx_desc, uint16_t *tx_desc, int *stage,
                             uint8_t *key_size, uint8_t *tcp_segmentation,
                             uint8_t *checksums);
int ntcp_dpdk_port_queue_setup(uint16_t port, uint16_t queue, uint16_t rx_desc,
                               uint16_t tx_desc, int socket, void *pool);
int ntcp_dpdk_port_queue_stats_map(uint16_t port, uint16_t queues);
int ntcp_dpdk_port_start(uint16_t port);
int ntcp_dpdk_port_stats(uint16_t port, uint64_t *rx_nombuf, uint64_t *imissed);
void ntcp_dpdk_port_release(uint16_t port, uint64_t owner, int started);
int ntcp_dpdk_read_clock(uint16_t port, uint64_t *clock);
int ntcp_dpdk_port_mac(uint16_t port, uint8_t mac[6]);
int ntcp_dpdk_port_driver(uint16_t port, char *name, size_t capacity);
int ntcp_dpdk_flow_ipv4(uint16_t port, uint32_t dst, uint8_t l4, uint8_t proto,
                        uint32_t priority, uint16_t queue, void **flow,
                        int *priority_refused, char *message, size_t capacity);
void *ntcp_dpdk_flow_tcp_port(uint16_t port, uint32_t dst, uint16_t dst_port,
                              uint16_t mask, uint16_t queue, int *error, int *stage,
                              char *message, size_t capacity);
void *ntcp_dpdk_flow_fast_path_mark(uint16_t port, uint32_t src_ip_be, uint32_t dst_ip_be,
                              uint16_t src_port_be, uint16_t dst_port_be,
                              uint32_t mark, uint16_t queue);
int ntcp_dpdk_flow_destroy(uint16_t port, void *flow);
int ntcp_dpdk_rss_sizes(uint16_t port, uint16_t *key_size, uint16_t *reta_size);
int ntcp_dpdk_rss_query(uint16_t port, uint8_t *key, uint16_t key_capacity,
                        uint16_t *reta, uint16_t reta_capacity, uint16_t *key_len,
                        uint16_t *reta_len, uint8_t *hash, uint32_t *algorithm);
int ntcp_dpdk_rss_reta_update(uint16_t port, const uint16_t *reta, uint16_t length);

// Static string capturing the C compiler's actual predefined macros when
// shim.c was compiled (cold-only build metadata; never called on hot paths).
const char *ntcp_dpdk_shim_build_info(void);

#endif
