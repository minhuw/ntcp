#ifndef NTCP_MLX5_CTRL_H
#define NTCP_MLX5_CTRL_H

#include <stddef.h>
#include <stdint.h>

/*
 * Ultra-thin control-plane-only C glue over rdma-core (libibverbs + libmlx5).
 *
 * Wraps only inline functions, macros, and versioned struct ABIs from
 * <infiniband/verbs.h> and <infiniband/mlx5dv.h> so Rust never hardcodes
 * fragile C struct layouts. Zero data-plane functions live here.
 *
 * Error convention: every int-returning function returns 0 on success or a
 * negative errno (-errno) on failure.
 */

/* Portable memory registration access flags translated to IBV_ACCESS_*. */
enum ntcp_mlx5_access_flags {
    NTCP_MLX5_ACCESS_LOCAL_WRITE      = 1u << 0,
    NTCP_MLX5_ACCESS_REMOTE_WRITE     = 1u << 1,
    NTCP_MLX5_ACCESS_REMOTE_READ      = 1u << 2,
    NTCP_MLX5_ACCESS_RELAXED_ORDERING = 1u << 3,
    NTCP_MLX5_ACCESS_HUGETLB          = 1u << 4,
};

/* Requested UAR allocation policy. */
enum ntcp_mlx5_uar_pref {
    NTCP_MLX5_UAR_PREF_BF           = 0, /* Try WC/BlueFlame, fall back to NC */
    NTCP_MLX5_UAR_PREF_NC           = 1, /* Try NC, fall back to WC/BlueFlame */
    NTCP_MLX5_UAR_PREF_NC_DEDICATED = 2, /* Try NC_DEDICATED, then NC, then BF */
    NTCP_MLX5_UAR_ONLY_BF           = 3, /* Strict WC/BlueFlame only */
    NTCP_MLX5_UAR_ONLY_NC           = 4, /* Strict NC only */
};

/* Actual UAR allocation mode granted by libmlx5. */
enum ntcp_mlx5_uar_type {
    NTCP_MLX5_UAR_TYPE_BF           = 0,
    NTCP_MLX5_UAR_TYPE_NC           = 1,
    NTCP_MLX5_UAR_TYPE_NC_DEDICATED = 2,
};

/* Mirror of MLX5DV_DR_DOMAIN_SYNC_FLAGS_*. */
enum ntcp_mlx5_dr_sync_flags {
    NTCP_MLX5_DR_SYNC_SW  = 1u << 0,
    NTCP_MLX5_DR_SYNC_HW  = 1u << 1,
    NTCP_MLX5_DR_SYNC_MEM = 1u << 2,
};

/* Mirror of MLX5DV_DR_MATCHER_LAYOUT_*. */
enum ntcp_mlx5_dr_layout_flags {
    NTCP_MLX5_DR_LAYOUT_RESIZABLE = 1u << 0,
    NTCP_MLX5_DR_LAYOUT_NUM_RULE  = 1u << 1,
};

/* Maximum mlx5dv_dr match parameter buffer size in rdma-core (7 * 64 B). */
#define NTCP_MLX5_DR_MAX_MATCH_SZ 448u

struct ntcp_mlx5_device_caps {
    char fw_ver[64];
    uint64_t hca_core_clock_khz;
    uint64_t completion_timestamp_mask;
    uint64_t max_mr_size;
    uint64_t page_size_cap;
    uint64_t dv_flags;
    uint64_t dv_comp_mask;
    uint64_t max_clock_info_update_nsec;
    void *hca_core_clock_ptr;
    uint32_t vendor_id;
    uint32_t vendor_part_id;
    uint32_t hw_ver;
    uint32_t max_tso;
    uint32_t rss_max_ind_tbl_size;
    uint32_t raw_packet_caps;
    uint32_t num_comp_vectors;
    uint32_t cqe_comp_max_num;
    uint32_t cqe_comp_format;
    uint32_t sw_parsing_offloads;
    uint32_t striding_rq_min_stride_log;
    uint32_t striding_rq_max_stride_log;
    uint32_t striding_rq_min_wqe_strides_log;
    uint32_t striding_rq_max_wqe_strides_log;
    uint32_t max_dynamic_bfregs;
    uint8_t phys_port_cnt;
    uint8_t _pad[3];
};

struct ntcp_mlx5_clock_info {
    uint64_t nsec;
    uint64_t last_cycles;
    uint64_t frac;
    uint64_t mask;
    uint32_t mult;
    uint32_t shift;
};

struct ntcp_mlx5_uar_info {
    void *handle;
    void *reg_addr;
    void *base_addr;
    uint32_t page_id;
    uint32_t actual_type;
};

/* Device lifecycle & capabilities */
int ntcp_mlx5_open(const char *ibdev_name, void **ctx_out);
int ntcp_mlx5_close(void *ctx);
int ntcp_mlx5_query_device_caps(void *ctx, struct ntcp_mlx5_device_caps *caps_out);
int ntcp_mlx5_query_rt_clock(void *ctx, uint64_t *raw_clock_out);
int ntcp_mlx5_get_clock_info(void *ctx, struct ntcp_mlx5_clock_info *info_out);

/* PD, MR, DevX UMEM, DevX UAR, EQN */
int ntcp_mlx5_alloc_pd(void *ctx, void **pd_out, uint32_t *pdn_out);
int ntcp_mlx5_dealloc_pd(void *pd);

int ntcp_mlx5_reg_mr(void *pd, void *addr, size_t length, uint32_t access_flags,
                     void **mr_out, uint32_t *lkey_out, uint32_t *rkey_out);
int ntcp_mlx5_dereg_mr(void *mr);

int ntcp_mlx5_umem_reg(void *ctx, void *addr, size_t size, uint32_t access_flags,
                       void **umem_out, uint32_t *umem_id_out);
int ntcp_mlx5_umem_dereg(void *umem);

int ntcp_mlx5_alloc_uar(void *ctx, uint32_t pref, struct ntcp_mlx5_uar_info *uar_out);
void ntcp_mlx5_free_uar(void *uar);

int ntcp_mlx5_query_eqn(void *ctx, uint32_t vector, uint32_t *eqn_out);

/* DevX commands & object lifecycle */
int ntcp_mlx5_devx_general_cmd(void *ctx, const void *in, size_t inlen,
                               void *out, size_t outlen);
int ntcp_mlx5_devx_obj_create(void *ctx, const void *in, size_t inlen,
                              void *out, size_t outlen, void **obj_out);
int ntcp_mlx5_devx_obj_modify(void *obj, const void *in, size_t inlen,
                              void *out, size_t outlen);
int ntcp_mlx5_devx_obj_query(void *obj, const void *in, size_t inlen,
                             void *out, size_t outlen);
int ntcp_mlx5_devx_obj_destroy(void *obj);
int ntcp_mlx5_devx_obj_handle(void *obj, uint32_t *handle_out);

/* mlx5dv_dr software steering (NIC_RX) */
int ntcp_mlx5_dr_domain_create_nic_rx(void *ctx, void **domain_out);
int ntcp_mlx5_dr_domain_sync(void *domain, uint32_t flags);
int ntcp_mlx5_dr_domain_destroy(void *domain);

int ntcp_mlx5_dr_table_create(void *domain, uint32_t level, void **table_out);
int ntcp_mlx5_dr_table_destroy(void *table);

int ntcp_mlx5_dr_matcher_create(void *table, uint16_t priority,
                                uint8_t match_criteria_enable,
                                const uint8_t *mask_buf, size_t mask_sz,
                                void **matcher_out);
int ntcp_mlx5_dr_matcher_set_layout(void *matcher, uint32_t flags,
                                    uint32_t log_num_of_rules_hint);
int ntcp_mlx5_dr_matcher_destroy(void *matcher);

int ntcp_mlx5_dr_action_create_dest_devx_tir(void *devx_tir_obj, void **action_out);
int ntcp_mlx5_dr_action_create_dest_table(void *table, void **action_out);
int ntcp_mlx5_dr_action_create_tag(uint32_t tag_value, void **action_out);
int ntcp_mlx5_dr_action_create_default_miss(void **action_out);
int ntcp_mlx5_dr_action_destroy(void *action);

int ntcp_mlx5_dr_rule_create(void *matcher, const uint8_t *value_buf,
                             size_t value_sz, void *const *actions,
                             size_t num_actions, void **rule_out);
int ntcp_mlx5_dr_rule_destroy(void *rule);

#endif /* NTCP_MLX5_CTRL_H */
