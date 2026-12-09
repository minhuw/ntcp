#include "mlx5_ctrl.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <infiniband/mlx5dv.h>
#include <infiniband/verbs.h>

static int err_from_errno(void) {
    int e = errno;
    return e > 0 ? -e : -EIO;
}

static int err_from_rc(int rc) {
    if (rc == 0) {
        return 0;
    }
    if (rc > 0) {
        return -rc;
    }
    if (rc == -1) {
        return err_from_errno();
    }
    return rc;
}

static unsigned int translate_access_flags(uint32_t flags) {
    unsigned int access = 0;
    if (flags & NTCP_MLX5_ACCESS_LOCAL_WRITE) {
        access |= IBV_ACCESS_LOCAL_WRITE;
    }
    if (flags & NTCP_MLX5_ACCESS_REMOTE_WRITE) {
        access |= IBV_ACCESS_REMOTE_WRITE;
    }
    if (flags & NTCP_MLX5_ACCESS_REMOTE_READ) {
        access |= IBV_ACCESS_REMOTE_READ;
    }
    if (flags & NTCP_MLX5_ACCESS_RELAXED_ORDERING) {
        access |= IBV_ACCESS_RELAXED_ORDERING;
    }
    if (flags & NTCP_MLX5_ACCESS_HUGETLB) {
        access |= IBV_ACCESS_HUGETLB;
    }
    return access;
}

int ntcp_mlx5_open(const char *ibdev_name, void **ctx_out) {
    if (!ibdev_name || !ibdev_name[0] || !ctx_out) {
        return -EINVAL;
    }
    *ctx_out = NULL;

    int num_devices = 0;
    errno = 0;
    struct ibv_device **list = ibv_get_device_list(&num_devices);
    if (!list) {
        return err_from_errno();
    }

    struct ibv_device *match = NULL;
    for (int i = 0; i < num_devices; ++i) {
        const char *name = ibv_get_device_name(list[i]);
        if (name && strcmp(name, ibdev_name) == 0) {
            match = list[i];
            break;
        }
    }
    if (!match) {
        ibv_free_device_list(list);
        return -ENODEV;
    }
    if (!mlx5dv_is_supported(match)) {
        ibv_free_device_list(list);
        return -EOPNOTSUPP;
    }

    struct mlx5dv_context_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.flags = MLX5DV_CONTEXT_FLAGS_DEVX;

    errno = 0;
    struct ibv_context *ctx = mlx5dv_open_device(match, &attr);
    int saved_err = ctx ? 0 : err_from_errno();
    ibv_free_device_list(list);
    if (!ctx) {
        return saved_err;
    }

    *ctx_out = ctx;
    return 0;
}

int ntcp_mlx5_close(void *ctx) {
    if (!ctx) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(ibv_close_device((struct ibv_context *)ctx));
}

int ntcp_mlx5_query_device_caps(void *ctx, struct ntcp_mlx5_device_caps *caps_out) {
    if (!ctx || !caps_out) {
        return -EINVAL;
    }
    memset(caps_out, 0, sizeof(*caps_out));
    struct ibv_context *ibctx = (struct ibv_context *)ctx;

    struct ibv_device_attr_ex dev_attr;
    memset(&dev_attr, 0, sizeof(dev_attr));
    errno = 0;
    int rc = ibv_query_device_ex(ibctx, NULL, &dev_attr);
    if (rc != 0) {
        return err_from_rc(rc);
    }

    struct mlx5dv_context dv_attr;
    memset(&dv_attr, 0, sizeof(dv_attr));
    dv_attr.comp_mask = MLX5DV_CONTEXT_MASK_CQE_COMPRESION |
                        MLX5DV_CONTEXT_MASK_SWP |
                        MLX5DV_CONTEXT_MASK_STRIDING_RQ |
                        MLX5DV_CONTEXT_MASK_DYN_BFREGS |
                        MLX5DV_CONTEXT_MASK_CLOCK_INFO_UPDATE |
                        MLX5DV_CONTEXT_MASK_HCA_CORE_CLOCK;
    errno = 0;
    rc = mlx5dv_query_device(ibctx, &dv_attr);
    if (rc != 0) {
        return err_from_rc(rc);
    }

    memcpy(caps_out->fw_ver, dev_attr.orig_attr.fw_ver, sizeof(caps_out->fw_ver));
    caps_out->fw_ver[sizeof(caps_out->fw_ver) - 1] = '\0';
    caps_out->hca_core_clock_khz = dev_attr.hca_core_clock;
    caps_out->completion_timestamp_mask = dev_attr.completion_timestamp_mask;
    caps_out->max_mr_size = dev_attr.orig_attr.max_mr_size;
    caps_out->page_size_cap = dev_attr.orig_attr.page_size_cap;
    caps_out->vendor_id = dev_attr.orig_attr.vendor_id;
    caps_out->vendor_part_id = dev_attr.orig_attr.vendor_part_id;
    caps_out->hw_ver = dev_attr.orig_attr.hw_ver;
    caps_out->max_tso = dev_attr.tso_caps.max_tso;
    caps_out->rss_max_ind_tbl_size = dev_attr.rss_caps.max_rwq_indirection_table_size;
    caps_out->raw_packet_caps = dev_attr.raw_packet_caps;
    caps_out->num_comp_vectors = ibctx->num_comp_vectors > 0 ? (uint32_t)ibctx->num_comp_vectors : 0;
    caps_out->phys_port_cnt = dev_attr.orig_attr.phys_port_cnt;

    caps_out->dv_flags = dv_attr.flags;
    caps_out->dv_comp_mask = dv_attr.comp_mask;
    if (dv_attr.comp_mask & MLX5DV_CONTEXT_MASK_HCA_CORE_CLOCK) {
        caps_out->hca_core_clock_ptr = dv_attr.hca_core_clock;
    }
    if (dv_attr.comp_mask & MLX5DV_CONTEXT_MASK_CQE_COMPRESION) {
        caps_out->cqe_comp_max_num = dv_attr.cqe_comp_caps.max_num;
        caps_out->cqe_comp_format = dv_attr.cqe_comp_caps.supported_format;
    }
    if (dv_attr.comp_mask & MLX5DV_CONTEXT_MASK_SWP) {
        caps_out->sw_parsing_offloads = dv_attr.sw_parsing_caps.sw_parsing_offloads;
    }
    if (dv_attr.comp_mask & MLX5DV_CONTEXT_MASK_STRIDING_RQ) {
        caps_out->striding_rq_min_stride_log =
            dv_attr.striding_rq_caps.min_single_stride_log_num_of_bytes;
        caps_out->striding_rq_max_stride_log =
            dv_attr.striding_rq_caps.max_single_stride_log_num_of_bytes;
        caps_out->striding_rq_min_wqe_strides_log =
            dv_attr.striding_rq_caps.min_single_wqe_log_num_of_strides;
        caps_out->striding_rq_max_wqe_strides_log =
            dv_attr.striding_rq_caps.max_single_wqe_log_num_of_strides;
    }
    if (dv_attr.comp_mask & MLX5DV_CONTEXT_MASK_DYN_BFREGS) {
        caps_out->max_dynamic_bfregs = dv_attr.max_dynamic_bfregs;
    }
    if (dv_attr.comp_mask & MLX5DV_CONTEXT_MASK_CLOCK_INFO_UPDATE) {
        caps_out->max_clock_info_update_nsec = dv_attr.max_clock_info_update_nsec;
    }
    return 0;
}

int ntcp_mlx5_query_rt_clock(void *ctx, uint64_t *raw_clock_out) {
    if (!ctx || !raw_clock_out) {
        return -EINVAL;
    }
    struct ibv_values_ex vals;
    memset(&vals, 0, sizeof(vals));
    vals.comp_mask = IBV_VALUES_MASK_RAW_CLOCK;

    errno = 0;
    int rc = ibv_query_rt_values_ex((struct ibv_context *)ctx, &vals);
    if (rc != 0) {
        return err_from_rc(rc);
    }
    if (!(vals.comp_mask & IBV_VALUES_MASK_RAW_CLOCK)) {
        return -EOPNOTSUPP;
    }
    /* libmlx5 stores the full 64-bit HCA counter in raw_clock.tv_nsec (tv_sec == 0). */
    *raw_clock_out = (uint64_t)vals.raw_clock.tv_nsec;
    return 0;
}

int ntcp_mlx5_get_clock_info(void *ctx, struct ntcp_mlx5_clock_info *info_out) {
    if (!ctx || !info_out) {
        return -EINVAL;
    }
    memset(info_out, 0, sizeof(*info_out));
    struct mlx5dv_clock_info ci;
    memset(&ci, 0, sizeof(ci));

    errno = 0;
    int rc = mlx5dv_get_clock_info((struct ibv_context *)ctx, &ci);
    if (rc != 0) {
        return err_from_rc(rc);
    }
    info_out->nsec = ci.nsec;
    info_out->last_cycles = ci.last_cycles;
    info_out->frac = ci.frac;
    info_out->mask = ci.mask;
    info_out->mult = ci.mult;
    info_out->shift = ci.shift;
    return 0;
}

int ntcp_mlx5_alloc_pd(void *ctx, void **pd_out, uint32_t *pdn_out) {
    if (!ctx || !pd_out || !pdn_out) {
        return -EINVAL;
    }
    *pd_out = NULL;
    *pdn_out = 0;

    errno = 0;
    struct ibv_pd *pd = ibv_alloc_pd((struct ibv_context *)ctx);
    if (!pd) {
        return err_from_errno();
    }

    struct mlx5dv_pd dv_pd;
    struct mlx5dv_obj dv_obj;
    memset(&dv_pd, 0, sizeof(dv_pd));
    memset(&dv_obj, 0, sizeof(dv_obj));
    dv_obj.pd.in = pd;
    dv_obj.pd.out = &dv_pd;

    errno = 0;
    int rc = mlx5dv_init_obj(&dv_obj, MLX5DV_OBJ_PD);
    if (rc != 0) {
        int saved = err_from_rc(rc);
        (void)ibv_dealloc_pd(pd);
        return saved;
    }

    *pd_out = pd;
    *pdn_out = dv_pd.pdn;
    return 0;
}

int ntcp_mlx5_dealloc_pd(void *pd) {
    if (!pd) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(ibv_dealloc_pd((struct ibv_pd *)pd));
}

int ntcp_mlx5_reg_mr(void *pd, void *addr, size_t length, uint32_t access_flags,
                     void **mr_out, uint32_t *lkey_out, uint32_t *rkey_out) {
    if (!pd || !addr || length == 0 || !mr_out || !lkey_out || !rkey_out) {
        return -EINVAL;
    }
    *mr_out = NULL;
    *lkey_out = 0;
    *rkey_out = 0;

    unsigned int access = translate_access_flags(access_flags);
    errno = 0;
    struct ibv_mr *mr = ibv_reg_mr((struct ibv_pd *)pd, addr, length, access);
    if (!mr) {
        return err_from_errno();
    }
    *mr_out = mr;
    *lkey_out = mr->lkey;
    *rkey_out = mr->rkey;
    return 0;
}

int ntcp_mlx5_dereg_mr(void *mr) {
    if (!mr) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(ibv_dereg_mr((struct ibv_mr *)mr));
}

int ntcp_mlx5_umem_reg(void *ctx, void *addr, size_t size, uint32_t access_flags,
                       void **umem_out, uint32_t *umem_id_out) {
    if (!ctx || !addr || size == 0 || !umem_out || !umem_id_out) {
        return -EINVAL;
    }
    *umem_out = NULL;
    *umem_id_out = 0;

    uint32_t access = (uint32_t)translate_access_flags(access_flags);
    errno = 0;
    struct mlx5dv_devx_umem *umem =
        mlx5dv_devx_umem_reg((struct ibv_context *)ctx, addr, size, access);
    if (!umem) {
        return err_from_errno();
    }
    *umem_out = umem;
    *umem_id_out = umem->umem_id;
    return 0;
}

int ntcp_mlx5_umem_dereg(void *umem) {
    if (!umem) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_devx_umem_dereg((struct mlx5dv_devx_umem *)umem));
}

int ntcp_mlx5_alloc_uar(void *ctx, uint32_t pref, struct ntcp_mlx5_uar_info *uar_out) {
    if (!ctx || !uar_out) {
        return -EINVAL;
    }
    memset(uar_out, 0, sizeof(*uar_out));
    struct ibv_context *ibctx = (struct ibv_context *)ctx;

    uint32_t attempts[3];
    uint32_t types[3];
    size_t n = 0;

    switch (pref) {
    case NTCP_MLX5_UAR_PREF_BF:
        attempts[0] = MLX5DV_UAR_ALLOC_TYPE_BF;
        types[0] = NTCP_MLX5_UAR_TYPE_BF;
        attempts[1] = MLX5DV_UAR_ALLOC_TYPE_NC;
        types[1] = NTCP_MLX5_UAR_TYPE_NC;
        n = 2;
        break;
    case NTCP_MLX5_UAR_PREF_NC:
        attempts[0] = MLX5DV_UAR_ALLOC_TYPE_NC;
        types[0] = NTCP_MLX5_UAR_TYPE_NC;
        attempts[1] = MLX5DV_UAR_ALLOC_TYPE_BF;
        types[1] = NTCP_MLX5_UAR_TYPE_BF;
        n = 2;
        break;
    case NTCP_MLX5_UAR_PREF_NC_DEDICATED:
        attempts[0] = MLX5DV_UAR_ALLOC_TYPE_NC_DEDICATED;
        types[0] = NTCP_MLX5_UAR_TYPE_NC_DEDICATED;
        attempts[1] = MLX5DV_UAR_ALLOC_TYPE_NC;
        types[1] = NTCP_MLX5_UAR_TYPE_NC;
        attempts[2] = MLX5DV_UAR_ALLOC_TYPE_BF;
        types[2] = NTCP_MLX5_UAR_TYPE_BF;
        n = 3;
        break;
    case NTCP_MLX5_UAR_ONLY_BF:
        attempts[0] = MLX5DV_UAR_ALLOC_TYPE_BF;
        types[0] = NTCP_MLX5_UAR_TYPE_BF;
        n = 1;
        break;
    case NTCP_MLX5_UAR_ONLY_NC:
        attempts[0] = MLX5DV_UAR_ALLOC_TYPE_NC;
        types[0] = NTCP_MLX5_UAR_TYPE_NC;
        n = 1;
        break;
    default:
        return -EINVAL;
    }

    int last_err = -EOPNOTSUPP;
    for (size_t i = 0; i < n; ++i) {
        errno = 0;
        struct mlx5dv_devx_uar *uar = mlx5dv_devx_alloc_uar(ibctx, attempts[i]);
        if (uar) {
            uar_out->handle = uar;
            uar_out->reg_addr = uar->reg_addr;
            uar_out->base_addr = uar->base_addr;
            uar_out->page_id = uar->page_id;
            uar_out->actual_type = types[i];
            return 0;
        }
        last_err = err_from_errno();
    }
    return last_err;
}

void ntcp_mlx5_free_uar(void *uar) {
    if (uar) {
        mlx5dv_devx_free_uar((struct mlx5dv_devx_uar *)uar);
    }
}

int ntcp_mlx5_query_eqn(void *ctx, uint32_t vector, uint32_t *eqn_out) {
    if (!ctx || !eqn_out) {
        return -EINVAL;
    }
    *eqn_out = 0;
    errno = 0;
    return err_from_rc(mlx5dv_devx_query_eqn((struct ibv_context *)ctx, vector, eqn_out));
}

int ntcp_mlx5_devx_general_cmd(void *ctx, const void *in, size_t inlen,
                               void *out, size_t outlen) {
    if (!ctx || !in || inlen == 0 || !out || outlen == 0) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(
        mlx5dv_devx_general_cmd((struct ibv_context *)ctx, in, inlen, out, outlen));
}

int ntcp_mlx5_devx_obj_create(void *ctx, const void *in, size_t inlen,
                              void *out, size_t outlen, void **obj_out) {
    if (!ctx || !in || inlen == 0 || !out || outlen == 0 || !obj_out) {
        return -EINVAL;
    }
    *obj_out = NULL;
    errno = 0;
    struct mlx5dv_devx_obj *obj =
        mlx5dv_devx_obj_create((struct ibv_context *)ctx, in, inlen, out, outlen);
    if (!obj) {
        return err_from_errno();
    }
    *obj_out = obj;
    return 0;
}

int ntcp_mlx5_devx_obj_modify(void *obj, const void *in, size_t inlen,
                              void *out, size_t outlen) {
    if (!obj || !in || inlen == 0 || !out || outlen == 0) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(
        mlx5dv_devx_obj_modify((struct mlx5dv_devx_obj *)obj, in, inlen, out, outlen));
}

int ntcp_mlx5_devx_obj_query(void *obj, const void *in, size_t inlen,
                             void *out, size_t outlen) {
    if (!obj || !in || inlen == 0 || !out || outlen == 0) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(
        mlx5dv_devx_obj_query((struct mlx5dv_devx_obj *)obj, in, inlen, out, outlen));
}

int ntcp_mlx5_devx_obj_destroy(void *obj) {
    if (!obj) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_devx_obj_destroy((struct mlx5dv_devx_obj *)obj));
}

int ntcp_mlx5_devx_obj_handle(void *obj, uint32_t *handle_out) {
    if (!obj || !handle_out) {
        return -EINVAL;
    }
    struct mlx5dv_devx dv_devx;
    struct mlx5dv_obj dv_obj;
    memset(&dv_devx, 0, sizeof(dv_devx));
    memset(&dv_obj, 0, sizeof(dv_obj));
    dv_obj.devx.in = (struct mlx5dv_devx_obj *)obj;
    dv_obj.devx.out = &dv_devx;

    errno = 0;
    int rc = mlx5dv_init_obj(&dv_obj, MLX5DV_OBJ_DEVX);
    if (rc != 0) {
        return err_from_rc(rc);
    }
    *handle_out = dv_devx.handle;
    return 0;
}

/* ---- mlx5dv_dr software steering ---- */

static struct mlx5dv_flow_match_parameters *alloc_match_params(const uint8_t *buf, size_t sz) {
    if (sz > NTCP_MLX5_DR_MAX_MATCH_SZ || (sz & 3u) != 0) {
        errno = EINVAL;
        return NULL;
    }
    if (sz > 0 && !buf) {
        errno = EINVAL;
        return NULL;
    }
    struct mlx5dv_flow_match_parameters *params =
        calloc(1, sizeof(*params) + sz);
    if (!params) {
        errno = ENOMEM;
        return NULL;
    }
    params->match_sz = sz;
    if (sz > 0) {
        memcpy(params->match_buf, buf, sz);
    }
    return params;
}

int ntcp_mlx5_dr_domain_create_nic_rx(void *ctx, void **domain_out) {
    if (!ctx || !domain_out) {
        return -EINVAL;
    }
    *domain_out = NULL;
    errno = 0;
    struct mlx5dv_dr_domain *domain =
        mlx5dv_dr_domain_create((struct ibv_context *)ctx, MLX5DV_DR_DOMAIN_TYPE_NIC_RX);
    if (!domain) {
        return err_from_errno();
    }
    *domain_out = domain;
    return 0;
}

int ntcp_mlx5_dr_domain_sync(void *domain, uint32_t flags) {
    if (!domain) {
        return -EINVAL;
    }
    uint32_t dr_flags = 0;
    if (flags & NTCP_MLX5_DR_SYNC_SW) {
        dr_flags |= MLX5DV_DR_DOMAIN_SYNC_FLAGS_SW;
    }
    if (flags & NTCP_MLX5_DR_SYNC_HW) {
        dr_flags |= MLX5DV_DR_DOMAIN_SYNC_FLAGS_HW;
    }
    if (flags & NTCP_MLX5_DR_SYNC_MEM) {
        dr_flags |= MLX5DV_DR_DOMAIN_SYNC_FLAGS_MEM;
    }
    errno = 0;
    return err_from_rc(mlx5dv_dr_domain_sync((struct mlx5dv_dr_domain *)domain, dr_flags));
}

int ntcp_mlx5_dr_domain_destroy(void *domain) {
    if (!domain) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_dr_domain_destroy((struct mlx5dv_dr_domain *)domain));
}

int ntcp_mlx5_dr_table_create(void *domain, uint32_t level, void **table_out) {
    if (!domain || !table_out) {
        return -EINVAL;
    }
    *table_out = NULL;
    errno = 0;
    struct mlx5dv_dr_table *table =
        mlx5dv_dr_table_create((struct mlx5dv_dr_domain *)domain, level);
    if (!table) {
        return err_from_errno();
    }
    *table_out = table;
    return 0;
}

int ntcp_mlx5_dr_table_destroy(void *table) {
    if (!table) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_dr_table_destroy((struct mlx5dv_dr_table *)table));
}

int ntcp_mlx5_dr_matcher_create(void *table, uint16_t priority,
                                uint8_t match_criteria_enable,
                                const uint8_t *mask_buf, size_t mask_sz,
                                void **matcher_out) {
    if (!table || !matcher_out) {
        return -EINVAL;
    }
    *matcher_out = NULL;
    struct mlx5dv_flow_match_parameters *mask = alloc_match_params(mask_buf, mask_sz);
    if (!mask) {
        return err_from_errno();
    }

    errno = 0;
    struct mlx5dv_dr_matcher *matcher = mlx5dv_dr_matcher_create(
        (struct mlx5dv_dr_table *)table, priority, match_criteria_enable, mask);
    int saved = matcher ? 0 : err_from_errno();
    free(mask);
    if (!matcher) {
        return saved;
    }
    *matcher_out = matcher;
    return 0;
}

int ntcp_mlx5_dr_matcher_set_layout(void *matcher, uint32_t flags,
                                    uint32_t log_num_of_rules_hint) {
    if (!matcher) {
        return -EINVAL;
    }
    struct mlx5dv_dr_matcher_layout layout;
    memset(&layout, 0, sizeof(layout));
    if (flags & NTCP_MLX5_DR_LAYOUT_RESIZABLE) {
        layout.flags |= MLX5DV_DR_MATCHER_LAYOUT_RESIZABLE;
    }
    if (flags & NTCP_MLX5_DR_LAYOUT_NUM_RULE) {
        layout.flags |= MLX5DV_DR_MATCHER_LAYOUT_NUM_RULE;
    }
    layout.log_num_of_rules_hint = log_num_of_rules_hint;

    errno = 0;
    return err_from_rc(
        mlx5dv_dr_matcher_set_layout((struct mlx5dv_dr_matcher *)matcher, &layout));
}

int ntcp_mlx5_dr_matcher_destroy(void *matcher) {
    if (!matcher) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_dr_matcher_destroy((struct mlx5dv_dr_matcher *)matcher));
}

int ntcp_mlx5_dr_action_create_dest_devx_tir(void *devx_tir_obj, void **action_out) {
    if (!devx_tir_obj || !action_out) {
        return -EINVAL;
    }
    *action_out = NULL;
    errno = 0;
    struct mlx5dv_dr_action *action =
        mlx5dv_dr_action_create_dest_devx_tir((struct mlx5dv_devx_obj *)devx_tir_obj);
    if (!action) {
        return err_from_errno();
    }
    *action_out = action;
    return 0;
}

int ntcp_mlx5_dr_action_create_dest_table(void *table, void **action_out) {
    if (!table || !action_out) {
        return -EINVAL;
    }
    *action_out = NULL;
    errno = 0;
    struct mlx5dv_dr_action *action =
        mlx5dv_dr_action_create_dest_table((struct mlx5dv_dr_table *)table);
    if (!action) {
        return err_from_errno();
    }
    *action_out = action;
    return 0;
}

int ntcp_mlx5_dr_action_create_tag(uint32_t tag_value, void **action_out) {
    if (!action_out) {
        return -EINVAL;
    }
    *action_out = NULL;
    errno = 0;
    struct mlx5dv_dr_action *action = mlx5dv_dr_action_create_tag(tag_value);
    if (!action) {
        return err_from_errno();
    }
    *action_out = action;
    return 0;
}

int ntcp_mlx5_dr_action_create_default_miss(void **action_out) {
    if (!action_out) {
        return -EINVAL;
    }
    *action_out = NULL;
    errno = 0;
    struct mlx5dv_dr_action *action = mlx5dv_dr_action_create_default_miss();
    if (!action) {
        return err_from_errno();
    }
    *action_out = action;
    return 0;
}

int ntcp_mlx5_dr_action_destroy(void *action) {
    if (!action) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_dr_action_destroy((struct mlx5dv_dr_action *)action));
}

int ntcp_mlx5_dr_rule_create(void *matcher, const uint8_t *value_buf,
                             size_t value_sz, void *const *actions,
                             size_t num_actions, void **rule_out) {
    if (!matcher || !rule_out || num_actions == 0 || num_actions > 16 || !actions) {
        return -EINVAL;
    }
    *rule_out = NULL;

    struct mlx5dv_dr_action *act[16];
    for (size_t i = 0; i < num_actions; ++i) {
        if (!actions[i]) {
            return -EINVAL;
        }
        act[i] = (struct mlx5dv_dr_action *)actions[i];
    }

    struct mlx5dv_flow_match_parameters *val = alloc_match_params(value_buf, value_sz);
    if (!val) {
        return err_from_errno();
    }

    errno = 0;
    struct mlx5dv_dr_rule *rule = mlx5dv_dr_rule_create(
        (struct mlx5dv_dr_matcher *)matcher, val, num_actions, act);
    int saved = rule ? 0 : err_from_errno();
    free(val);
    if (!rule) {
        return saved;
    }
    *rule_out = rule;
    return 0;
}

int ntcp_mlx5_dr_rule_destroy(void *rule) {
    if (!rule) {
        return -EINVAL;
    }
    errno = 0;
    return err_from_rc(mlx5dv_dr_rule_destroy((struct mlx5dv_dr_rule *)rule));
}
