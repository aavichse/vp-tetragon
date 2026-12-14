// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#define VP_BINARY_MAP vp_bins
#include "../vp_binary.h"
#include "bpf_tracing.h"
#include "policy_conf.h"

static int BPF_FUNC(probe_read_user_str, void *dst, __u32 size, const void *src);

FUNC_INLINE void count_stat(__u32 key);
extern struct state_map vp_state;

const volatile __u32 vp_offset_name = 8;
#include "multipart.h"

struct state_map {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct request_state);
} vp_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, STAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} vp_stats SEC(".maps");

FUNC_INLINE void count_stat(__u32 key)
{
	__u64 *n = map_lookup_elem(&vp_stats, &key);

	if (n)
		__sync_fetch_and_add(n, 1);
}

SEC("uprobe/vp_patch")
int vp_patch(struct pt_regs *ctx)
{
	if (!vp_matches_binary())
		return 0;
	return handle_multipart(get_current_pid_tgid(), PT_REGS_PARM1(ctx),
				(void *)PT_REGS_PARM2(ctx));
}

char vp_license[] SEC("license") = "Dual BSD/GPL";
