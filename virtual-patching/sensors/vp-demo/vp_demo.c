// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Filtered counter shared by the exec and uprobe CodePolicy ABIs.
#define VP_BINARY_MAP vp_demo_bins
#include "../vp_binary.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} vp_demo_count SEC(".maps");

#ifdef VP_UPROBE
SEC("uprobe/vp_demo")
#else
SEC("tracepoint/sched_process_exec")
#endif
int vp_demo(void *ctx)
{
	__u32 key = 0;
	__u64 *count;

	if (!vp_matches_binary())
		return 0;
	count = map_lookup_elem(&vp_demo_count, &key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;
}
char vp_license[] SEC("license") = "Dual BSD/GPL";
