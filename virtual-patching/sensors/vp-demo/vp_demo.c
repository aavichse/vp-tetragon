// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Filtered counter shared by the exec and uprobe CodePolicy ABIs.
#include "vmlinux.h"
#include "bpf_helpers.h"
#include "bpf_d_path.h"

#define VP_PATH_SIZE 256
struct vp_path {
	char name[VP_PATH_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct vp_path);
	__type(value, __u8);
} vp_demo_bins SEC(".maps");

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
	struct task_struct *task = (void *)get_current_task();
	struct mm_struct *mm = 0;
	struct file *file = 0;
	struct vp_path binary = {};
	int len = 0, error = 0;
	__u32 key = 0;
	char *path;
	__u64 *count;

	// For a library uprobe, mm->exe_file identifies the caller's executable.
	// Do not depend on another exec probe having updated a shared process map.
	if (probe_read(&mm, sizeof(mm), _(&task->mm)) || !mm)
		return 0;
	if (probe_read(&file, sizeof(file), _(&mm->exe_file)) || !file)
		return 0;
	path = d_path_local(_(&file->f_path), &len, &error);
	// Never match truncated or unresolved paths. The resolver returns bytes
	// without a terminating NUL; the fixed-size hash key stays zero-padded.
	if (!path || error || len <= 0 || len >= VP_PATH_SIZE)
		return 0;
	// Keep the bound in the emitted BPF: LLVM can otherwise remove the
	// C mask after the range check above, which some verifiers cannot track.
	__u64 copy_len = (__u32)len;

	asm volatile("%[len] &= 0xff;\n" : [len] "+r"(copy_len));
	if (probe_read(binary.name, copy_len, path))
		return 0;
	if (!map_lookup_elem(&vp_demo_bins, &binary))
		return 0;
	count = map_lookup_elem(&vp_demo_count, &key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;
}
char vp_license[] SEC("license") = "Dual BSD/GPL";
