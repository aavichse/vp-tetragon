// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#pragma once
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
} VP_BINARY_MAP SEC(".maps");

FUNC_INLINE int vp_matches_binary(void)
{
	struct task_struct *task = (void *)get_current_task();
	struct mm_struct *mm = 0;
	struct file *file = 0;
	struct vp_path binary = {};
	int len = 0, error = 0;
	char *path;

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
	return map_lookup_elem(&VP_BINARY_MAP, &binary) != 0;
}
