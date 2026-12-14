// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#pragma once

struct request_state {
	__u32 progress;
	__u32 arrays;
};

enum stat_key {
	PROGRESS, REWRITTEN, WRITE_ERROR, READ_ERROR, ARRAY_THRESHOLD, STATE_ERROR, STAT_COUNT
};

// PHP's 64-bit multipart_event_formdata starts with size_t post_bytes_processed.
struct formdata_prefix {
	__u64 processed;
	char *name;
};

enum multipart_event {
	MP_START = 0, MP_FORMDATA = 1, MP_END = 5
};

#define PROGRESS_NAME "PHP_SESSION_UPLOAD_PROGRESS"

FUNC_INLINE int progress_name(const char *name)
{
	// Include the terminator so longer, unrelated field names are untouched.
#pragma unroll
	for (int i = 0; i < sizeof(PROGRESS_NAME); i++)
		if (name[i] != PROGRESS_NAME[i])
			return 0;
	return 1;
}

FUNC_INLINE int handle_multipart(__u64 thread, __u32 event, struct formdata_prefix *form)
{
	struct request_state empty = {};

	if (event == MP_START) {
		if (map_update_elem(&vp_state, &thread, &empty, BPF_ANY))
			count_stat(STATE_ERROR);
		return 0;
	}
	if (event == MP_END) {
		map_delete_elem(&vp_state, &thread);
		return 0;
	}
	if (event != MP_FORMDATA)
		return 0;

	char *ptr = 0;
	char name[64] = {};

	__u32 offset = vp_offset_name;

	if (!form || offset > 4096 || probe_read_user(&ptr, sizeof(ptr), (char *)form + offset) || !ptr) {
		count_stat(READ_ERROR);
		return 0;
	}
	int len = probe_read_user_str(name, sizeof(name), ptr);

	if (len <= 0) {
		count_stat(READ_ERROR);
		return 0;
	}
	// State is diagnostic only. A late attach or LRU eviction must never
	// prevent mitigation of the current field.
	struct request_state *state = map_lookup_elem(&vp_state, &thread);

	if (!state)
		count_stat(STATE_ERROR);
	if (len == sizeof(PROGRESS_NAME) && progress_name(name)) {
		__u32 zero = 0;
		struct policy_conf *conf = map_lookup_elem(&policy_conf, &zero);

		count_stat(PROGRESS);
		if (state)
			state->progress = 1;
		if (conf && conf->mode == POLICY_MODE_ENFORCE) {
			char replacement = 'X';

			if (probe_write_user(ptr, &replacement, 1))
				count_stat(WRITE_ERROR);
			else
				count_stat(REWRITTEN);
		}
	} else if (state && state->arrays < 30) {
		// Use fixed stack offsets. Volatile prevents clang from hoisting
		// every candidate byte and spilling beyond the BPF stack limit.
		const volatile char *bytes = name;

#pragma unroll
		for (int i = 0; i < 30; i++) {
			if (len == i + 3 && bytes[i] == '[' && bytes[i + 1] == ']') {
				if (++state->arrays == 30 && state->progress)
					count_stat(ARRAY_THRESHOLD);
				break;
			}
		}
	}
	return 0;
}
