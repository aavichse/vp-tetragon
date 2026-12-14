// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Run the same callback logic with two interleaved threads and local helpers.
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <linux/types.h>
#define __uint(name, val) int *name
#define __type(name, val) val *name
#define SEC(name)
#include "policy_conf.h"

#define FUNC_INLINE static inline
#define BPF_ANY 0

static int vp_state;
static int fail_write;
static struct policy_conf config = { POLICY_MODE_MONITOR };
static void count_stat(__u32);
static int map_update_elem(void *, const __u64 *, const void *, int);
static void *map_lookup_elem(void *, const void *);
static void map_delete_elem(void *, const __u64 *);

static int probe_read_user(void *dst, int len, const void *src)
{
	memcpy(dst, src, len);
	return 0;
}

static int probe_read_user_str(char *dst, int len, const char *src)
{
	int n = strnlen(src, len - 1);
	memcpy(dst, src, n);
	dst[n] = 0;
	return n + 1;
}

static int probe_write_user(char *dst, const char *src, int len)
{
	assert(len == 1);
	if (fail_write)
		return -1;
	*dst = *src;
	return 0;
}

static __u32 vp_offset_name = 8;
#include "multipart.h"

static int stats[STAT_COUNT];
static struct request_state states[2];
static int active[2];

static void count_stat(__u32 key)
{
	stats[key]++;
}

static int map_update_elem(void *m, const __u64 *thread, const void *value, int flags)
{
	states[*thread] = *(const struct request_state *)value;
	active[*thread] = 1;
	return 0;
}

static void *map_lookup_elem(void *m, const void *key)
{
	if (m == &policy_conf)
		return &config;
	__u64 id = *(const __u64 *)key;
	return active[id] ? &states[id] : NULL;
}

static void map_delete_elem(void *m, const __u64 *thread)
{
	active[*thread] = 0;
}

static void field(int thread, char *name)
{
	struct formdata_prefix form = { .name = name };

	handle_multipart(thread, MP_FORMDATA, &form);
}

int main(void)
{
	char progress[] = PROGRESS_NAME;
	char ordinary[] = PROGRESS_NAME "_OTHER";

	handle_multipart(0, MP_START, NULL);
	handle_multipart(1, MP_START, NULL);
	field(0, progress);
	assert(stats[PROGRESS] == 1 && stats[REWRITTEN] == 0);
	assert(!strcmp(progress, PROGRESS_NAME));
	for (int i = 0; i < 31; i++) {
		field(0, "item[]");
		field(1, "item[]");
	}
	assert(stats[ARRAY_THRESHOLD] == 1 && !states[1].progress);
	handle_multipart(0, MP_START, NULL);
	assert(!states[0].arrays && !states[0].progress);
	config.mode = POLICY_MODE_ENFORCE;
	field(0, ordinary);
	assert(!strcmp(ordinary, PROGRESS_NAME "_OTHER") && stats[PROGRESS] == 1);
	field(0, NULL);
	assert(stats[READ_ERROR] == 1);
	fail_write = 1;
	field(0, progress);
	assert(stats[WRITE_ERROR] == 1 && !stats[REWRITTEN]);
	assert(!strcmp(progress, PROGRESS_NAME));
	fail_write = 0;
	handle_multipart(0, MP_END, NULL);
	assert(!active[0] && active[1]);
	field(0, progress);
	assert(stats[STATE_ERROR] == 1 && stats[REWRITTEN] == 1);
	assert(!strcmp(progress, "XHP_SESSION_UPLOAD_PROGRESS"));

	// A different userspace layout supplies the same pointer at byte 16.
	struct { __u64 padding[2]; char *name; } alternate = { {0, 0}, progress };
	progress[0] = 'P';
	vp_offset_name = 16;
	handle_multipart(1, MP_FORMDATA, (void *)&alternate);
	assert(stats[REWRITTEN] == 2 && progress[0] == 'X');
	return 0;
}
