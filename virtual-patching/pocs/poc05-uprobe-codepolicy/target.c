// SPDX-License-Identifier: Apache-2.0
// Keep a real, named function entry even in optimized builds.
__attribute__((noinline)) void vp_hit(void)
{
	asm volatile("" ::: "memory");
}

int main(void)
{
	for (int i = 0; i < 3; i++)
		vp_hit();
	return 0;
}
