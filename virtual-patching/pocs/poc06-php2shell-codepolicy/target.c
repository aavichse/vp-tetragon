// SPDX-License-Identifier: Apache-2.0
// Private, benign callback fixture for the kernel attachment test.
#include <stddef.h>
#include <string.h>

struct formdata {
	size_t processed;
	char *name;
};

__attribute__((noinline)) void php_session_rfc1867_callback(unsigned int event, void *data)
{
	asm volatile("" : : "r"(event), "r"(data) : "memory");
}

int main(int argc, char **argv)
{
	char progress[] = "PHP_SESSION_UPLOAD_PROGRESS";
	char ordinary[] = "PHP_SESSION_UPLOAD_PROGRESS_OTHER";
	struct formdata field = { 0, ordinary };

	php_session_rfc1867_callback(0, NULL);
	php_session_rfc1867_callback(1, &field);
	field.name = progress;
	php_session_rfc1867_callback(1, &field);
	php_session_rfc1867_callback(5, NULL);
	return argc != 2 || strcmp(progress, argv[1]) ||
	       strcmp(ordinary, "PHP_SESSION_UPLOAD_PROGRESS_OTHER");
}
