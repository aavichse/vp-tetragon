# SPDX-License-Identifier: Apache-2.0
include ../../../bpf/Makefile.defs

OUT := build
POC := ../../pocs/poc06-php2shell-codepolicy

.PHONY: all package
all: package
package: $(OUT)/php2shell.o $(POC)/policy.yaml
	@set -eu; \
	digest=$$(sha256sum "$<"); digest=$${digest%% *}; \
	dir="$(OUT)/packages/$$digest"; \
	mkdir -p "$$dir"; \
	cp "$<" "$$dir/"; \
	sed 's/^  sha256: .*/  sha256: "'"$$digest"'"/' "$(POC)/policy.yaml" > "$$dir/policy.yaml"; \
	echo "CodePolicy package: $$dir"

$(OUT)/php2shell.o: php2shell.c Makefile ../../../bpf/Makefile.defs
	@mkdir -p $(OUT)
	$(CLANG) $(CLANG_FLAGS) -fdebug-compilation-dir=. -MMD -MP -c $< -o $@

-include $(OUT)/php2shell.d

.PHONY: test
test: $(OUT)/multipart_test
	$<

$(OUT)/multipart_test: multipart_test.c multipart.h ../../../bpf/lib/policy_conf.h Makefile
	@mkdir -p $(OUT)
	$(CLANG) -Wall -Werror -O2 -I../../../bpf/lib $< -o $@
