# SPDX-License-Identifier: Apache-2.0
# Share Tetragon's compiler settings and headers, without its object targets.
include ../../../bpf/Makefile.defs

OUT := build
POLICY := ../../pocs/poc04-dynamic-codepolicy/policy.yaml
OBJECT := $(OUT)/vp_demo.o

.PHONY: all package clean
all: package

# A build never adds its own digest to the operator's approval list.
package: $(OBJECT) $(POLICY)
	@set -eu; \
	digest=$$(sha256sum "$(OBJECT)"); digest=$${digest%% *}; \
	dir="$(OUT)/packages/$$digest"; \
	mkdir -p "$$dir"; \
	cp "$(OBJECT)" "$$dir/vp_demo.o"; \
	sed 's/^  sha256: .*/  sha256: "'"$$digest"'"/' "$(POLICY)" > "$$dir/policy.yaml"; \
	echo "CodePolicy package: $$dir"

$(OUT)/%.o: %.c Makefile ../../../bpf/Makefile.defs
	@mkdir -p $(OUT)
	$(CLANG) $(CLANG_FLAGS) -fdebug-compilation-dir=. -MMD -MP -c $< -o $@

-include $(OBJECT:.o=.d)

clean:
	rm -rf -- build
