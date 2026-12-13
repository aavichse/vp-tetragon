# SPDX-License-Identifier: Apache-2.0
# Share Tetragon's compiler settings and headers, without its object targets.
include ../../../bpf/Makefile.defs

OUT := build
EXEC := ../../pocs/poc04-dynamic-codepolicy
UPROBE := ../../pocs/poc05-uprobe-codepolicy

.PHONY: all package uprobe clean
all: package

# A build never adds its own digest to the operator's approval list.
package: $(OUT)/vp_demo.o $(EXEC)/policy.yaml
uprobe: $(OUT)/vp_uprobe.o $(UPROBE)/policy.yaml $(OUT)/vp_target
package uprobe:
	@set -eu; \
	digest=$$(sha256sum "$<"); digest=$${digest%% *}; \
	dir="$(OUT)/packages/$$digest"; \
	mkdir -p "$$dir"; \
	cp "$<" "$$dir/"; \
	sed 's/^  sha256: .*/  sha256: "'"$$digest"'"/' "$(filter %.yaml,$^)" > "$$dir/policy.yaml"; \
	echo "CodePolicy package: $$dir"

$(OUT)/vp_target: $(UPROBE)/target.c Makefile
	@mkdir -p $(OUT)
	$(CC) -Wall -Werror -O2 -o $@ $<

$(OUT)/vp_uprobe.o: CLANG_FLAGS += -DVP_UPROBE
$(OUT)/vp_demo.o $(OUT)/vp_uprobe.o: vp_demo.c Makefile ../../../bpf/Makefile.defs
	@mkdir -p $(OUT)
	$(CLANG) $(CLANG_FLAGS) -fdebug-compilation-dir=. -MMD -MP -c $< -o $@

-include $(OUT)/vp_demo.d $(OUT)/vp_uprobe.d

clean:
	rm -rf -- build
