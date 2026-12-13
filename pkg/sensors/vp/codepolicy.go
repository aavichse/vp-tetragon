// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/tetragon/pkg/option"
)

const maxObjectBytes = 4 << 20

// Only the digest selects a package under the operator-managed directory.
// The handler fixes the object name and section independently of the target path.
func approvedObject(digest, object, section string) (*ebpf.CollectionSpec, error) {
	dir := option.Config.VPCodePolicyDir
	if dir == "" {
		return nil, fmt.Errorf("CodePolicy disabled: --vp-code-policy-dir is unset")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open CodePolicy directory: %w", err)
	}
	defer root.Close()

	approved, err := readPackageFile(root, "approved.sha256", 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read CodePolicy approvals: %w", err)
	}
	found := false
	for line := range strings.Lines(string(approved)) {
		if strings.TrimSpace(line) == digest {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("CodePolicy artifact %s is not approved", digest)
	}
	data, err := readPackageFile(root, filepath.Join(digest, object), maxObjectBytes)
	if err != nil {
		return nil, fmt.Errorf("read CodePolicy artifact: %w", err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return nil, fmt.Errorf("CodePolicy artifact SHA-256 mismatch")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse CodePolicy ELF: %w", err)
	}
	if err := validateDemoABI(spec, section); err != nil {
		return nil, fmt.Errorf("incompatible %s artifact: %w", object, err)
	}
	return spec, nil
}

func readPackageFile(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s must be a regular file of at most %d bytes", name, limit)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	return data, nil
}

func validateDemoABI(spec *ebpf.CollectionSpec, section string) error {
	var typ ebpf.ProgramType
	switch section {
	case demoSection:
		typ = ebpf.TracePoint
	case uprobeSection:
		// Linux uses BPF_PROG_TYPE_KPROBE for uprobes too.
		typ = ebpf.Kprobe
	default:
		return fmt.Errorf("unsupported hook %q", section)
	}
	p := spec.Programs["vp_demo"]
	if len(spec.Programs) != 1 || p == nil || p.Type != typ || p.SectionName != section {
		return fmt.Errorf("expected only vp_demo in %s", section)
	}
	if len(p.Instructions) == 0 || p.Instructions.Size() > 4096*8 {
		return fmt.Errorf("program exceeds the 4096 instruction budget or is empty")
	}
	// bpf_d_path.h includes heap.h, which also declares heap_ro_zero.
	// Both hooks use the per-CPU scratch map and need no shared heap.
	expected := map[string]struct {
		typ                 ebpf.MapType
		key, value, entries uint32
	}{
		"vp_demo_bins":    {ebpf.Hash, binaryPathSize, 1, maxBinaries},
		"vp_demo_count":   {ebpf.Array, 4, 8, 1},
		"buffer_heap_map": {ebpf.PerCPUArray, 4, 4096 + 256, 1},
		"heap_ro_zero":    {ebpf.Array, 4, 26232, 1},
	}
	for name, want := range expected {
		m := spec.Maps[name]
		if m == nil || m.Type != want.typ || m.KeySize != want.key || m.ValueSize != want.value ||
			m.MaxEntries != want.entries || m.Flags != 0 || m.Pinning != ebpf.PinNone {
			return fmt.Errorf("unexpected or missing map %s", name)
		}
	}
	if len(spec.Maps) != len(expected) {
		return fmt.Errorf("unexpected maps in execution counter: %v", spec.Maps)
	}
	return nil
}
