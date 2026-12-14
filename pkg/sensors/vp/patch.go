// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

const bpfReadOnlyProg = 1 << 7 // BPF_F_RDONLY_PROG
const patchSection = "uprobe/vp_patch"

// An enforcement-capable artifact must be approved for a particular ELF and
// entry point even in Monitor mode, since the mode can change after attach.
type targetApproval struct {
	DebugSHA256  string                                   `json:"debugSHA256,omitempty"`
	Fields       map[string]tracingpolicy.CodePolicyField `json:"fields,omitempty"`
	ObjectSHA256 string                                   `json:"objectSHA256"`
	TargetSHA256 string                                   `json:"targetSHA256"`
	Path         string                                   `json:"path"`
	Symbol       string                                   `json:"symbol"`
	FileOffset   *uint64                                  `json:"fileOffset,omitempty"`
	Callers      []string                                 `json:"callers"`
}

func patchPrograms(cp *tracingpolicy.CodePolicy, keys []binaryKey, spec *ebpf.CollectionSpec) ([]*program.Program, error) {
	root, err := os.OpenRoot(option.Config.VPCodePolicyDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := readPackageFile(root, "approved-targets.json", 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read target approvals: %w", err)
	}
	var approvals []targetApproval
	if err := json.Unmarshal(data, &approvals, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("parse target approvals: %w", err)
	}
	targets, err := selectTargets(cp, keys, approvals)
	if err != nil {
		return nil, err
	}
	var programs []*program.Program
	for i, a := range targets {
		offset, constants, err := resolveLayout(root, a, cp.Uprobe, spec)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", a.Path, err)
		}
		p := program.Builder(cp.Artifact, a.Symbol, patchSection, fmt.Sprintf("vp_patch_%d", i), "uprobe")
		p.CollectionSpec = spec
		p.RewriteConstants = constants
		p.AttachData = &program.UprobeAttachData{Path: a.Path, Symbol: a.Symbol, Address: offset, TargetSHA256: a.TargetSHA256}
		programs = append(programs, p)
	}
	return programs, nil
}

func validatePatchABI(spec *ebpf.CollectionSpec) error {
	p := spec.Programs["vp_patch"]
	if len(spec.Programs) != 1 || p == nil || p.Type != ebpf.Kprobe || p.SectionName != patchSection || len(p.Instructions) == 0 || p.Instructions.Size() > 4096*8 {
		return fmt.Errorf("expected only vp_patch in %s with 1-4096 instructions", patchSection)
	}
	if ro := spec.Maps[".rodata"]; ro != nil {
		if ro.Type != ebpf.Array || ro.MaxEntries != 1 || ro.KeySize != 4 || ro.ValueSize > 64 || ro.Flags != bpfReadOnlyProg || ro.Pinning != ebpf.PinNone {
			return fmt.Errorf("unexpected patch constants: %v", ro)
		}
		spec = spec.Copy()
		delete(spec.Maps, ".rodata")
	}
	return validateMaps(spec, map[string]mapLayout{
		"vp_bins":                    {ebpf.Hash, binaryPathSize, 1, maxBinaries},
		"vp_state":                   {ebpf.LRUHash, 8, 8, 4096},
		"vp_stats":                   {ebpf.Array, 4, 8, 6},
		policyconf.PolicyConfMapName: {ebpf.Array, 4, 1, 1},
		"buffer_heap_map":            {ebpf.PerCPUArray, 4, 4096 + 256, 1},
		"heap_ro_zero":               {ebpf.Array, 4, 26232, 1},
	})
}

func patchSensor(tp tracingpolicy.TracingPolicy, cp *tracingpolicy.CodePolicy, spec *ebpf.CollectionSpec, keys []binaryKey) (*sensors.Sensor, error) {
	if err := validatePatchABI(spec); err != nil {
		return nil, fmt.Errorf("incompatible %s artifact: %w", cp.Artifact, err)
	}
	programs, err := patchPrograms(cp, keys, spec)
	if err != nil {
		return nil, err
	}
	// All targets use the same policy maps. Initialize them before the first attach.
	p := programs[0]
	maps := []*program.Map{
		program.MapBuilderPolicy(policyconf.PolicyConfMapName, programs...),
		program.MapBuilderSensor("vp_bins", programs...),
		program.MapBuilderSensor("vp_state", programs...),
		program.MapBuilderSensor("vp_stats", programs...),
		program.MapBuilderSensor("buffer_heap_map", programs...),
	}
	mode, err := policyconf.ParseMode(strings.ToLower(cp.Mode))
	if err != nil {
		return nil, err
	}
	p.MapLoad = append(p.MapLoad, &program.MapLoad{Name: policyconf.PolicyConfMapName, Load: func(m *ebpf.Map, _ string) error {
		return m.Update(uint32(0), policyconf.PolicyConf{Mode: mode}, ebpf.UpdateAny)
	}})
	loadBinaries(p, "vp_bins", keys)
	return sensors.SensorBuilder(tp, "vp_patch", programs, maps), nil
}
