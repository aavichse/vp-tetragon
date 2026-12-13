// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"fmt"
	"path"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

const binaryPathSize = 256
const maxBinaries = 64
const demoSection = "tracepoint/sched_process_exec"
const uprobeSection = "uprobe/vp_demo"

type binaryKey [binaryPathSize]byte

type policyHandler struct{}

func init() {
	sensors.RegisterPolicyHandlerAtInit("codepolicy", policyHandler{})
}

// binaryKeys compiles the supported selector subset into an ORed allowlist.
func binaryKeys(selectors []tracingpolicy.CodePolicySelector) ([]binaryKey, error) {
	if len(selectors) < 1 || len(selectors) > 8 {
		return nil, fmt.Errorf("vp_demo requires 1 to 8 selectors")
	}
	seen := make(map[binaryKey]bool)
	var keys []binaryKey
	for _, selector := range selectors {
		if len(selector.MatchBinaries) != 1 {
			return nil, fmt.Errorf("vp_demo requires one matchBinaries filter per selector")
		}
		filter := selector.MatchBinaries[0]
		if filter.Operator != "In" || len(filter.Values) == 0 || len(filter.Values) > maxBinaries {
			return nil, fmt.Errorf("vp_demo supports only matchBinaries In with 1 to %d values", maxBinaries)
		}
		for _, value := range filter.Values {
			if !path.IsAbs(value) || path.Clean(value) != value || value == "/" || len(value) >= binaryPathSize || strings.ContainsRune(value, 0) {
				return nil, fmt.Errorf("vp_demo binary must be a clean absolute path of 1 to %d bytes: %q", binaryPathSize-1, value)
			}
			var key binaryKey
			copy(key[:], value)
			if !seen[key] {
				keys = append(keys, key)
				seen[key] = true
			}
		}
	}
	if len(keys) > maxBinaries {
		return nil, fmt.Errorf("vp_demo supports at most %d distinct binaries per policy", maxBinaries)
	}
	return keys, nil
}

func (policyHandler) PolicyHandler(tp tracingpolicy.TracingPolicy, filterID policyfilter.PolicyID) (sensors.SensorIface, error) {
	cp, ok := tracingpolicy.AsCodePolicy(tp)
	if !ok {
		return nil, nil
	}
	if filterID != policyfilter.NoFilterID || tp.TpNamespace() != "" {
		return nil, fmt.Errorf("CodePolicy does not support namespace or workload filtering")
	}
	keys, err := binaryKeys(cp.Selectors)
	if err != nil {
		return nil, err
	}
	var p *program.Program
	if u := cp.Uprobe; u != nil {
		p = program.Builder(tracingpolicy.CodePolicyUprobeObject, u.Symbol, uprobeSection, "vp_demo", "uprobe")
		p.AttachData = &program.UprobeAttachData{Path: u.Path, Symbol: u.Symbol}
	} else {
		p = program.Builder(tracingpolicy.CodePolicyExecObject, "sched/sched_process_exec", demoSection, "vp_demo", "tracepoint")
	}
	spec, err := approvedObject(cp.SHA256, p.Name, p.Label)
	if err != nil {
		return nil, err
	}
	p.CollectionSpec = spec
	maps := []*program.Map{
		program.MapBuilderSensor("vp_demo_count", p),
		program.MapBuilderSensor("vp_demo_bins", p),
		program.MapBuilderSensor("buffer_heap_map", p),
	}
	p.MapLoad = append(p.MapLoad, &program.MapLoad{
		Name: "vp_demo_bins",
		Load: func(m *ebpf.Map, _ string) error {
			for _, key := range keys {
				if err := m.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
					return err
				}
			}
			return nil
		},
	})
	return sensors.SensorBuilder(tp, "vp_demo", []*program.Program{p}, maps), nil
}
