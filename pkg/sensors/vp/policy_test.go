// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func binarySelectors(paths ...string) []tracingpolicy.CodePolicySelector {
	return []tracingpolicy.CodePolicySelector{{
		MatchBinaries: []tracingpolicy.CodePolicyBinarySelector{{Operator: "In", Values: paths}},
	}}
}

func TestBinaryKeys(t *testing.T) {
	spec := binarySelectors("/usr/bin/cat", "/usr/bin/cat")
	spec = append(spec, binarySelectors("/usr/bin/true")...)
	keys, err := binaryKeys(spec)
	if err != nil || len(keys) != 2 || string(keys[0][:13]) != "/usr/bin/cat\x00" {
		t.Fatalf("incorrect deduplicated OR allowlist: %v, %v", keys, err)
	}
	for _, value := range []string{"", "cat", "/", "/usr/../bin/cat", "/usr/bin/cat\x00", "/" + strings.Repeat("x", 255)} {
		if _, err := binaryKeys(binarySelectors(value)); err == nil {
			t.Errorf("accepted invalid binary %q", value)
		}
	}
	if _, err := binaryKeys(binarySelectors("/" + strings.Repeat("x", 254))); err != nil {
		t.Fatalf("rejected maximum path length: %v", err)
	}
	for _, invalid := range [][]tracingpolicy.CodePolicySelector{
		nil, {{}}, binarySelectors(),
		{{MatchBinaries: []tracingpolicy.CodePolicyBinarySelector{{Operator: "NotIn", Values: []string{"/bin/cat"}}}}},
	} {
		if _, err := binaryKeys(invalid); err == nil {
			t.Errorf("accepted invalid selectors %+v", invalid)
		}
	}
	var paths []string
	for i := 0; i < maxBinaries; i++ {
		paths = append(paths, fmt.Sprintf("/bin/test%d", i))
	}
	if _, err := binaryKeys(append(binarySelectors(paths...), binarySelectors("/bin/extra")...)); err == nil {
		t.Fatal("accepted too many distinct binaries across selectors")
	}
}

func TestCodePolicyDispatch(t *testing.T) {
	handler := policyHandler{}
	s, err := handler.PolicyHandler(&tracingpolicy.GenericTracingPolicy{}, policyfilter.NoFilterID)
	if err != nil || s != nil {
		t.Fatalf("ordinary TracingPolicy handled by VP: %v, %v", s, err)
	}
	tp, err := tracingpolicy.FromYAML(examplePolicy(t, execExample))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handler.PolicyHandler(tp, policyfilter.PolicyID(1)); err == nil {
		t.Fatal("accepted workload filter")
	}
}

func demoBuildDir() string {
	if dir := os.Getenv("VP_TEST_BPF_LIB"); dir != "" {
		return dir
	}
	return "../../../virtual-patching/sensors/vp-demo/build"
}

func TestFilteredObject(t *testing.T) {
	object := filepath.Join(demoBuildDir(), "vp_demo.o")
	if _, err := os.Stat(object); os.IsNotExist(err) {
		t.Skip("run make -C virtual-patching/sensors/vp-demo to check the object")
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	bins := spec.Maps["vp_demo_bins"]
	if bins == nil || bins.KeySize != binaryPathSize || bins.ValueSize != 1 || bins.MaxEntries != maxBinaries {
		t.Fatalf("BPF/Go allowlist ABI mismatch: %+v", bins)
	}
	if spec.Maps["vp_demo_count"].ValueSize != 8 {
		t.Fatal("counter ABI mismatch")
	}
	if spec.Programs["vp_demo"].SectionName != "tracepoint/sched_process_exec" {
		t.Fatal("wrong hook")
	}
	if err := validateDemoABI(spec, demoSection); err != nil {
		t.Fatal(err)
	}
}
