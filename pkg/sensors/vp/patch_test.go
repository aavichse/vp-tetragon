// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

const patchExample = "poc06-php2shell-codepolicy"

func TestPatchContract(t *testing.T) {
	data := examplePolicy(t, patchExample)
	tp, err := tracingpolicy.FromYAML(strings.Replace(data, "  mode: Monitor\n", "", 1))
	if err != nil || tp.(*tracingpolicy.CodePolicy).Mode != "Monitor" {
		t.Fatalf("expected monitor default, got %v, %v", tp, err)
	}
	for _, mode := range []string{"monitor", "enforce"} {
		yaml, err := tracingpolicy.PolicyYAMLSetMode([]byte(data), mode)
		if err != nil {
			t.Fatal(err)
		}
		tp, err := tracingpolicy.FromYAML(string(yaml))
		if err != nil {
			t.Fatal(err)
		}
		cp := tp.(*tracingpolicy.CodePolicy)
		if !cp.CanEnforce() || cp.Artifact != "php2shell.o" || strings.ToLower(cp.Mode) != mode {
			t.Fatal(cp)
		}
	}
	for from, to := range map[string]string{
		"php2shell.o": "../php2shell.o", "vp-uprobe-v1": "vp-demo-uprobe-v1", "mode: Monitor": "mode: Block",
		"symbol:": "offset: 1\n    symbol:", "collectStatistics: true": "collectStatistics: false",
	} {
		if _, err := tracingpolicy.FromYAML(strings.Replace(data, from, to, 1)); err == nil {
			t.Errorf("accepted %s", to)
		}
	}
}

func writeApprovals(t *testing.T, a ...targetApproval) {
	t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(option.Config.VPCodePolicyDir, "approved-targets.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func patchPackage(t *testing.T, target, caller string) (string, targetApproval) {
	t.Helper()
	dir := os.Getenv("VP_TEST_PATCH_LIB")
	if dir == "" {
		dir = "../../../virtual-patching/sensors/php2shell/build"
	}
	data, path := installTestPackage(t, filepath.Join(dir, "php2shell.o"))
	data = strings.NewReplacer("/usr/lib/apache2/modules/libphp8.3.so", target, "/usr/sbin/apache2", caller).Replace(data)
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	return data, targetApproval{ObjectSHA256: filepath.Base(filepath.Dir(path)), TargetSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Path: target, Symbol: "php_session_rfc1867_callback", Callers: []string{caller}}
}

func TestPatchPackage(t *testing.T) {
	data, a := patchPackage(t, "/bin/true", "/usr/bin/example")
	reject := func(policy string) {
		t.Helper()
		if _, err := codePolicySensor(policy); err == nil {
			t.Fatal("accepted unauthorized target")
		}
	}
	reject(data)
	writeApprovals(t, a)
	for from, to := range map[string]string{a.Path: "/bin/false", a.Symbol: "another", a.Callers[0]: "/bin/false"} {
		reject(strings.Replace(data, from, to, 1))
	}
	for _, mode := range []string{"Monitor", "Enforce"} {
		s, err := codePolicySensor(strings.Replace(data, "Monitor", mode, 1))
		if err != nil {
			t.Fatal(err)
		}
		p := s.Progs[0]
		got := p.AttachData.(*program.UprobeAttachData)
		if got.TargetSHA256 != a.TargetSHA256 || got.Address != 0 || got.Symbol != a.Symbol || p.Label != patchSection || len(p.MapLoad) != 2 || len(s.Maps) != 5 || s.Maps[0].Type != program.MapTypePolicy {
			t.Fatalf("incorrect patch sensor %+v", s)
		}
		spec := p.CollectionSpec.Copy()
		spec.Maps["vp_state"].ValueSize++
		if validatePatchABI(spec) == nil {
			t.Fatal("accepted incompatible state")
		}
		spec = p.CollectionSpec.Copy()
		spec.Programs["vp_patch"].SectionName = "kprobe/vp_patch"
		if validatePatchABI(spec) == nil || validateDemoABI(p.CollectionSpec, uprobeSection) == nil {
			t.Fatal("accepted incompatible hook")
		}
	}
	a.FileOffset = new(uint64(0))
	writeApprovals(t, a)
	reject(data)
	*a.FileOffset = 1234
	writeApprovals(t, a)
	s, err := codePolicySensor(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Progs[0].AttachData.(*program.UprobeAttachData); got.Address != 1234 || got.Offset != 0 {
		t.Fatal(got)
	}
	a.ObjectSHA256 = strings.Repeat("0", 64)
	writeApprovals(t, a)
	reject(data)
}
