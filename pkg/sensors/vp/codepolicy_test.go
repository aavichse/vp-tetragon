// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/server"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

const (
	execExample   = "poc04-dynamic-codepolicy"
	uprobeExample = "poc05-uprobe-codepolicy"
)

func examplePolicy(t *testing.T, poc string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../../virtual-patching/pocs", poc, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func codePolicySensor(data string) (*sensors.Sensor, error) {
	tp, err := tracingpolicy.FromYAML(data)
	if err != nil {
		return nil, err
	}
	wrapped := &server.GRPCTracingPolicy{TracingPolicy: tp}
	loaded, err := sensors.SensorsFromPolicy(wrapped, policyfilter.NoFilterID)
	if err != nil {
		return nil, err
	}
	if len(loaded) != 1 {
		return nil, fmt.Errorf("expected one sensor, got %d", len(loaded))
	}
	return loaded[0].(*sensors.Sensor), nil
}

func TestCodePolicyContract(t *testing.T) {
	data := examplePolicy(t, execExample)
	tp, err := tracingpolicy.FromYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &server.GRPCTracingPolicy{TracingPolicy: tp}
	if mode, err := policyconf.PolicyMode(wrapped); err != nil || mode != policyconf.MonitorOnlyMode {
		t.Fatalf("mode: %v, %v", mode, err)
	}
	if err := policyconf.SetPolicyMode(wrapped, policyconf.EnforceMode); err == nil {
		t.Fatal("accepted enforcement")
	}
	for from, to := range map[string]string{
		"v1alpha1": "v2", "vp-demo-cat": "../invalid", "vp_demo.o": "../vp_demo.o",
		"vp-demo-exec-v1": "unknown", "Monitor": "Enforce", "true": "false",
		"sha256:": "unknown:", "mode: Monitor": "mode: Monitor\n  mode: Monitor",
		"selectors:": "attach: other\n  selectors:", "collectStatistics: true": "collectStatistics: true\n---\n{}",
	} {
		if _, err := tracingpolicy.FromYAML(strings.Replace(data, from, to, 1)); err == nil {
			t.Errorf("accepted %s -> %s", from, to)
		}
	}
	previous := option.Config.VPCodePolicyDir
	t.Cleanup(func() { option.Config.VPCodePolicyDir = previous })
	option.Config.VPCodePolicyDir = ""
	for from, want := range map[string]string{"In": "supports only", "/usr/bin/cat": "absolute path", "unchanged": "disabled"} {
		_, err := codePolicySensor(strings.Replace(data, from, "invalid", 1))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected %s, got %v", want, err)
		}
	}
}

func installTestPackage(t *testing.T, object string) (data, path string) {
	t.Helper()
	raw, err := os.ReadFile(object)
	env := "VP_TEST_BPF_LIB"
	if filepath.Base(object) == "php2shell.o" {
		env = "VP_TEST_PATCH_LIB"
	}
	if os.IsNotExist(err) && os.Getenv(env) == "" {
		t.Skipf("build %s to check CodePolicy packages", object)
	}
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	poc := execExample
	if filepath.Base(object) == tracingpolicy.CodePolicyUprobeObject {
		poc = uprobeExample
	} else if filepath.Base(object) == "php2shell.o" {
		poc = patchExample
	}
	data = examplePolicy(t, poc)
	tp, err := tracingpolicy.FromYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	data = strings.Replace(data, tp.(*tracingpolicy.CodePolicy).SHA256, digest, 1)
	dir := t.TempDir()
	previous := option.Config.VPCodePolicyDir
	t.Cleanup(func() { option.Config.VPCodePolicyDir = previous })
	option.Config.VPCodePolicyDir = dir
	if err := os.Mkdir(filepath.Join(dir, digest), 0700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, digest, filepath.Base(object))
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "approved.sha256"), []byte(digest+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return data, path
}

func TestUprobeContract(t *testing.T) {
	data := examplePolicy(t, uprobeExample)
	if _, err := tracingpolicy.FromYAML(data); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"vp_uprobe.o", "vp_demo.o"},
		{"vp-demo-uprobe-v1", "vp-demo-exec-v1"},
		{"  uprobe:\n    path: /opt/vp-demo/vp_target\n    symbol: vp_hit\n", ""},
		{"/opt/vp-demo/vp_target", "relative"},
		{"/opt/vp-demo/vp_target", "/opt/../target"},
		{"/opt/vp-demo/vp_target", "/"},
		{"vp_hit", ""},
		{"vp_hit", "two symbols"},
		{"vp_hit", strings.Repeat("x", 513)},
		{"vp_hit", "vp_hit\n    offset: 1"},
		{"Monitor", "Enforce"},
	} {
		modified := strings.Replace(data, change[0], change[1], 1)
		if _, err := tracingpolicy.FromYAML(modified); err == nil {
			t.Errorf("accepted %q -> %q", change[0], change[1])
		}
	}
	exec := strings.Replace(examplePolicy(t, execExample), "  selectors:", "  uprobe: {path: /bin/cat, symbol: main}\n  selectors:", 1)
	if _, err := tracingpolicy.FromYAML(exec); err == nil {
		t.Error("exec policy accepted a uprobe")
	}
}

func TestUprobePackage(t *testing.T) {
	data, path := installTestPackage(t, filepath.Join(demoBuildDir(), "vp_uprobe.o"))
	// A library and the executable selected by matchBinaries can differ.
	data = strings.Replace(data, "/opt/vp-demo/vp_target", "/opt/libdemo.so", 1)
	s, err := codePolicySensor(data)
	if err != nil {
		t.Fatal(err)
	}
	p := s.Progs[0]
	want := program.UprobeAttachData{Path: "/opt/libdemo.so", Symbol: "vp_hit"}
	if got, ok := p.AttachData.(*program.UprobeAttachData); !ok || *got != want ||
		p.Type != "uprobe" || p.RetProbe || p.Label != uprobeSection || !p.ErrorFatal {
		t.Fatalf("incorrect uprobe descriptor: %+v", p)
	}
	if validateDemoABI(p.CollectionSpec, demoSection) == nil {
		t.Error("uprobe accepted as exec tracepoint")
	}
	spec := p.CollectionSpec.Copy()
	spec.Programs["vp_demo"].SectionName = "kprobe/vp_demo"
	if validateDemoABI(spec, uprobeSection) == nil {
		t.Error("accepted kernel probe with same BPF program type")
	}
	spec = p.CollectionSpec.Copy()
	spec.Programs["vp_demo"].Type = ebpf.TracePoint
	if validateDemoABI(spec, uprobeSection) == nil {
		t.Error("accepted wrong BPF program type")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.FindPrograms(); err != nil {
		t.Fatalf("uprobe reopened approved object: %v", err)
	}
}

func TestCodePolicyPackage(t *testing.T) {
	data, path := installTestPackage(t, filepath.Join(demoBuildDir(), "vp_demo.o"))
	a, err := codePolicySensor(data)
	if err != nil {
		t.Fatal(err)
	}
	b, err := codePolicySensor(strings.ReplaceAll(data, "cat", "ls"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Domain != server.GrpcDomain || a.Policy != "vp-demo-cat" || b.Policy != "vp-demo-ls" ||
		a.Progs[0].CollectionSpec == nil || a.Progs[0].CollectionSpec == b.Progs[0].CollectionSpec ||
		a.Maps[0] == b.Maps[0] || a.Maps[1] == b.Maps[1] {
		t.Fatal("missing snapshot or incorrect policy isolation")
	}
	spec := a.Progs[0].CollectionSpec.Copy()
	spec.Maps["vp_demo_bins"].KeySize++
	if validateDemoABI(spec, demoSection) == nil {
		t.Fatal("accepted incompatible map layout")
	}
	spec = a.Progs[0].CollectionSpec.Copy()
	spec.Programs["vp_demo"].SectionName = "unexpected"
	if validateDemoABI(spec, demoSection) == nil {
		t.Fatal("accepted incompatible hook")
	}
	checkRejected := func(want string) {
		t.Helper()
		if _, err := codePolicySensor(data); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	checkRejected("SHA-256 mismatch")
	if err := os.Truncate(path, maxObjectBytes+1); err != nil {
		t.Fatal(err)
	}
	checkRejected("at most")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	checkRejected("read CodePolicy artifact")
	if err := os.WriteFile(filepath.Join(option.Config.VPCodePolicyDir, "approved.sha256"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	checkRejected("not approved")
	if err := a.FindPrograms(); err != nil {
		t.Fatalf("validated instance tried to reopen the artifact: %v", err)
	}
}
