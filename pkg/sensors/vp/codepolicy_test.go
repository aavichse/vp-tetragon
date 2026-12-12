// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/server"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func examplePolicy(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../../virtual-patching/pocs/poc04-dynamic-codepolicy/policy.yaml")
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
	data := examplePolicy(t)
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
	if os.IsNotExist(err) && os.Getenv("VP_TEST_BPF_LIB") == "" {
		t.Skip("run make -C virtual-patching/sensors/vp-demo to check CodePolicy packages")
	}
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	data = examplePolicy(t)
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
	path = filepath.Join(dir, digest, "vp_demo.o")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "approved.sha256"), []byte(digest+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return data, path
}

func TestCodePolicyPackage(t *testing.T) {
	data, path := installTestPackage(t, filepath.Join(vpBuildDir, "vp_demo.o"))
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
	if validateDemoABI(spec) == nil {
		t.Fatal("accepted incompatible map layout")
	}
	spec = a.Progs[0].CollectionSpec.Copy()
	spec.Programs["vp_demo"].SectionName = "unexpected"
	if validateDemoABI(spec) == nil {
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
