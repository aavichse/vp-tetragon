// SPDX-License-Identifier: Apache-2.0
//go:build linux

package vp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/tetragon/pkg/btf"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func TestVPExecChild(t *testing.T) {}

// Set VP_TEST_BPF_LIB to the separate VP build directory on a BPF-capable host.
func runtimeSetup(t *testing.T, env string) (string, string) {
	t.Helper()
	lib := os.Getenv(env)
	if lib == "" {
		t.Skipf("set %s to enable privileged kernel validation", env)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	if err := btf.InitCachedBTF(lib, ""); err != nil {
		t.Fatal(err)
	}
	pins, err := os.MkdirTemp("/sys/fs/bpf", "vp-policy-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(pins); err != nil {
			t.Errorf("private pins remain: %v", err)
		}
	})
	return lib, pins
}

func TestFilteredRuntime(t *testing.T) {
	lib, pins := runtimeSetup(t, "VP_TEST_BPF_LIB")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := installTestPackage(t, filepath.Join(lib, "vp_demo.o"))
	for cycle := 0; cycle < 2; cycle++ {
		t.Run(fmt.Sprintf("cycle%d", cycle), func(t *testing.T) {
			testCounterCycle(t, data, pins, executable)
		})
	}
}

func loadCounter(t *testing.T, data, pins string) *sensors.Sensor {
	t.Helper()
	s, err := codePolicySensor(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Load(pins); err != nil {
		t.Fatalf("load %s: %v", s.Policy, err)
	}
	t.Cleanup(func() {
		if err := s.Unload(true); err != nil {
			t.Errorf("unload: %v", err)
		}
	})
	checkCounter(t, s, 0)
	return s
}

func checkCounter(t *testing.T, s *sensors.Sensor, want uint64) {
	t.Helper()
	var value uint64
	if err := s.Maps[0].MapHandle.Lookup(uint32(0), &value); err != nil {
		t.Fatal(err)
	}
	if value != want {
		t.Errorf("%s counter=%d, want %d", s.Policy, value, want)
	}
}

func testCounterCycle(t *testing.T, data, pins, executable string) {
	t.Helper()
	makeSensor := func(name, binary string) *sensors.Sensor {
		policy := strings.NewReplacer("vp-demo-cat", name, "/usr/bin/cat", binary).Replace(data)
		return loadCounter(t, policy, pins)
	}
	matched := makeSensor("matched", executable)
	unmatched := makeSensor("unmatched", "/vp-test-no-such-executable")
	for i := 0; i < 5; i++ {
		if err := exec.Command(executable, "-test.run=^TestVPExecChild$").Run(); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command("/bin/true").Run(); err != nil {
			t.Fatal(err)
		}
	}
	checkCounter(t, matched, 5)
	checkCounter(t, unmatched, 0)
}

func TestUprobeRuntime(t *testing.T) {
	lib, pins := runtimeSetup(t, "VP_TEST_BPF_LIB")
	target, err := filepath.EvalSymlinks(filepath.Join(lib, "vp_target"))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := installTestPackage(t, filepath.Join(lib, "vp_uprobe.o"))
	data = strings.ReplaceAll(data, "/opt/vp-demo/vp_target", target)
	bad, err := codePolicySensor(strings.Replace(data, "symbol: vp_hit", "symbol: missing_symbol", 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Load(pins); !errors.Is(err, link.ErrNoSymbol) {
		if err == nil {
			bad.Unload(true)
		}
		t.Fatalf("expected a missing symbol error, got %v", err)
	}
	if entries, err := os.ReadDir(pins); err != nil || len(entries) != 0 {
		t.Fatalf("failed attachment left pins: %v, %v", entries, err)
	}
	other := strings.NewReplacer("name: vp-demo-uprobe", "name: unrelated", "- "+target, "- /vp-no-match").Replace(data)
	for cycle := 0; cycle < 2; cycle++ {
		t.Run(fmt.Sprintf("cycle%d", cycle), func(t *testing.T) {
			matched := loadCounter(t, data, pins)
			unmatched := loadCounter(t, other, pins)
			if err := exec.Command(target).Run(); err != nil {
				t.Fatal(err)
			}
			checkCounter(t, matched, 3)
			checkCounter(t, unmatched, 0)
		})
	}
}

// TestPatchRuntime confines the write-capable probe to a freshly built fixture.
func TestPatchRuntime(t *testing.T) {
	_, pins := runtimeSetup(t, "VP_TEST_PATCH_LIB")
	target := filepath.Join(t.TempDir(), "callback")
	src := filepath.Join("../../../virtual-patching/pocs", patchExample, "target.c")
	if out, err := exec.Command("cc", "-O2", "-o", target, src).CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %s: %v", out, err)
	}
	data, a := patchPackage(t, target, target)
	writeApprovals(t, a)
	run := func(t *testing.T, first string) {
		t.Helper()
		if err := exec.Command(target, first+"HP_SESSION_UPLOAD_PROGRESS").Run(); err != nil {
			t.Fatalf("expected %s: %v", first, err)
		}
	}
	test := func(t *testing.T, policy string, match bool) {
		s, err := codePolicySensor(policy)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Load(pins); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := s.Unload(true); err != nil {
				t.Error(err)
			}
		})
		conf := filepath.Join(pins, tracingpolicy.PolicyDir(s.Domain, "", s.Policy), policyconf.PolicyConfMapName)
		for i, mode := range []policyconf.Mode{policyconf.MonitorMode, policyconf.EnforceMode, policyconf.MonitorMode} {
			actual, err := policyconf.ModeFromBPFMap(conf)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 && actual != mode {
				t.Fatal("expected initial monitor mode")
			}
			if actual != mode {
				if err := policyconf.SetModeInBPFMap(conf, mode); err != nil {
					t.Fatal(err)
				}
			}
			if mode == policyconf.EnforceMode && match {
				run(t, "X")
			} else {
				run(t, "P")
			}
		}
		want := [6]uint64{}
		if match {
			want[0], want[1] = 3, 1
		}
		for k, n := range want {
			var got uint64
			if err := s.Progs[0].PinMap["vp_stats"].MapHandle.Lookup(uint32(k), &got); err != nil || got != n {
				t.Errorf("stat %d: got %d want %d, err %v", k, got, n, err)
			}
		}
	}
	t.Run("selected", func(t *testing.T) { test(t, data, true) })
	run(t, "P")
	a.Callers = []string{"/no-match"}
	writeApprovals(t, a)
	t.Run("other", func(t *testing.T) { test(t, strings.Replace(data, "- "+target, "- /no-match", 1), false) })
}
