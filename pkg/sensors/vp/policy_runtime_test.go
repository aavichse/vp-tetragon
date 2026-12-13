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
	"github.com/cilium/tetragon/pkg/sensors"
)

func TestVPExecChild(t *testing.T) {}

// Set VP_TEST_BPF_LIB to the separate VP build directory on a BPF-capable host.
func runtimeSetup(t *testing.T) (string, string) {
	t.Helper()
	lib := os.Getenv("VP_TEST_BPF_LIB")
	if lib == "" {
		t.Skip("set VP_TEST_BPF_LIB to enable privileged kernel validation")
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
	lib, pins := runtimeSetup(t)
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
	lib, pins := runtimeSetup(t)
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
