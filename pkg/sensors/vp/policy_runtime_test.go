// SPDX-License-Identifier: Apache-2.0
//go:build linux

package vp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/tetragon/pkg/btf"
	"github.com/cilium/tetragon/pkg/sensors"
)

func TestVPExecChild(t *testing.T) {}

// Set VP_TEST_BPF_LIB to the separate VP build directory on a BPF-capable host.
func TestFilteredRuntime(t *testing.T) {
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
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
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
	data, _ := installTestPackage(t, filepath.Join(lib, "vp_demo.o"))
	for cycle := 0; cycle < 2; cycle++ {
		t.Run(fmt.Sprintf("cycle%d", cycle), func(t *testing.T) {
			testCounterCycle(t, data, pins, executable)
		})
	}
}

func testCounterCycle(t *testing.T, data, pins, executable string) {
	t.Helper()
	makeSensor := func(name, binary string) *sensors.Sensor {
		policy := strings.NewReplacer("vp-demo-cat", name, "/usr/bin/cat", binary).Replace(data)
		s, err := codePolicySensor(policy)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Load(pins); err != nil {
			t.Fatalf("load %s: %v", name, err)
		}
		t.Cleanup(func() {
			if err := s.Unload(true); err != nil {
				t.Errorf("unload: %v", err)
			}
		})
		return s
	}
	matched := makeSensor("matched", executable)
	unmatched := makeSensor("unmatched", "/vp-test-no-such-executable")
	read := func(s *sensors.Sensor) uint64 {
		var value uint64
		if err := s.Maps[0].MapHandle.Lookup(uint32(0), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if read(matched) != 0 || read(unmatched) != 0 {
		t.Fatal("counter did not start at zero")
	}
	for i := 0; i < 5; i++ {
		if err := exec.Command(executable, "-test.run=^TestVPExecChild$").Run(); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command("/bin/true").Run(); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(matched); got != 5 {
		t.Errorf("matched counter=%d, want 5", got)
	}
	if got := read(unmatched); got != 0 {
		t.Errorf("unmatched counter=%d, want 0", got)
	}
}
