// SPDX-License-Identifier: Apache-2.0
//go:build linux

package vp

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func TestDiscoverTargets(t *testing.T) {
	old := option.Config.ProcFS
	option.Config.ProcFS = t.TempDir()
	t.Cleanup(func() { option.Config.ProcFS = old })
	data, a := patchPackage(t, "/bin/true", "/usr/bin/example")
	b := a
	b.Path = "/bin/false"
	b.TargetSHA256 = fixtureDigest(t, b.Path)
	writeApprovals(t, a, b)
	data = strings.Replace(data, "path: /bin/true\n    symbol: "+a.Symbol, "discover: true", 1)
	if _, err := codePolicySensor(data); err == nil {
		t.Fatal("accepted empty discovery")
	}
	for i, caller := range []string{"/usr/bin/example", "/bin/other"} {
		dir := filepath.Join(option.Config.ProcFS, fmt.Sprint(i+1))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(caller, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		paths := []string{a.Path, a.Path, b.Path + " (deleted)"}
		if i == 1 {
			paths = []string{b.Path}
		}
		var lines string
		for _, p := range paths {
			lines += "123-456 r-xp 0000 01:01 23 " + p + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, "maps"), []byte(lines), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := codePolicySensor(data)
	if err != nil || len(s.Progs) != 1 || s.Progs[0].AttachData.(*program.UprobeAttachData).Path != a.Path {
		t.Fatalf("unexpected discovery %v %v", s, err)
	}
	if err := os.WriteFile(filepath.Join(option.Config.ProcFS, "1", "maps"), []byte("123-456 r-xp 0000 01:01 23 /bin/true\n456-789 r-xp 0000 01:01 24 /bin/false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err = codePolicySensor(data)
	if err != nil || len(s.Progs) != 2 || s.Progs[0].PinName == s.Progs[1].PinName || s.Progs[0].PinMap["policy_conf"] != s.Progs[1].PinMap["policy_conf"] {
		t.Fatalf("multi-target: %v %v", s, err)
	}
	if _, err := codePolicySensor(strings.Replace(data, "discover: true", "discover: true\n    path: /bin/true", 1)); err == nil {
		t.Fatal("accepted conflicting discovery")
	}
}

func fixtureDigest(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func TestResolveUserspaceLayout(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "fixture")
	debug := target + ".debug"
	run := func(cmd string, args ...string) {
		t.Helper()
		if _, err := exec.LookPath(cmd); err != nil {
			t.Skip(err)
		}
		if out, err := exec.Command(cmd, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %s %v", cmd, out, err)
		}
	}
	run("cc", "-g", "-Wl,--build-id", "-o", target, filepath.Join("../../../virtual-patching/pocs", patchExample, "target.c"))
	fields := map[string]tracingpolicy.CodePolicyField{"vp_offset_name": {Struct: "formdata", Member: "name"}}
	data, a := patchPackage(t, target, target)
	a.Fields = fields
	writeApprovals(t, a)
	check := func(data string, off uint32) uint64 {
		t.Helper()
		s, err := codePolicySensor(data)
		if err != nil {
			t.Fatal(err)
		}
		p := s.Progs[0]
		if got := p.RewriteConstants["vp_offset_name"]; got != off {
			t.Fatalf("offset %v want %d", got, off)
		}
		if err := p.CollectionSpec.Copy().Variables["vp_offset_name"].Set(off); err != nil {
			t.Fatal(err)
		}
		return p.AttachData.(*program.UprobeAttachData).Address
	}
	reject := func(data string) {
		t.Helper()
		if _, err := codePolicySensor(data); err == nil {
			t.Fatal("accepted incompatible metadata")
		}
	}
	check(data, 8)
	run("objcopy", "--only-keep-debug", target, debug)
	run("strip", "--strip-all", target)
	a.TargetSHA256 = fixtureDigest(t, target)
	writeApprovals(t, a)
	reject(data)
	a.DebugSHA256 = fixtureDigest(t, debug)
	side := filepath.Join(option.Config.VPCodePolicyDir, a.TargetSHA256+".debug")
	if err := os.Rename(debug, side); err != nil {
		t.Fatal(err)
	}
	writeApprovals(t, a)
	off := check(data, 8)
	if off == 0 {
		t.Fatal("missing stripped symbol offset")
	}
	a.DebugSHA256 = strings.Repeat("0", 64)
	writeApprovals(t, a)
	reject(data)
	a.DebugSHA256 = ""
	a.FileOffset = &off
	fields["vp_offset_name"] = tracingpolicy.CodePolicyField{Struct: "formdata", Member: "name", Offset: new(uint32(16))}
	writeApprovals(t, a)
	manual := strings.Replace(data, "symbol: "+a.Symbol, fmt.Sprintf("fileOffset: %d\n    fields:\n      vp_offset_name: {struct: formdata, member: name, offset: 16}", off), 1)
	if check(manual, 16) != off {
		t.Fatal("wrong manual offset")
	}
	reject(strings.Replace(manual, "offset: 16", "offset: 8", 1))
	reject(strings.Replace(manual, fmt.Sprintf("fileOffset: %d", off), "fileOffset: 1", 1))
	reject(strings.Replace(manual, "member: name", "member: missing", 1))
}
