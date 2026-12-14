// SPDX-License-Identifier: Apache-2.0
package program

import (
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerifiedUprobeTarget(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("unsupported target architecture")
	}
	raw, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(path, raw, 0700); err != nil {
		t.Fatal(err)
	}
	data := &UprobeAttachData{Path: path, TargetSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	f, err := openVerifiedTarget(data)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	obj, err := elf.NewFile(f)
	if err != nil {
		t.Fatal(err)
	}
	data.Address = obj.Section(".text").Offset
	check := func(want bool) {
		t.Helper()
		fd, err := openVerifiedTarget(data)
		if fd != nil {
			fd.Close()
		}
		if (err == nil) != want {
			t.Fatalf("want success %t, got %v", want, err)
		}
	}
	check(true)
	data.Address = uint64(len(raw) + 1)
	check(false)
	data.Address = 0
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed"), 0700); err != nil {
		t.Fatal(err)
	}
	check(false)
	st, err := os.Stat(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil || st.Size() != int64(len(raw)) {
		t.Fatalf("lost verified inode: %v", err)
	}
}
