// SPDX-License-Identifier: Apache-2.0
package program

import (
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"runtime"
)

func openVerifiedTarget(data *UprobeAttachData) (*os.File, error) {
	f, err := os.Open(data.Path)
	if err != nil {
		return nil, err
	}
	if err := verifyTarget(f, data); err != nil {
		f.Close()
		return nil, fmt.Errorf("verify uprobe target %s: %w", data.Path, err)
	}
	return f, nil
}

func verifyTarget(f *os.File, data *UprobeAttachData) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("expected regular file")
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != data.TargetSHA256 {
		return fmt.Errorf("SHA-256 mismatch")
	}
	obj, err := elf.NewFile(f)
	if err != nil {
		return err
	}
	defer obj.Close()
	if obj.Class != elf.ELFCLASS64 || !(runtime.GOARCH == "amd64" && obj.Machine == elf.EM_X86_64 || runtime.GOARCH == "arm64" && obj.Machine == elf.EM_AARCH64) {
		return fmt.Errorf("unsupported target architecture %s", obj.Machine)
	}
	if data.Address == 0 {
		return nil
	}
	for _, ph := range obj.Progs {
		if ph.Type == elf.PT_LOAD && ph.Flags&elf.PF_X != 0 && data.Address >= ph.Off && data.Address-ph.Off < ph.Filesz && data.Address < uint64(st.Size()) {
			return nil
		}
	}
	return fmt.Errorf("approved offset %#x outside executable segments", data.Address)
}
