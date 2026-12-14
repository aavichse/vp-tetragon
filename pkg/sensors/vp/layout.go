// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"bytes"
	"crypto/sha256"
	"debug/dwarf"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func validDigest(s string) bool {
	d, err := hex.DecodeString(s)
	return err == nil && len(d) == sha256.Size && strings.ToLower(s) == s
}

func checkedELF(f *os.File, digest string) (*elf.File, error) {
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, fmt.Errorf("SHA-256 mismatch for %s", f.Name())
	}
	return elf.NewFile(f)
}

// A separate debug file must be approved by digest and belong to this build.
func matchingBuild(a, b *elf.File) bool {
	x, y := a.Section(".note.gnu.build-id"), b.Section(".note.gnu.build-id")
	if x == nil || y == nil || a.Machine != b.Machine || a.Class != b.Class {
		return false
	}
	first, e1 := x.Data()
	second, e2 := y.Data()
	return e1 == nil && e2 == nil && len(first) > 16 && bytes.Equal(first, second)
}

func debugSymbolOffset(target, debug *elf.File, name string) (uint64, error) {
	syms, err := debug.Symbols()
	if err != nil {
		return 0, err
	}
	var offset uint64
	for _, sym := range syms {
		if sym.Name != name || elf.ST_TYPE(sym.Info) != elf.STT_FUNC || sym.Section == elf.SHN_UNDEF {
			continue
		}
		for _, ph := range target.Progs {
			if ph.Type != elf.PT_LOAD || ph.Flags&elf.PF_X == 0 || sym.Value < ph.Vaddr || sym.Value-ph.Vaddr >= ph.Filesz {
				continue
			}
			off := ph.Off + (sym.Value - ph.Vaddr)
			if offset != 0 && offset != off {
				return 0, fmt.Errorf("ambiguous debug symbol %s", name)
			}
			offset = off
		}
	}
	if offset == 0 {
		return 0, fmt.Errorf("missing executable debug symbol %s", name)
	}
	return offset, nil
}

func unwrapType(t dwarf.Type) dwarf.Type {
	for {
		switch v := t.(type) {
		case *dwarf.TypedefType:
			t = v.Type
		case *dwarf.QualType:
			t = v.Type
		default:
			return t
		}
	}
}

func pointerOffset(d *dwarf.Data, field tracingpolicy.CodePolicyField) (uint32, error) {
	r := d.Reader()
	var offset int64 = -1
	for {
		entry, err := r.Next()
		if err != nil {
			return 0, err
		}
		if entry == nil {
			break
		}
		if entry.Tag != dwarf.TagStructType && entry.Tag != dwarf.TagTypedef || entry.Val(dwarf.AttrName) != field.Struct {
			continue
		}
		typ, err := d.Type(entry.Offset)
		if err != nil {
			return 0, err
		}
		st, ok := unwrapType(typ).(*dwarf.StructType)
		if !ok || st.Incomplete || st.Kind != "struct" {
			continue
		}
		for _, f := range st.Field {
			if f.Name != field.Member {
				continue
			}
			ptr, ok := unwrapType(f.Type).(*dwarf.PtrType)
			if !ok || ptr.Size() != 8 || f.ByteOffset < 0 || f.ByteOffset+8 > st.Size() || offset >= 0 && offset != f.ByteOffset {
				return 0, fmt.Errorf("incompatible or ambiguous pointer %s.%s", field.Struct, field.Member)
			}
			offset = f.ByteOffset
		}
	}
	if offset < 0 || offset > 4096 {
		return 0, fmt.Errorf("missing or out-of-range pointer %s.%s", field.Struct, field.Member)
	}
	return uint32(offset), nil
}

// Only operator-declared bindings may change the reviewed object's constants.
// A manual YAML offset is an assertion, never an override of the trusted value.
func resolveLayout(root *os.Root, a targetApproval, u *tracingpolicy.CodePolicyUprobe, p *ebpf.CollectionSpec) (uint64, map[string]any, error) {
	var address uint64
	if a.FileOffset != nil {
		address = *a.FileOffset
	}
	for k, f := range u.Fields {
		approved, ok := a.Fields[k]
		if !ok || approved.Struct != f.Struct || approved.Member != f.Member {
			return 0, nil, fmt.Errorf("unapproved field %s", k)
		}
	}
	needDWARF := false
	for _, f := range a.Fields {
		if f.Offset == nil {
			needDWARF = true
		}
	}
	var d *dwarf.Data
	if needDWARF || a.DebugSHA256 != "" {
		file, err := os.Open(a.Path)
		if err != nil {
			return 0, nil, err
		}
		defer file.Close()
		target, err := checkedELF(file, a.TargetSHA256)
		if err != nil {
			return 0, nil, err
		}
		debug := target
		if a.DebugSHA256 != "" {
			if !validDigest(a.DebugSHA256) {
				return 0, nil, fmt.Errorf("invalid debug digest")
			}
			side, err := root.Open(a.TargetSHA256 + ".debug")
			if err != nil {
				return 0, nil, err
			}
			defer side.Close()
			debug, err = checkedELF(side, a.DebugSHA256)
			if err != nil {
				return 0, nil, err
			}
			if !matchingBuild(target, debug) {
				return 0, nil, fmt.Errorf("debug build ID mismatch")
			}
			if address == 0 {
				address, err = debugSymbolOffset(target, debug, a.Symbol)
				if err != nil {
					return 0, nil, err
				}
			}
		}
		if needDWARF {
			d, err = debug.DWARF()
			if err != nil {
				return 0, nil, fmt.Errorf("read DWARF: %w", err)
			}
		}
	}
	constants := map[string]any{}
	for k, f := range a.Fields {
		v := p.Variables[k]
		if !strings.HasPrefix(k, "vp_offset_") || v == nil || !v.Constant() || v.Size() != 4 || f.Struct == "" || f.Member == "" {
			return 0, nil, fmt.Errorf("invalid field binding %s", k)
		}
		var off uint32
		if f.Offset != nil {
			off = *f.Offset
		} else {
			var err error
			off, err = pointerOffset(d, f)
			if err != nil {
				return 0, nil, err
			}
		}
		if want := u.Fields[k].Offset; off > 4096 || want != nil && *want != off {
			return 0, nil, fmt.Errorf("invalid or conflicting offset for %s", k)
		}
		constants[k] = off
	}
	return address, constants, nil
}
