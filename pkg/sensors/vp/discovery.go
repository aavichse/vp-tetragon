// SPDX-License-Identifier: Apache-2.0
package vp

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// Inspect mappings only for selected executables. Paths outside the operator's
// approval list never become attachment targets.
func mappedTargets(proc string, callers []string) (map[string]bool, error) {
	if proc == "" {
		proc = "/proc"
	}
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, entry := range entries {
		if _, err := strconv.ParseUint(entry.Name(), 10, 32); err != nil {
			continue
		}
		dir := filepath.Join(proc, entry.Name())
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil || !slices.Contains(callers, exe) {
			continue
		}
		maps, err := os.Open(filepath.Join(dir, "maps"))
		if os.IsNotExist(err) {
			continue
		} // Worker exited during the scan.
		if err != nil {
			return nil, fmt.Errorf("discover %s: %w", exe, err)
		}
		sc := bufio.NewScanner(maps)
		for sc.Scan() {
			line := sc.Text()
			i := strings.IndexByte(line, '/')
			if i < 0 || strings.HasSuffix(line, " (deleted)") {
				continue
			}
			parts := strings.Fields(line[:i])
			if len(parts) == 5 && strings.Contains(parts[1], "x") {
				found[line[i:]] = true
			}
		}
		maps.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return found, nil
}

func selectTargets(cp *tracingpolicy.CodePolicy, keys []binaryKey, approvals []targetApproval) ([]targetApproval, error) {
	u := cp.Uprobe
	var callers []string
	for _, key := range keys {
		callers = append(callers, strings.TrimRight(string(key[:]), "\x00"))
	}
	var mapped map[string]bool
	if u.Discover {
		var err error
		mapped, err = mappedTargets(option.Config.ProcFS, callers)
		if err != nil {
			return nil, err
		}
	}
	var selected []targetApproval
	seen := map[string]bool{}
	for _, a := range approvals {
		if a.ObjectSHA256 != cp.SHA256 || (u.Symbol != "" && a.Symbol != u.Symbol) {
			continue
		}
		if u.Discover && !mapped[a.Path] || !u.Discover && a.Path != u.Path {
			continue
		}
		if seen[a.Path] || a.Symbol == "" {
			return nil, fmt.Errorf("missing or ambiguous approved symbol for %s", a.Path)
		}
		seen[a.Path] = true
		for _, caller := range callers {
			if !slices.Contains(a.Callers, caller) {
				return nil, fmt.Errorf("caller %s not approved for %s", caller, a.Path)
			}
		}
		if u.FileOffset != nil && (a.FileOffset == nil || *a.FileOffset != *u.FileOffset) {
			return nil, fmt.Errorf("fileOffset not approved for %s", a.Path)
		}
		if a.FileOffset != nil && *a.FileOffset == 0 {
			return nil, fmt.Errorf("approved file offset must be positive")
		}
		if !validDigest(a.TargetSHA256) {
			return nil, fmt.Errorf("invalid approved target SHA-256 for %s", a.Path)
		}
		selected = append(selected, a)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no matching approved target for %s:%s", u.Path, u.Symbol)
	}
	if len(selected) > 16 {
		return nil, fmt.Errorf("more than 16 matching targets")
	}
	return selected, nil
}
