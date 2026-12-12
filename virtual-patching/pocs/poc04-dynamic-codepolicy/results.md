# Validation results

Checked on 2026-12-12 in the existing Linux amd64 development container
with Go 1.27.3 and Clang 19.1.7, starting from `v1.8.0-4-gbe9723f4e`.

| Check | Result |
| --- | --- |
| `make LOCAL_CLANG=1 tetragon-bpf` and `make LOCAL_CLANG=1 tetragon tetra` | Passed independently of the VP build |
| `make -C virtual-patching/sensors/vp-demo` | Built the two-file CodePolicy package outside Tetragon's BPF output |
| `./tetragon --help` | Shows the new opt-in directory flag |
| `go test ./pkg/sensors/vp -v -count=1` | Contract, real ELF, package, selectors and policy dispatch tests passed. Privileged test skipped. |
| `go test ./pkg/sensors/program ./pkg/option ./pkg/server ./pkg/tracingpolicy -count=1` | Packages passed |
| `go test -tags nok8s ./pkg/sensors/vp ./pkg/tracingpolicy -count=1` | Passed with the original TracingPolicy schemas |
| Formatting and `git diff --check` | Passed |

The rebuilt filtered ELF matched the digest in [policy.yaml](policy.yaml).
The package test uses a temporary approval directory and the gRPC policy
wrapper. It verifies separate descriptors for two policies and rejects
unapproved, missing, oversized, or modified artifacts and incompatible map
and hook definitions. The test exercises descriptor creation without loading
programs into the kernel.

## Pending kernel and agent checks

The development container lacks BPF privileges and the exec tracepoint
mount. No live verifier, attachment, event counts, or cleanup results are
claimed. On an isolated BPF-capable development host with BTF, bpffs,
tracefs and the reviewed filtered fixture, run from the repository root
with the required privileges.

```sh
VP_TEST_BPF_LIB="$PWD/virtual-patching/sensors/vp-demo/build" go test ./pkg/sensors/vp -run '^TestFilteredRuntime$' -v -count=1
```

The test expects five matching executions and zero unrelated matches
for each of two CodePolicy load/unload cycles.
It checks that the temporary pin directory is empty on cleanup.

For end-to-end validation use the [agent instructions](README.md). Add
a second manifest with a different name and `/usr/bin/ls` selected. On a
quiet host with counters initially zero, three cat executions and two ls
executions should yield 3 and 2. Check that removing one leaves the other
counting. Verify disable, re-enable, restart with persisted YAML, rejection
of a modified package, and cleanup after failed attachment. Confirm the
baseline TracingPolicy and process tracker remain active throughout.
