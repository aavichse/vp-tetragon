# PoC 4 — Dynamic CodePolicy

A running agent can add an approved build of the VP execution counter using
`tetra tracingpolicy add`. The YAML selects the artifact and executables. The
agent constructs an ordinary Tetragon sensor in memory. Loading a compatible
release needs no compiler, agent rebuild, or restart once the feature is enabled.

## Package and approval

The package contains [policy.yaml](policy.yaml) and `vp_demo.o`, the
execution counter compiled from [vp_demo.c](../../sensors/vp-demo/vp_demo.c).

Build just the custom package from the repository root in the dev container.

```sh
make -C virtual-patching/sensors/vp-demo package
```

The [independent Makefile](../../sensors/vp-demo/Makefile) uses Tetragon's
headers and Clang flags. It writes the compiled object and a manifest with
the computed SHA-256 to `virtual-patching/sensors/vp-demo/build/packages/<digest>/`.
The normal `tetragon-bpf` target builds only Tetragon's own objects.

For an isolated development agent, use this layout in an operator-controlled
directory. The local approval list is separate from the distributed package.

```text
<vp-code-policy-dir>/
  approved.sha256
  <64-character lowercase SHA-256>/
    vp_demo.o
    policy.yaml
```

1. For the initial agent build, run `make LOCAL_CLANG=1 tetragon tetra tetragon-bpf`.
   For each sensor release, review the separate package and compare
   `sha256sum vp_demo.o` in the printed package directory with the approved digest.
2. Copy the resulting `<digest>` directory into the agent's trusted directory.
   An operator records each approved digest on a separate line in
   `approved.sha256` (64 KiB maximum). Only trusted operators should have
   write access to this directory and its contents.
3. Add `--vp-code-policy-dir=<absolute directory>` to the agent's normal
   startup flags. The default empty value disables package loading.
4. From the package directory, submit the manifest. The CLI sends only YAML.
   The object and approval list must be present on the agent host.

```sh
tetra tracingpolicy add policy.yaml
tetra tracingpolicy list
```

With default gRPC domain and pin root, inspect the unsigned 64-bit count at
key zero while the policy is enabled.

```sh
bpftool map dump pinned /sys/fs/bpf/tetragon/grpc:vp-demo-cat/vp_demo/vp_demo_count
```

The same lifecycle commands work for both kinds of policy.

```sh
tetra tracingpolicy disable vp-demo-cat
tetra tracingpolicy enable vp-demo-cat
tetra tracingpolicy delete vp-demo-cat
```

## Contract and lifecycle

- The fork accepts a single `vp.example.org/v1alpha1` CodePolicy document
  with a DNS label as its name. This is a local and gRPC format. It does
  not install a Kubernetes CRD.
- The `vp-demo-exec-v1` ABI fixes the hook to `sched/sched_process_exec`,
  requires `mode: Monitor` and `collectStatistics: true`, and supports
  1–8 ORed selectors. Each has one `matchBinaries` filter with operator
  `In`. Use at most 64 distinct clean absolute paths of up to 255 bytes.
- The [adapter](../../../pkg/sensors/vp/codepolicy.go) checks approval,
  object size (4 MiB maximum), SHA-256, a single tracepoint program
  (up to 4,096 instruction slots), and the four map definitions. These
  checks bound individual resources. They do not establish a CPU quota,
  authenticate the publisher, or prove monitoring behavior. Operator
  review is the trust boundary.
- The [VP handler](../../../pkg/sensors/vp/policy.go) handles CodePolicy
  selectors directly. Each instance owns a counter, path allowlist, and
  per-CPU scratch map. The included heap header also declares an unused
  zero array. This fixture reads the current task's executable directly.
  It has no shared process-map dependency. Kernel BTF, verifier acceptance
  and tracepoint availability are checked during normal sensor loading.
- Both map preparation and program loading use the validated in-memory
  collection spec. Disable unloads the instance. Re-enable reuses its
  snapshot and repopulates private maps. Removing an approval affects
  future admissions and restores. Delete existing instances to revoke
  them. Persistent gRPC policies require their approved packages on restart.
- For a different selection or release, delete and add the policy, or
  add a distinct name for an independent instance. Replacing a file in
  place does not update a running sensor. No atomic replacement or counter
  migration is provided.

See [validation results](results.md) for coverage and the pending kernel test.
