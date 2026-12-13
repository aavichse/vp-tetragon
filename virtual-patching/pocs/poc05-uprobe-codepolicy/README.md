# PoC 5 — Count user-space function calls with CodePolicy

PoC5 attaches one entry uprobe per policy to a named function in an executable
or shared library. The [example policy](policy.yaml) counts calls to `vp_hit`
from [vp_target](target.c). Each run of the target calls the function three
times. The counter records no arguments, return values or per-call events.

## Build and run the example

Use a Linux development host with BTF, bpffs, tracefs, uprobes and permission
to load BPF programs. Build from the repository root in the dev container.

```sh
make LOCAL_CLANG=1 tetragon tetra tetragon-bpf
make -C virtual-patching/sensors/vp-demo uprobe
```

The second command creates `build/vp_target` and a separate package under
`virtual-patching/sensors/vp-demo/build/packages/<digest>/`. It prints the
package path. The package contains `vp_uprobe.o` and a generated `policy.yaml`
with the digest for this build. Compiler versions can change the digest.

On the test host, install the target and identify the package from the
repository root.

```sh
build="$PWD/virtual-patching/sensors/vp-demo/build"
install -D -m 0755 "$build/vp_target" /opt/vp-demo/vp_target
digest=$(sha256sum "$build/vp_uprobe.o" | cut -d ' ' -f 1)
package="$build/packages/$digest"
sha256sum "$package/vp_uprobe.o"
```

Follow the [PoC4 approval procedure](../poc04-dynamic-codepolicy/README.md#package-and-approval).
After review, place the package directory under the agent's trusted root,
for example `/opt/vp-demo/packages/<digest>/`, and record the approved digest
on its own line in `/opt/vp-demo/packages/approved.sha256`. The build leaves
the approval list alone. Restrict writes to the trusted root and access to
the agent socket to trusted operators. Approval covers the BPF object. The
operator submitting YAML chooses the target file, symbol and callers.

Start the rebuilt agent once on an isolated host. Use an existing protected
socket directory and adjust the paths for your setup.

```sh
./tetragon --bpf-lib="$PWD/bpf/objs" \
  --vp-code-policy-dir=/opt/vp-demo/packages \
  --server-address=unix:///run/tetragon.sock
```

In the shell where you set `package`, load the generated manifest. The
default pin root and gRPC domain give the following counter path.

```sh
tp() { ./tetra --server-address=unix:///run/tetragon.sock tracingpolicy "$@"; }
tp add "$package/policy.yaml"
tp list
pin=/sys/fs/bpf/tetragon/grpc:vp-demo-uprobe/vp_demo/vp_demo_count
bpftool map dump pinned "$pin"
/opt/vp-demo/vp_target
bpftool map dump pinned "$pin"
tp disable vp-demo-uprobe
tp enable vp-demo-uprobe
bpftool map dump pinned "$pin"
tp delete vp-demo-uprobe
```

The value at key zero should go from 0 to 3, then reset to 0 on re-enable.
`tp list` reports lifecycle and mode. Read the hit count from the private
map. The CLI action columns cover standard TracingPolicy selector actions.

## Choose another function

Copy the generated manifest and edit `metadata.name`, `spec.uprobe` and
`spec.selectors`. Keep the approved artifact, digest and ABI. For a function
defined in a library, these fields belong under `spec`.

```yaml
uprobe:
  path: /opt/vp-demo/libvp.so
  symbol: vp_hit
selectors:
  - matchBinaries:
      - operator: In
        values:
          - /opt/vp-demo/caller
```

- `path` is the clean absolute path visible to the agent for the ELF file
  defining the symbol. Use a resolvable function symbol and the same file
  that the application maps. A stripped or inlined function may have no
  usable symbol. Reattach after replacing the file.
- `matchBinaries` selects calling executables. Use resolved executable paths
  up to 255 bytes. As in PoC4, 1–8 selectors are ORed, with at most 64
  distinct paths. Filtering runs on each hit. Take care with hot functions.
- Add a distinct policy for each additional symbol. This ABI supports entry
  probes only. It accepts no offsets, return probes or enforcement actions.

## Implementation

The [parser](../../../pkg/tracingpolicy/codepolicy.go) pairs
`vp-demo-uprobe-v1` with `vp_uprobe.o`. The [VP adapter](../../../pkg/sensors/vp/codepolicy.go)
checks the approved snapshot, map layouts, instruction budget and the single
`vp_demo` program. Linux uses the Kprobe program type for uprobes, so the
adapter also requires the exact `uprobe/vp_demo` section. The
[handler](../../../pkg/sensors/vp/policy.go) passes the target to Tetragon's
`LoadUprobeProgram`. Each policy owns its maps and link.

The [counter source](../../sensors/vp-demo/vp_demo.c) builds separately for
each hook. The default `package` target still builds PoC4's exec tracepoint.
Existing approved PoC4 objects remain compatible. Rebuilt objects with a
different digest need independent approval.

See [validation results](results.md) for test commands and observed counts.
