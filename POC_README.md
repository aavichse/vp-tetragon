# Dynamic CodePolicy in vp-tetragon

**A sensor team can release new monitoring code without releasing a new
Tetragon agent, as long as the code fits a contract the agent already
supports.** The team ships a compiled eBPF program and a YAML policy.
An operator reviews and approves the program. Tetragon loads it at runtime
and manages its lifetime like other sensors.

For example, suppose two applications call the same function in a shared
library. You want to count calls from each application separately. Build
the uprobe counter once, then submit two policies with different names and
caller paths. Both reference the same approved object. Each gets its own
counter, and deleting one leaves the other running.

This fork implements two monitor-only examples and an experimental virtual patch. CodePolicy is a local
and gRPC policy format in this fork. It has no Kubernetes CRD.

| Demo | Behavior | Object | Supported ABI |
| --- | --- | --- | --- |
| [PoC4 — Process execution](virtual-patching/pocs/poc04-dynamic-codepolicy/README.md) | Executions of selected binaries | `vp_demo.o` | `vp-demo-exec-v1` |
| [PoC5 — Function entry](virtual-patching/pocs/poc05-uprobe-codepolicy/README.md) | Calls to a named function in an executable or shared library | `vp_uprobe.o` | `vp-demo-uprobe-v1` |
| [PoC6 — PHP upload progress](virtual-patching/pocs/poc06-php2shell-codepolicy/README.md) | Monitor or suppress the default progress field | `php2shell.o` | `vp-uprobe-v1` |

PoC6 requires a separate target approval even in Monitor because the mode
can change at runtime. Follow its walkthrough for rollout and rollback.
The counter examples below illustrate PoC4 and PoC5.

## What makes the policy dynamic?

A standard TracingPolicy configures logic that Tetragon already provides.
CodePolicy also identifies the compiled program that implements the
monitoring logic. The **application binary interface (ABI)** defines what
the agent expects from that program, including the hook, program section
and map layouts. This contract determines which changes can ship independently.

| Change | What to release |
| --- | --- |
| Count a different executable or select another uprobe symbol | Edit the YAML and add a new policy instance. Reuse the approved object. |
| Change how the program counts hits while keeping the same ABI | Build a new package, review the new object and approve its digest. The running agent can load it. |
| Add a new hook type, change a map layout or introduce a new selector | Extend the agent's parser or sensor adapter as needed and ship a compatible agent first. |

## What ships in a package?

A package contains two files. The **ELF object** holds the compiled eBPF
program and its map definitions. The **manifest** identifies that object
and supplies the settings for one policy instance. The source code,
compiler and demo application stay outside the package.

```text
<vp-code-policy-dir>/             # operator-managed directory on the agent host
├── approved.sha256               # local approvals, one object digest per line
└── <sha256-of-vp_uprobe.o>/      # one installed PoC5 package
    ├── vp_uprobe.o
    └── policy.yaml
```

Three identifiers serve different purposes in the
[complete PoC5 manifest](virtual-patching/pocs/poc05-uprobe-codepolicy/policy.yaml).

- `metadata.name` identifies the running instance for list, disable and delete.
- `spec.sha256` identifies the exact object bytes. It covers the object alone,
  so several manifests can reuse one build.
- `spec.abi` selects a supported contract. The demo contracts require fixed
  filenames. The patch contract accepts a single approved object filename.

The build writes the digest into the generated manifest. The operator keeps
`approved.sha256` separate from the release. A digest check verifies that
the installed bytes match the reviewed build. **Review still matters.**
The digest alone cannot establish who published the code or what it does.
Restrict both package installation and policy submission to trusted operators.

## How a policy becomes a running sensor

```mermaid
sequenceDiagram
    participant O as Operator
    participant D as Agent package directory
    participant T as Tetragon
    participant K as Linux kernel
    O->>D: Install reviewed package and approve object digest
    O->>T: Submit policy.yaml with tetra tracingpolicy add
    T->>T: Validate manifest and compile binary selectors
    T->>D: Read approvals and the object selected by digest
    D-->>T: Approval list and object bytes
    T->>T: Check SHA-256, program section, limits and maps
    T->>K: Create private maps, populate selectors and attach program
    K-->>K: Increment the policy counter on matching events
    O->>T: Disable or delete the policy
    T->>K: Detach program and release private maps
```

The operator enables package loading once with
`--vp-code-policy-dir=<absolute directory>`. It is disabled by default.
**The CLI sends only YAML.** The agent must already have the approved
object on its filesystem. It uses a validated in-memory snapshot for map
creation and program loading. An unapproved digest, mismatched object or
unsupported ABI stops activation.

In PoC5, the following excerpt from `spec` separates the function's location
from the application whose calls count.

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

The uprobe attaches to `vp_hit` in the library. On each hit the program
checks the current process's executable against the policy's allowlist.
Only calls from `/opt/vp-demo/caller` increment this instance's counter.
The [live tests](virtual-patching/pocs/poc05-uprobe-codepolicy/results.md)
demonstrate this with two callers and independent policies.

### Updates, rollback and removal

- **Disable and re-enable** to detach and reattach the same snapshot.
  Re-enable creates fresh maps and resets the count to zero.
- **Upgrade or roll back** by adding a manifest for the desired approved
  digest under a new name, checking its results, then deleting the old
  instance. Both count during the overlap. To reuse a name, delete it
  first. The PoC provides no atomic swap or counter migration.
- **Revoke a build** by removing its approval and deleting existing
  instances. Approval changes affect future additions and restores.
  Replacing files on disk leaves running instances unchanged.

## Developing packages in a separate repository

**Today** the [sensor source](virtual-patching/sensors/vp-demo/vp_demo.c)
and [package Makefile](virtual-patching/sensors/vp-demo/Makefile) live
in this fork. The sensor has its own build targets. From the repository
root in the development container, build both packages with

```sh
make -C virtual-patching/sensors/vp-demo package uprobe
```

The build prints a directory for each package under
`virtual-patching/sensors/vp-demo/build/packages/`. Use the generated
`policy.yaml` for your build because compiler changes can affect the digest.
The [PoC5 walkthrough](virtual-patching/pocs/poc05-uprobe-codepolicy/README.md#build-and-run-the-example)
covers installation, approval, activation and checking the counter.

**Proposed split.** A separate sensor repository could own the eBPF source,
manifest templates, fixtures, tests and release pipeline. The agent repository
would own the supported ABIs, package validation, attachment and lifecycle.

```mermaid
flowchart TD
    A["Agent repository"] --> B["Tetragon release with supported ABIs"]
    A -->|"Pinned headers and build settings"| C["Sensor repository CI"]
    D["Sensor source, manifest templates and tests"] --> C
    C -->|"Build and test against a compatible agent"| E["Release package with ELF and YAML"]
    E --> F["Operator review and installation"]
    F --> G["Approved packages on the agent host"]
    B --> H["Running Tetragon agent"]
    G -->|"Load when a policy is added"| H
```

To move the current sensor out of this tree, replace the Makefile's relative
paths to the PoC templates with local paths. Make the Tetragon source root
configurable and pin a compatible revision for `bpf/Makefile.defs` and the
BPF headers. Record the toolchain and agent revisions tested for each
release. CI can then compile the object, generate the manifest, test the
package against that agent and publish the two files together.

The operator can distribute those files through an existing release system.
The current agent reads local packages only. It has no dependency on the
sensor repository at runtime and does not fetch releases or approve them
automatically.

## Follow the implementation

[Parse the YAML](pkg/tracingpolicy/codepolicy.go) →
[build the sensor and selectors](pkg/sensors/vp/policy.go) →
[verify the approved object](pkg/sensors/vp/codepolicy.go) →
[load and attach the program](pkg/sensors/program/loader_linux.go).
The [runtime tests](pkg/sensors/vp/policy_runtime_test.go) exercise both
hooks, filtering, failed attachment and cleanup.
