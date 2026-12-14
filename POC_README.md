# What the fork adds

Of the 106 CVEs we assessed, **63% can be mitigated using native Tetragon YAML policies**.

The fork extends Tetragon with **CodePolicy**, a policy type that lets a running agent load and manage independently compiled eBPF sensors. It targets cases where the mitigation needs application-specific logic beyond the hooks, selectors and actions available in native YAML. The remaining 37% is a set of candidates for further assessment. We have not established how many CodePolicy can cover.

With a native `TracingPolicy`, the author selects behavior already implemented by Tetragon. With a `CodePolicy`, the author also supplies the program that decides what to do when a hook fires. **The agent owns loading, authorization and lifecycle. The sensor owns the mitigation.** This split lets the sensor team release compatible patches without rebuilding Tetragon or deploying a separate userspace daemon per CVE.

## What ships with a patch

| Component | Responsibility | Example from PoC6 |
| --- | --- | --- |
| Compiled eBPF object | Implements the application-specific decision, state updates and intervention. | [php2shell.c](virtual-patching/sensors/php2shell/php2shell.c) and [multipart.h](virtual-patching/sensors/php2shell/multipart.h) compile into `php2shell.o`. |
| YAML manifest | Identifies the object by SHA-256, selects the loader contract, defines the target and callers, and sets the initial mode. | [policy.yaml](virtual-patching/pocs/poc06-php2shell-codepolicy/policy.yaml) selects the PHP callback for Apache workers. |
| Operator approvals | Authorize the reviewed object and, for enforcement-capable probes, the target build, callback, callers and any layout bindings. | The operator maintains `approved.sha256` and `approved-targets.json` outside the package. |

The **application binary interface (ABI)** is the contract between the sensor and the loader. For example, `vp-uprobe-v1` accepts one function-entry program in the `uprobe/vp_patch` section, a defined set of BPF maps and a bounded set of read-only constants. The loader checks the program type, instruction budget and map layouts before loading it.

Changing the target or initial mode can be a manifest change. Changing the mitigation within that contract requires a new object, digest and review. Adding a new hook type or incompatible map layout requires a compatible agent release. This is the boundary of independent sensor delivery.

## Walkthrough of a PHP virtual patch

PoC6 aims to suppress PHP session upload progress while allowing the file upload to complete. The relevant callback runs inside PHP. The sensor needs to interpret an application structure, track multipart events across calls and act before PHP processes a matching field. The fork keeps that PHP-specific code out of the Go loader.

The example below uses an explicit target and requests a build-specific field binding. The package build supplies the real digest. The operator must approve the binding for the target build.

```yaml
apiVersion: vp.example.org/v1alpha1
kind: CodePolicy
metadata:
  name: php2shell-protection
spec:
  artifact: php2shell.o
  sha256: "<SHA-256 of the reviewed object>"
  abi: vp-uprobe-v1
  mode: Monitor
  uprobe:
    path: /usr/lib/apache2/modules/libphp8.3.so
    symbol: php_session_rfc1867_callback
    fields:
      vp_offset_name:
        struct: multipart_event_formdata
        member: name
  selectors:
    - matchBinaries:
        - operator: In
          values:
            - /usr/sbin/apache2
  parameters:
    collectStatistics: true
```

Three different locations matter here. `artifact` identifies the sensor code. `uprobe.path` identifies the library containing the function. `matchBinaries` selects the executable calling that function. Another process can map the same PHP library without being selected by this policy.

### From manifest to attached program

```mermaid
sequenceDiagram
    participant O as Operator
    participant A as Tetragon agent
    participant R as Local package directory
    participant K as Linux kernel
    O->>R: Install reviewed object and approvals
    O->>A: Submit CodePolicy YAML via tetra
    A->>R: Read object by digest and check approvals
    A->>A: Validate ABI and select targets
    loop Each approved target build
        A->>A: Resolve function and field offsets
        A->>K: Load configured program and initialize policy maps
        A->>K: Attach uprobe to verified target
    end
    O->>A: Switch mode
    A->>K: Update shared policy configuration
    O->>A: Disable policy
    A->>K: Detach programs and release maps
```

1. **Validate the package.** The operator enables the loader with `--vp-code-policy-dir`. The CLI submits YAML only. The agent reads the object from the local digest directory, checks approval, hashes the bytes and validates the ABI. Map creation and program loading use that validated in-memory snapshot.
2. **Select the targets.** An explicit path selects one ELF file. Alternatively, `discover: true` scans executable mappings of selected callers at policy creation. The loader deduplicates paths, ignores deleted mappings and selects up to 16 approved targets. It rejects an empty selection or an ambiguous callback. Recreate the policy to discover newly installed targets.
3. **Resolve the function and its data layout.** The function offset tells the kernel where to attach. A member offset tells the sensor where to read a field inside an application structure. These values can vary independently between builds.
4. **Configure each program.** The agent creates one program instance per target and binds its resolved member offsets to read-only constants such as `vp_offset_name`. The instances share the policy’s caller filter, mode, request state and counters. Other policies have separate maps.
5. **Attach to the verified file.** The kernel verifier checks the program. Before attaching, the agent checks the target architecture and digest and uses the verified open file for the uprobe. This keeps a path replacement from redirecting the attachment to another build.

### Automatic resolution and manual declarations

| Input | Automatic path | Explicit path |
| --- | --- | --- |
| Target | `discover: true` selects approved mappings of running callers. | Set `uprobe.path` to an agent-visible ELF file. |
| Function | Resolve the approved symbol from the ELF or a matching debug file. The symbol can be omitted from YAML when approval is unambiguous. | Specify `symbol` or an approved absolute ELF `fileOffset`. |
| Structure member | Resolve a named 64-bit pointer member from DWARF type information in the target or debug file. | Declare an approved byte `offset` under the field binding. |

For stripped binaries, a separate debug file must match its approved digest and the target’s GNU build ID. If debug information is unavailable, an operator can supply verified offsets for that build. YAML cannot override the approved values. A requested binding that cannot be resolved fails policy creation. If neither YAML nor approvals declare a binding, PoC6 retains its compiled default of eight bytes without layout verification.

### What happens on each upload

The entry probe checks the caller and resets per-thread state when a multipart request starts. On a form-data event it reads the field name using the configured member offset. The compiled sensor compares that name with `PHP_SESSION_UPLOAD_PROGRESS`.

- **Monitor** records the match and leaves the request unchanged.
- **Enforce** attempts to rename the matching field in worker memory before PHP processes it. This affects legitimate progress tracking too. The sensor counts successful writes, failed writes and read errors separately. The diagnostic array-field threshold does not trigger enforcement.

The probe makes the decision synchronously. The agent stays out of the per-request decision. Switching modes updates the shared `policy_conf` map without reattaching the programs. Both modes load the same write-capable object, so both require target approval and kernel support for the write helper.

### Rollout and rollback

```sh
tetra tracingpolicy add "$package/policy.yaml"
tetra tracingpolicy list
tetra tracingpolicy set-mode php2shell-protection enforce
tetra tracingpolicy set-mode php2shell-protection monitor
tetra tracingpolicy disable php2shell-protection
tetra tracingpolicy delete php2shell-protection
```

These commands illustrate the lifecycle. Check the [PoC6 counters and application behavior](virtual-patching/pocs/poc06-php2shell-codepolicy/README.md#exercise-and-roll-back) before switching to Enforce. Re-enabling a disabled policy creates fresh maps and restores the manifest mode. Delete active instances when revoking approval. Editing the approval file alone leaves already loaded programs running.

CodePolicy currently supports local files and gRPC. The fork has no CodePolicy Kubernetes CRD, namespace selectors or workload selectors. The agent host must protect the package directory, approval files and management socket.

## Evidence from the fork

| Prototype | Evidence | Remaining question |
| --- | --- | --- |
| [PoC4 · Dynamic execution counter](virtual-patching/pocs/poc04-dynamic-codepolicy/README.md) | [VM regression results](virtual-patching/pocs/poc05-uprobe-codepolicy/results.md) recorded five selected executions and zero unrelated executions per cycle. | Can we operate the approval and distribution process across hosts? |
| [PoC5 · Function entry probes](virtual-patching/pocs/poc05-uprobe-codepolicy/results.md) | Live VM tests verified executable and shared-library caller filtering, independent counters, re-enable and cleanup through the agent and CLI. | How much overhead do frequently called application functions add? |
| [PoC6 · PHP upload progress](virtual-patching/pocs/poc06-php2shell-codepolicy/README.md) | Builds and nonprivileged tests cover [discovery and debug metadata](pkg/sensors/vp/discovery_test.go), manual offsets and [callback logic with simulated helpers](virtual-patching/sensors/php2shell/multipart_test.c). | Kernel attachment, live mode switching and PHP behavior still need privileged end-to-end validation. |

**PoC6 is experimental.** It targets the upload-progress path associated with CVE-2026-109618 and CVE-2026-109619. A successful write does not prove that either CVE is fully mitigated. The [PHP security advisory](https://www.php.net/archive/2026.php#2026-10-21-5) describes the vendor fixes and limitations of temporary measures.

For a code walkthrough, see the [package lifecycle](CODEPOLICY.md), [policy parser](pkg/tracingpolicy/codepolicy.go), [target discovery](pkg/sensors/vp/discovery.go), [layout resolver](pkg/sensors/vp/layout.go) and [patch loader](pkg/sensors/vp/patch.go).

[Upstream Tetragon README](README.md)
