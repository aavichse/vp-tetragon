# PoC6 — PHP session upload progress

This experimental CodePolicy mitigates the upload-progress path associated with
CVE-2026-109618 and CVE-2026-109619. **Update PHP or install the vendor backport.**
The probe leaves other paths to OOM corruption and stale request state uncovered.
See the [PHP advisory of October 21](https://www.php.net/archive/2026.php#2026-10-21-5).
If configuration changes are available, disabling session upload progress is
simpler and avoids a write-capable probe.

The entry probe runs on `php_session_rfc1867_callback`. Monitor counts exact
matches for the default `PHP_SESSION_UPLOAD_PROGRESS` field. Enforce changes
the first byte of that name in the worker's memory before PHP checks it.
**Every matching request loses normal progress tracking**, including legitimate
uploads. The application may see a renamed field. Custom progress names are
unsupported. The diagnostic array counter never gates the intervention.
Read errors, failed writes or unresolved callers leave requests unchanged.
A successful helper call alone cannot prove application-level protection.

## Build and check

Use a Linux x86-64 or arm64 build matching the target, with Go and clang as
required by this checkout. Run from the repository root.

```sh
make LOCAL_CLANG=1 tetragon tetra tetragon-bpf
make -C virtual-patching/sensors/vp-demo package uprobe
make -C virtual-patching/sensors/php2shell package test
go test ./pkg/sensors/vp ./pkg/sensors/program ./pkg/tracingpolicy
build="$PWD/virtual-patching/sensors/php2shell/build"
digest=$(sha256sum "$build/php2shell.o" | cut -d ' ' -f 1)
package="$build/packages/$digest"
```

The native test uses simulated helpers. On an isolated, privileged development
host with BTF, bpffs, uprobes and permission to use `bpf_probe_write_user`,
run the kernel test. It compiles a private callback fixture, switches modes,
checks the selected and unselected caller cases and unloads the sensor.

```sh
VP_TEST_PATCH_LIB="$build" go test -count=1 -run '^TestPatchRuntime$' ./pkg/sensors/vp
```

Both modes load the same write-capable program. The verifier must accept the
helper even in Monitor. A kernel rejecting the helper prevents load. Expect
a kernel warning for programs using this helper. Use a lab host first.

## Review and authorize

1. Review the generated ELF, including its target calling convention. Confirm
   a native 64-bit PHP build where the second callback argument points to a
   form-data record with the expected name pointer (byte 8 by default). Use the matching PHP
   sources or debug information for that build. Keep the target, approval
   files, bpffs and agent socket under trusted administrative control.
2. Use the [PoC4 approval procedure](../poc04-dynamic-codepolicy/README.md#package-and-approval)
   to install the generated package under `<root>/<digest>/` and add its
   digest to `<root>/approved.sha256`. The template digest is a placeholder.
3. Adapt the generated YAML to one mapped ELF per policy. For mod_php the
   target is the library and the caller is Apache. For PHP-CGI or FPM use
   the resolved executable path for both when it defines the callback.
4. Add one matching entry to the operator-managed `<root>/approved-targets.json`
   array. Replace both placeholders with lowercase SHA-256 values. Use
   `sha256sum` on the exact target visible to the agent.

```json
[
  {
    "objectSHA256": "<digest of php2shell.o>",
    "targetSHA256": "<digest of libphp8.3.so>",
    "path": "/usr/lib/apache2/modules/libphp8.3.so",
    "symbol": "php_session_rfc1867_callback",
    "callers": ["/usr/sbin/apache2"]
  }
]
```

For a stripped build without matching debug information, add a positive decimal `fileOffset` to that entry
only after verifying the callback entry against matching debug information.
The policy may include the approved symbol. The offset is an absolute ELF file offset.
The loader checks executable segment membership, which cannot prove it is
the right function. Omit the offset for symbol resolution. Each attachment
checks the ELF digest and uses the verified open file. After replacing PHP,
review the new build, update approvals, restart workers and recreate the policy.
Approvals are read on policy creation. Delete existing policies to revoke them.

## Automatic and manual resolution

The new fields belong under `spec.uprobe` for `vp-uprobe-v1`. Keep the
artifact, selectors, statistics and mode from the generated manifest.
The generic loader reads approved targets and field bindings. The sensor
defines the meaning of each `vp_offset_*` constant.

### Automatic example

Replace the uprobe section with the following to discover targets and
request a DWARF-derived member offset.

```yaml
uprobe:
  discover: true
  symbol: php_session_rfc1867_callback
  fields:
    vp_offset_name:
      struct: multipart_event_formdata
      member: name
```

Add the following property inside each matching approval in
`approved-targets.json`. Verify the type and member spelling for the build.

```json
"fields": {
  "vp_offset_name": {"struct": "multipart_event_formdata", "member": "name"}
}
```

* At policy creation, discovery scans executable mappings of running
  processes selected by `matchBinaries` in the agent's procfs. It ignores
  deleted mappings and duplicate paths. Use resolved, agent-visible paths.
  Each selected target must authorize all callers in the policy. Split policies
  if different targets authorize different callers. Discovery requires 1–16
  matching approved paths. Recreate the policy to rescan after changes.
* A policy may omit `symbol` if each path has one unambiguous approved entry.
  Normal symbol lookup uses the target ELF. For a stripped ELF with a
  separate symbol file, install it as `<root>/<targetSHA256>.debug` and add
  `debugSHA256` to the approval. The loader checks that file's SHA-256
  and the matching GNU build-ID notes, then maps the function symbol to an
  executable file offset. No live process memory access is needed.
* Bindings without an approved numeric offset require DWARF in the ELF or
  the approved debug file. The resolver accepts named structs or typedefs,
  direct 64-bit pointer members and offsets through 4096. Missing or
  conflicting layouts fail policy creation. It does not infer the callback
  signature or event constants. Each program receives its own constants.
  The policy shares mode, statistics and request state across targets.

### Explicit example

```yaml
uprobe:
  path: /usr/lib/apache2/modules/libphp8.3.so
  symbol: php_session_rfc1867_callback
  fields:
    vp_offset_name: {struct: multipart_event_formdata, member: name, offset: 8}
```

For builds without DWARF, include `"offset": 8` in the corresponding
approved field after verifying that layout. For an explicitly addressed
function, add `fileOffset` under `uprobe` with the exact positive decimal
value from its approval. Never reuse a file offset from another build.
`discover: true` excludes explicit `path` and `fileOffset`. Field declarations
work in either mode. YAML may narrow approved values and cannot authorize
additional writes. Omitted YAML fields inherit the approved bindings.
When both omit bindings, the original PoC6 compiled default of 8 applies
without DWARF verification.

Rebuild and review the new object before using layout bindings. Existing
objects without offset constants remain usable with their original approvals.
The resolution tests in `pkg/sensors/vp/discovery_test.go` use a simulated
procfs and a local ELF fixture built with cc, objcopy and strip.

## Exercise and roll back

Start the rebuilt agent with `--vp-code-policy-dir=<root>` and a protected
gRPC socket. The generated policy starts in Monitor. Adjust paths as needed.

```sh
tp() { ./tetra --server-address=unix:///run/tetragon.sock tracingpolicy "$@"; }
tp add "$package/policy.yaml"
tp list
pin=/sys/fs/bpf/tetragon/grpc:php2shell-protection/vp_patch/vp_stats
bpftool map dump pinned "$pin"
```

For an isolated PHP-CGI policy, run the benign smoke test below with the
approved executable. It uses local temporary files and brings up no server.
Require a passing Monitor baseline and an increase in counter 0 before
switching. Use a lab PHP build with the session module and file uploads enabled.

```sh
smoke=virtual-patching/pocs/poc06-php2shell-codepolicy/smoke.py
python3 "$smoke" /absolute/path/to/php-cgi monitor
bpftool map dump pinned "$pin"
tp set-mode php2shell-protection enforce
python3 "$smoke" /absolute/path/to/php-cgi enforce
bpftool map dump pinned "$pin"
tp set-mode php2shell-protection monitor
python3 "$smoke" /absolute/path/to/php-cgi monitor
tp disable php2shell-protection
tp delete php2shell-protection
```

| Counter | Meaning |
| --- | --- |
| 0 | Exact progress fields observed |
| 1 | Successful name writes |
| 2 | Failed writes |
| 3 | Form-data read errors |
| 4 | 30th short array field after a progress field was seen in this request |
| 5 | Request state unavailable or reset failed |

Require ordinary uploads to work in both modes. Check that counter 1 increases
only in Enforce and that errors stay at zero. Roll back to Monitor or disable
immediately on unexpected behavior. Re-enable recreates the maps using the
manifest mode. Avoid overlapping patch policies on the same target and caller.
There is no event stream, peer attribution or general bailout mitigation.
