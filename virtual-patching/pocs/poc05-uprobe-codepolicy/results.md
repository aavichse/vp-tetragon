# PoC 5 validation

Tested on Linux amd64 with Go 1.27.3 and Clang 19.1.7 in the development
container. Live tests ran in a network-isolated QEMU guest with kernel
`6.12.0-custom-custom`, BTF, tracefs and bpffs.

| Check | Observed result |
| --- | --- |
| Package build and parsing | Both generated manifests matched their compiled objects. Invalid ABI, hook, target, symbol and mode cases were rejected. |
| Missing symbol | The loader returned `link.ErrNoSymbol` and left the test pin directory empty. |
| Uprobe runtime | Two load/unload cycles each counted 3 hits for the selected executable and 0 for the excluded executable. Cleanup passed. |
| PoC4 regression | Two cycles each counted 5 matching executions and 0 unrelated executions. |
| Agent and CLI | `tetra tracingpolicy add` listed the policy as enabled and monitor-only. One target run changed the counter from 0 to 3. Disable removed its pin. Re-enable reset it to 0 and a second run produced 3. Delete removed the pin. |
| Shared library | Two different callers invoked the same library function twice each. The policy selected one caller and recorded 2 hits. After deleting the executable policy, another selected run raised the independent library count to 4. |

## Repeat the tests

Run the unprivileged checks from the repository root.

```sh
make -C virtual-patching/sensors/vp-demo package uprobe
go test ./pkg/sensors/vp ./pkg/sensors/program ./pkg/tracingpolicy ./pkg/option ./pkg/server -count=1
go test -tags nok8s ./pkg/sensors/vp ./pkg/tracingpolicy -count=1
go test ./pkg/sensors -run '^TestPolicyListCollections$' -count=1
```

On an isolated BPF-capable host with the required privileges, run the
[runtime tests](../../../pkg/sensors/vp/policy_runtime_test.go) with an
absolute build path. They use temporary approvals and private pin directories.

```sh
VP_TEST_BPF_LIB="$PWD/virtual-patching/sensors/vp-demo/build" \
  go test ./pkg/sensors/vp -run '^Test(Filtered|Uprobe)Runtime$' -v -count=1
```

For the CLI test, follow the [example](README.md#build-and-run-the-example).
The shared-library check used an additional temporary library built from
`target.c` and two copies of a caller. Agent restart and cross-mount-namespace
targets were outside this run.
