# Tetragon host ramp-up

Run these commands on the Linux host, from the repository root. Use the locally
built `./tetragon`, `./tetra`, and `bpf/objs`; no Kubernetes or container is needed.
The agent needs root privileges to load eBPF programs. These two policies only
observe events; they do not block operations.

## 1. Start the agent (terminal 1)

```bash
sudo ./tetragon --bpf-lib "$PWD/bpf/objs" --procfs /proc \
  --enable-k8s-api=false \
  --server-address unix:///var/run/tetragon/rampup.sock
```

Keep the agent running. The explicit procfs setting overrides any container
environment setting. The Unix socket keeps the demo API local and lets the
commands below explicitly select this agent.

## 2. Load the policies and watch events (terminal 2)

```bash
sudo ./tetra --server-address unix:///var/run/tetragon/rampup.sock \
  tracingpolicy add examples/rampup/file-open.yaml
sudo ./tetra --server-address unix:///var/run/tetragon/rampup.sock \
  tracingpolicy add examples/rampup/tcp-connect.yaml
sudo ./tetra --server-address unix:///var/run/tetragon/rampup.sock \
  tracingpolicy list
sudo ./tetra --server-address unix:///var/run/tetragon/rampup.sock \
  getevents --policy-names rampup-file-open,rampup-tcp-connect -o compact
```

Both policies should be `enabled`. Start watching before triggering events;
`getevents` streams new events rather than replaying previous ones. Omit
`-o compact` to inspect JSON fields and captured arguments.

## 3. Open a file (terminal 3)

```bash
printf 'hello tetragon\n' > /tmp/tetragon-rampup.txt
cat /tmp/tetragon-rampup.txt
```

Expect an open event from the shell and another from `cat`, with the filename.
`file-open.yaml` attaches to the `openat` syscall and captures argument 1 (the
pathname). Its selector keeps only the exact demo path. This shows an open
attempt, not proof of a successful read; the policy does not capture a return
value or file contents. Use the absolute path above because relative paths
will not match this selector.

## 4. Make a local TCP connection (terminal 3)

Start a temporary server bound only to loopback, serving an empty directory:

```bash
demo_dir=$(mktemp -d /tmp/tetragon-rampup-http.XXXXXX)
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$demo_dir"
```

In another host terminal, run:

```bash
curl --noproxy '*' http://127.0.0.1:18080/
```

Expect a `tcp_connect` event from `curl` with destination `127.0.0.1:18080`.
`tcp-connect.yaml` captures the kernel socket argument and filters its
destination port. It observes connection attempts, not HTTP payloads or proof
of successful connection establishment. The policy applies host-wide to TCP
destination port 18080; only the demo server is restricted to loopback.

## Cleanup

Stop the event stream with Ctrl-C, then unload the policies:

```bash
sudo ./tetra --server-address unix:///var/run/tetragon/rampup.sock \
  tracingpolicy delete rampup-file-open
sudo ./tetra --server-address unix:///var/run/tetragon/rampup.sock \
  tracingpolicy delete rampup-tcp-connect
```

Stop the HTTP server with Ctrl-C and run `rmdir "$demo_dir"` in that terminal.
Remove the temporary file with `rm /tmp/tetragon-rampup.txt`. Finally, stop the
Tetragon agent with Ctrl-C in terminal 1.
