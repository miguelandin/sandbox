# Sandbox
Run a suspicious binary in an isolated, traced environment on Linux.
Everything is denied by default, flags grant permissions, and every action is logged.

`sandbox` combines four kernel features, and needs no root:

- **Linux namespaces** isolate the network, the mount tree and the user.
- **seccomp-bpf** stops the process only on the syscalls that matter (network, read, write, exec).
- **ptrace** decides on each of them, translates it (absolute path, `IP:port`, `argv`) and blocks it with `EPERM` when it is not allowed.
- **tmpfs** mounts hide `/home`, `/root` and `/run/user`, so the binary still runs but cannot see personal data.

### Requirements
- Linux x86_64, kernel >= 5.11, with unprivileged user namespaces enabled
- `g++` >= 13 (C++23) and `make`
- `libseccomp` (headers >= 2.5.5)
- `jq` (only to run the tests)

```bash
# Arch Linux
sudo pacman -S --needed base-devel libseccomp jq
# Debian / Ubuntu
sudo apt install build-essential libseccomp-dev jq
# Fedora
sudo dnf install gcc-c++ make libseccomp-devel jq
```

> On Ubuntu 23.10 or later, AppArmor restricts unprivileged user namespaces by default.
> If `sandbox` fails with `unshare execution failed: Operation not permitted`, that is the reason.

### Build and test
```bash
git clone https://github.com/miguelandin/sandbox.git
cd sandbox/
make           # builds bin/sandbox
make test      # builds the test "viruses" and runs tests/run.sh
make install   # places bin/sandbox in ~/.local/bin 
make clean     # removes obj/, bin/ and tests/bin/
make uninstall # removes ~/.local/bin/sandbox
```

### Usage
```text
Usage: sandbox [options] <binary> [args...]

Permissions:
  -n          allow network access
  -r          allow reading files
  -w          allow writing in files
  -x          allow executing bins
  -u          allow executing by current user
  -A          allow everything

Options:
  -s          silent: do not print events to the terminal
  -o <file>   also save events to <file>
  -h, --help  show this help and exit
  -v          verbose console output
```

```bash
./bin/sandbox ./suspicious                    # everything denied, blocked actions are printed
./bin/sandbox -n ./suspicious                 # network allowed (and still logged)
./bin/sandbox -v -o report.jsonl ./suspicious # print every event and save them as JSON Lines
./bin/sandbox -s -o report.jsonl ./suspicious # nothing on screen, everything in the file and the journal
./bin/sandbox ls                              # names are looked up in PATH
```

Do not run `sandbox` with `sudo`: as root, the analysed binary keeps capabilities inside its namespace.

**Download and Usage example**
![assets/setup-and-usage.gif|700](assets/setup-and-usage.gif)

### Output
Terminal (blocked events by default, every event with `-v`):
```text
[sandbox] pid 1404 group network syscall 42 BLOCKED target 1.1.1.1:80
```

JSON Lines file (`-o`):
```json
{"ts":"2026-11-28T16:49:01Z","pid":1414,"nr":257,"group":"write","allowed":false,"target":"/tmp/sandbox_test_marker"}
```

System journal (always):
```bash
journalctl -t sandbox              # every event
journalctl -t sandbox -p warning   # blocked events only
```

The exit code of `sandbox` is the exit code of the analysed binary (128 + N if signal N killed it).

### Known limitations
- The analysed binary can still send signals to other processes of the same user.
- Only `/home`, `/root` and `/run/user` are hidden; the rest of the filesystem stays readable.
- No CPU or memory limits (no cgroups).
- x86_64 only.

See [docs/memoria_final.md](docs/memoria_final.md) for the full design, tests and limitations.

### Documentation
- [docs/definition.md](docs/definition.md): project definition
- [docs/memoria_intermedia.md](docs/memoria_intermedia.md): intermediate report
- [docs/memoria_final.md](docs/memoria_final.md): final report
- [docs/CHANGELOG.md](docs/CHANGELOG.md): development log
- [docs/prompts.txt](docs/prompts.txt): AI prompts used during development

### License
MIT
