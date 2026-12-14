# Sandbox Configuration

VeriSpec executes untrusted C++17 candidates, harnesses, sanitizers, and fuzz targets inside non-root Linux `bubblewrap` (`bwrap`) with `systemd-run --user` memory/task scopes (`prlimit` enforces hard CPU, address space, file size, descriptors, and core dump limits inside the child command).

Key runtime guarantees:
- **Fail-Closed Isolation**: Source compilation and execution return `BLOCKED` on Windows hosts or any Linux environment lacking non-root execution, functional unprivileged `bubblewrap` user namespaces, or a C++17 compiler.
- **Rootfs & Filesystem Isolation**: Private writable `/work` (or read-only `/work` during translation-unit runtime isolation so test harnesses are removed before candidate binaries execute), read-only `/usr`, `/bin`, `/lib`, `/lib64`, private `/tmp`, `/dev`, `/proc`, cleared environment variables, and `--cap-drop ALL`.
- **Network & Process Isolation**: `--unshare-net`, `--unshare-all`, `--die-with-parent`, and `--info-fd` validation ensuring untrusted program `stderr` output cannot spoof bubblewrap infrastructure failures.
- **Per-Run Limits**: `systemd-run --user --scope` enforces resident memory limits (`MemoryMax=2G`, `MemorySwapMax=0`, `TasksMax=64`) alongside `/usr/bin/prlimit` limits. Note that ThreadSanitizer requires unconstrained virtual address space reservation and returns `BLOCKED` cleanly when `RLIMIT_AS` caps cannot be lifted safely.
- **Ubuntu 24.04 & 26.04 Notes**: On Ubuntu 24.04+ / 26.04 distributions where AppArmor restricts unprivileged user namespaces (`kernel.apparmor_restrict_unprivileged_userns=1`), enable user namespaces for the verified worker account (or run inside WSL2 with an AppArmor `bwrap` profile) so `bwrap` can establish namespaces without elevated privileges.

`pytest -q tests/test_sandbox_integration.py` exercises 17 focused Linux isolation checks covering compiler diagnostics, workspace/host-file invisibility, read-only mounts, network denial, address space / resident memory / task / file-size caps, output truncation, timeout process-tree cleanup, AddressSanitizer, libFuzzer crash capture, runtime harness isolation, and hash-checked replay. These focused checks establish only the tested boundary; disposable VM isolation is recommended for untrusted hostile binaries.
