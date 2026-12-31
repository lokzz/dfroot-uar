# UAR backend for DFRoot

Local port of [V4bel/UAR](https://github.com/V4bel/UAR) CVE-2026-143204 to the
DFRoot app for the RedMagic NX789J on RMOS 10.5.10 (GKI
`6.6.30-android15-8-g54dcbfbef792-ab12368803-4k`). The existing DirtyFrag path
is unchanged; the exploit is selected with the new spinner on the main screen.

UAR ships no Android exploit (`CVE-2026-143204-android.c` is a placeholder), so
this is a port of the public Ubuntu x86-64 PoC to arm64 Android, not a copy of
the withheld Galaxy exploit.

## What was changed

- `app/src/main/jni/uar/uar_exp.c` — the PoC's race/leak logic, adapted:
  - x86 `pause` -> arm64 `yield`; Android-safe headers.
  - Per-target 6.6 offsets: `sk_buff` 240, fclone pair ref at 480, `cred`
    layout unchanged, `pipe_buffer` 40. Fake object starts at slot 240.
  - KASLR base from the leaked `anon_pipe_buf_ops`
    (`0xffffffc081111248` in this GKI build).
  - Leak stage fills a 64 KiB pipe ring (`kmalloc-cg-1024`) and scans the 64-byte
    B payload for any word that derives a valid 2 MiB-aligned slide, instead of
    assuming a fixed payload offset.
  - SysV `msg_msg` spray replaced with IPv6 source filters
    (`MCAST_MSFILTER`, `ff02::1` on `lo`, 30 sources per socket). Each socket
    keeps a 504-byte `ip6_sf_socklist` (kmalloc-512) whose source bytes hold the
    fake sk_buff/cred. SysV IPC is unavailable on Android.
  - Fake cred LSM pointer points at a static `.rodata` `task_security_struct`
    image with `osid = sid = 1` (kernel), because `init_cred.security`
    is allocated at boot on 6.6. Cred usage is huge so the slab-resident cred is
    never freed.
  - Post-root handoff: `kernel.modprobe` -> `/data/user_de/0/df.root/uar.sh`,
    then a malformed binary triggers `request_module`; the kernel runs the
    script as root (outside the app's seccomp filter), the script `insmod`s the
    existing DFRoot KO, and the KO loads bootstrap/ksud exactly like DirtyFrag.
    This avoids app-seccomp-blocked `init_module`/`finit_module`.
- `CMakeLists.txt` — new `uar` executables target (`libuar.so`), embeds the same
  KOs as `exp.c`.
- `MainActivity.java` / `ExploitRunner.java` / `activity_main.xml` — exploit
  method spinner, persisted as `dfroot.exploit_method` (`dfroot` default, `uar`).
- `uar/uar_exp.c` also stages `uar.ko`, `uar.sh` and the trigger after root
  (first in `/data/local/tmp`, then in the app's device-protected directory as a
  fallback).

## Target / limits

- Refuses to run unless `uname -r` contains the exact GKI build above. Other
  builds need their own BTF/System.map-derived profile; RMOS 11 is not
  supported by this profile. `UAR_FORCE=1` bypasses the check for debugging
  only.
- Requires 4 usable CPUs, loopback, IPv6, and 30 IPv6 source filter slots
  (`net.ipv6.mld_max_msf` default 64).
- The KO is selected by KMI (`android15-6.6` here); `make` must have built the
  KOs before the APK.

## Build

```sh
make            # builds KOs + APK (unchanged)
```

## Use

1. Select the SU manager as before.
2. Select `Exploit: UAR (CVE-2026-143204)`.
3. Launch Root.

If UAR fails, switch back to `Exploit: DirtyFrag` and retry; the old path is
untouched.

## Testing status

The C port compiles cleanly with GCC (`-O2 -Wall -Wextra`) against Linux
headers. It has **not** been device-tested in this workspace. Validate on the
NX789J before relying on it. The racy allocator choreography is sensitive to
the exact kernel build, so a mismatch is expected to fail the leak validation
rather than proceed.

## Licensing

UAR has no license file. This is a private local port for the operator's own
device and is not intended for upstream submission.
