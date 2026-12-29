# How the chain works

This project is a Shizuku-based wrapper around the exact-device
[LaudaRoot-exploit](https://github.com/onlymykazari/LaudaRoot-exploit) Wacom
UHID use-after-free chain for the Motorola Edge 70 Max (`avr`).

## Target specificity

Everything in the exploit is tied to the exact kernel build:

- Kernel: `6.12.58-android16-6-ga0924fec0959-ab16880834-4k`
- GKI: `android16-6.12`, 4 KiB pages, build 16880834
- Device: `avr` (Motorola Edge 70 Max, XT2611-1, SM8845)
- KernelSU KMI: `android16-6.12`

The wrapper checks `Build.DEVICE`, `System.getProperty("os.version")` and the
page size and refuses to launch on anything else. The exploit itself also uses
hardcoded kernel symbol offsets for that exact build.

## Exploit stages (uid 2000 via Shizuku)

1. **KASLR defeat** — tracefs `trace_marker` records carry a kernel text
   pointer (`tracing_mark_write`); read raw from
   `per_cpu/cpuN/trace_pipe_raw` to derive the kernel base.
2. **Attacker-controlled kernel memory** — the
   `events/filemap/mm_filemap_add_to_page_cache` tracepoint (event ID 285 on
   this kernel) leaks the pfn of pages of a file written by the process. Those
   page-cache pages are then mapped as kernel physmap addresses and edited from
   user space; 512 leaked pages hold the fake device, timestamp/clock array and
   evdev client slots.
3. **Wacom UHID UAF** — a touch `input_dev` is destroyed while the Wacom pad
   sibling's `shared->touch_input` still points at it. The freed chunk is
   reclaimed with a unix DGRAM skb data buffer carrying a fake
   `struct input_dev`, then a pad report drives `evdev_events` through a fake
   `grab` handle.
4. **Arbitrary read/write gadget** — the evdev client slot gives an arbitrary
   read of non-zero qwords through the timestamp window (`input_get_timestamp`)
   and a 24-byte event write primitive. The exploit verifies both against the
   kernel image and self-read test before using them.
5. **Credential patch and SELinux permissive** — walk `init_task.tasks` to the
   current `task_struct`, rewrite its `cred` to uid/gid 0 with full capability
   sets, then rewrite `selinux_state` through the writable linear-map alias of
   `.data`/`.bss` to enter permissive mode (SELinux policy has no sid allowed
   to write `enforce` directly).
6. **KernelSU late-load** — a forked child executes
   `/system/bin/sh /data/local/tmp/ksu_stage.sh` while the parent keeps the
   gadget alive. The stage script locates the official KernelSU manager's
   `libksud.so`, reloads the stock SELinux policy, runs `ksud late-load` for
   KMI `android16-6.12`, verifies `^kernelsu ` in `/proc/modules` and uapi
   equality, and restores `enforce=1`. The parent then verifies the module and
   `su` returns `uid=0(root)` under `u:r:ksu:s0`.

Root is temporary (per boot). The bootloader is not unlocked, no system
partition is modified, and the exploit stages its files only under
`/data/local/tmp`. The app writes its own log under app-specific storage.

## Wrapper safety controls

The wrapper (`app/src/main/java/com/motoavr/temproot/MainActivity.java`)
adds:

- **Exact device/kernel gate**: device `avr`, kernel string exact match,
  page size 4096.
- **Settling gates**: uptime >= 30 s, MemAvailable >= 1 GiB, Shizuku bound and
  permission granted.
- **Exact manager gate**: official KernelSU `me.weishu.kernelsu` only.
- **One attempt per boot**: the current `/proc/sys/kernel/random/boot_id` is
  stored in `/data/local/tmp/.avr_wacom_attempt` *before* launch. The button is
  disabled and the run aborts if the marker matches the current boot or is
  unreadable/malformed. A marker from a previous boot is treated as clear.
- **Preflight as uid 2000**: identity/SELinux context, Enforcing, kernel,
  aarch64, `/dev/uhid` O_RDWR, tracefs files and filemap event ID 285,
  `/proc/modules` readable and `kernelsu` absent, manager APK + executable
  `libksud.so` + `late-load` marker, `/data/local/tmp` writable, and no
  existing `zkex`/`exp` exploit process.
- **Pinned assets**: `app/src/main/assets/exp` and `ksu_stage.sh` are staged
  only if their size and SHA-256 match constants compiled into the app.
- **Never kills a parked exploit**: `exp 6 6 48 2` is launched once via
  Shizuku and monitored through `/data/local/tmp/.zkal` (O_SYNC debug output)
  plus stdout/stderr. A monitor timeout ends monitoring but never invokes
  `destroy()` on the exploit process. If an attempt fails or parks, the app
  requires a full manual reboot before another attempt.
- **Strict success predicate**: requires `exp` rc=0, KASLR/arb read/arb
  write/uid 0/permissive/stage-6 markers, `KSU_LOADED`, no stale/missing/fatal
  markers, then confirms `su` reports `uid=0(root)`.

## Device-specific constants (audited against the exact kernel)

These are the offsets hardcoded in `exploit/exp.c` (kernel link base
`0xffffffc080000000`) and live in `/sys/kernel/tracing` event IDs:

| Symbol/field | Offset / value |
| --- | --- |
| `evdev_events` | `0xd3c53c` |
| `init_task` | `0x253dac0` |
| `init_cred` | `0x2553840` |
| `img_test` qword | `0x11d1a9` (`0xe8d538411717fc88`) |
| `__per_cpu_offset[]` | `0x252b810` |
| `runqueues` | `0x2509a80` |
| `selinux_state` | `0x27c69a0` |
| `kimage_voffset` | `0x1927000` |
| `memstart_addr` | `0x1926218` |
| `mm_filemap_add_to_page_cache` event ID | `285` |

Do not carry these constants to another build without re-deriving them from
that build's `vmlinux`/BTF and re-checking the live tracepoint IDs.

## KernelSU stage (`ksu_stage.sh`)

`app/src/main/assets/ksu_stage.sh` is executed by `exp.c` stage 6 with only
`PATH` and `LD_LIBRARY_PATH` in the environment, so it bakes in:

- `WYSSE_MANAGER_PKG='me.weishu.kernelsu'`
- `KMI=android16-6.12`

It scans the official manager's installed library directory for executable
`lib/arm64/libksud.so` (with package-scoped fallbacks and APK extraction),
reloads the stock SELinux policy while permissive, attempts compatible
`late-load` flag forms, waits for `/proc/modules` to contain `kernelsu`,
compares manager and kernel uapi versions (expects 7), emits
`KSU_LOADED`/`KSU_MISSING`/`KSU_STALE`, sets `enforce=1` and exits with the
result. It performs no `/data/adb` cleanup and never calls `ksud unload`.

Only the official KernelSU manager is supported. Other KernelSU forks are
rejected by preflight; FinaSU is **not** supported by this build.
