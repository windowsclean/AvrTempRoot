# Verification and known observations

## Release artifacts

| Artifact | Version | Size | SHA-256 |
| --- | --- | --- | --- |
| `releases/AvrTempRoot-wacom.apk` | `3.0-wacom` (versionCode 7) | 86,610 B | `f0d99b58da8154cf76652105c4f9bf8f1ba97294908cad56c0a4faaea84bf7bc` |
| `releases/AvrTempRoot-checks.apk` | `2.0-checks` (versionCode 6) | 53,673 B | `6d29cde439eb53c284d6bfebe4560cd9e8442d3f96e0954068275f2acbc13743` |

Both APKs are package `com.motoavr.temproot`, signed with APK Signature
Scheme v3 (v1/v2 not present; minSdk is 30) by certificate SHA-256
`53378aca5d6a16dd4e9ad7df0c90a5e9afa36ae1119866c6d42f22875da78ad2`
(`CN=AvrTempRoot, O=OpenCode, C=US`). That private signing key is not
included in this repository; local builds generate a separate key by default.

Pinned assets inside the root APK:

- `app/src/main/assets/exp` — 75,880 B, SHA-256
  `50e37f3d021ac79f85fdc896f5682b7e3528403f7059793b78de67721ea40104`
  (built from `exploit/exp.c`, SHA-256
  `8a72dac030e713bd73b421ed8b4dbf5c05dc287365ae7200283cc03b75a59fa9`).
- `app/src/main/assets/ksu_stage.sh` — 5,196 B, SHA-256
  `cd46c73353710da45a0a3887cc899d3398669b649603e1456da57d65020f9b34`.

Verify the downloaded APKs from `releases/`:

```sh
cd releases
sha256sum -c SHA256SUMS
```

## Target run — temporary KernelSU root (2026-12-29)

Device: Motorola Edge 70 Max (`avr`), Android 17 / SDK 37, build
`A171WWH.15-55` (security patch 2026-11-01), kernel
`6.12.58-android16-6-ga0924fec0959-ab16880834-4k`.

Run on a clean boot (`boot_id=ac004dd2-ba1b-410b-8967-ea5669a9c36c`,
uptime 61 s, MemAvailable 6801 MB, page size 4096) with official KernelSU
v3.3.2 (`me.weishu.kernelsu`, `ksud` uapi 7):

- **Preflight:** `SUMMARY pass=20 fail=0`, shell exit rc=0. Covered uid 2000 /
  `u:r:shell:s0`, Enforcing, exact kernel, `/dev/uhid`, tracefs and filemap
  event ID 285, `/proc/modules`, manager `libksud.so`, `/data/local/tmp`
  writability and absence of a running exploit.
- **Assets:** staged with matching SHA-256 (`exp` and `ksu_stage.sh` above).
- **Exploit (`exp 6 6 48 2`, pid 12813):**
  - KASLR base `kbase=0xffffffd48d300000`
  - page leak 512/512 pages; 576 socket pairs; UAF reclaim found
    (`12017` skbs scanned, `1` modified, holder set 8 socket 0); UAF channel
    alive
  - evdev read gadget worked; image read at `kbase+0x11d1a9` matched
    `0xe8d538411717fc88`; arbitrary write verified
  - `task_struct=0xffffff89ddffac80`, cred patched to uid 0 with full
    capabilities
  - `selinux_state` alias `0xffffff80484c69a0`; enforcing 1 -> 0, initialized
    1, policycap `111001000` -> `101001000`
- **Stage 6:** `ksud late-load --kmi android16-6.12 --package-name
  me.weishu.kernelsu` loaded the module; `/proc/modules` showed `kernelsu`;
  `uapi manager=7 kernel=7 preloaded=0`; `KSU_LOADED`; `enforce=Enforcing`;
  script finished in 737 ms, status 0.
- **Parent:** restored/confirmed Enforcing, `exp` exited rc=0 (`.zkal`
  36,163 B); attempt summary had all success markers true and no
  fatal/stale/missing markers.
- **Root check:** `su: uid=0(root) gid=0(root) groups=0(root)
  context=u:r:ksu:s0`, Enforcing; app logged `ROOT READY — temporary KernelSU
  active until reboot`.

Full successful log (byte-identical): `docs/logs/target-success-2026-12-29.txt`
(45,888 B, 672 lines, SHA-256
`d5bc1e9acbd8e590131c1d1d5e6fc8c056d2890cb218f4e6c8e02cdf0221e398`).

## Read-only checks run (2026-12-29)

The checks-only APK ran on the exact device/kernel before the root attempt
with 24 PASS / 0 FAIL (5 app-level + 19 shell-level), including `/dev/uhid`
O_RDWR, tracefs event ID 285, manager v3.3.2 with executable
`lib/arm64/libksud.so`, `/proc/modules` readable with `kernelsu` absent,
`/data/local/tmp` writable and no running exploit process. It bundles no
exploit assets and only uses zero-byte open probes for tracefs. The checks
APK can be run again to reproduce this result; only the target success log is
kept under `docs/logs/`.

## Known observations / limitations

- **Manager auto-open is best-effort.** The wrapper calls
  `startActivity(getLaunchIntentForPackage("me.weishu.kernelsu"))` after
  success and logs `opened manager ...` when the call returns. On the target
  run, the operator reported KernelSU did not come to the foreground and had
  to be opened manually. This is an Android/OEM background-launch behavior,
  not a module-load failure: `/proc/modules` had `kernelsu`, uapi was 7/7,
  and `su` worked under `u:r:ksu:s0`. Open KernelSU manually if it does not
  appear.
- **First late-load call returned rc=0 before the module was visible.**
  In the successful run, the first `ksud late-load` invocation (with
  `--allow-shell`) returned rc=0 but `/proc/modules` did not yet show the
  module; the fallback invocation returned rc=0 and the module was then
  visible and uapi-compatible. The stage script waits and verifies both
  `/proc/modules` and uapi before reporting `KSU_LOADED`.
- **Official KernelSU only.** The app's manager gate and `ksu_stage.sh` only
  support `me.weishu.kernelsu`. KernelSU forks such as FinaSU (`me.yuki.fina`)
  are not supported by this build.
- **One attempt per boot.** The successful boot's guard was consumed; a
  second attempt on the same boot is refused until a full manual reboot.
  Never kill a parked exploit process; reboot manually to clean up.
- **Temporary root.** A reboot removes the late-loaded module. The bootloader
  remains locked. Do not run `ksud unload`.
