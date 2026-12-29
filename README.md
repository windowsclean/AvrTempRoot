# Avr Temp Root — Motorola Edge 70 Max

Temporary KernelSU root for the **Motorola Edge 70 Max** (`avr`, XT2611-1,
Qualcomm SM8845) with a **locked bootloader**, using the exact-device
[LaudaRoot Wacom UHID UAF chain](https://github.com/onlymykazari/LaudaRoot-exploit)
and a small Android front end driven through Shizuku.

> **Status: working.** Temporary KernelSU root was achieved on the target on
> 2026-12-29 (`uid=0(root)` under `u:r:ksu:s0`, SELinux Enforcing, official
> KernelSU loaded as a live module). Root is temporary until reboot; the
> bootloader stays locked and no system partition is modified.

## Tested device

| | |
| --- | --- |
| Device | Motorola Edge 70 Max (`avr`, XT2611-1) |
| Android | 17 / SDK 37 |
| Build | `A171WWH.15-55` (security patch 2026-11-01) |
| Kernel | `6.12.58-android16-6-ga0924fec0959-ab16880834-4k` (GKI r63, 4 KiB pages) |
| Root manager | Official KernelSU v3.3.2 (`me.weishu.kernelsu`), KMI `android16-6.12` |
| Shell bridge | Shizuku (uid 2000 / `u:r:shell:s0`) |

**This chain is build-specific.** The exploit uses hardcoded offsets for this
exact kernel and the wrapper refuses to launch on any other device/kernel.
Do not run it on another phone or another firmware build.

## Download

| APK | What it does |
| --- | --- |
| [`releases/AvrTempRoot-wacom.apk`](releases/AvrTempRoot-wacom.apk) | Root wrapper `3.0-wacom` (versionCode 7, 86,610 B) |
| [`releases/AvrTempRoot-checks.apk`](releases/AvrTempRoot-checks.apk) | Read-only prerequisite checker `2.0-checks` (versionCode 6, 53,673 B); no exploit assets |

Both are package `com.motoavr.temproot` and can be verified from
`releases/`:

```sh
cd releases
sha256sum -c SHA256SUMS
```

SHA-256:

- `AvrTempRoot-wacom.apk`: `f0d99b58da8154cf76652105c4f9bf8f1ba97294908cad56c0a4faaea84bf7bc`
- `AvrTempRoot-checks.apk`: `6d29cde439eb53c284d6bfebe4560cd9e8442d3f96e0954068275f2acbc13743`

Install with `adb install -r releases/AvrTempRoot-wacom.apk` or from a file
manager. If you want a read-only environment check first, install
`AvrTempRoot-checks.apk`, run it, then install the root APK as an update (the
root APK has the higher versionCode and same package; the opposite order
would be a downgrade and is not needed).

## Safety and requirements

> **Authorized use only on your own device.** This is kernel memory
> corruption research code. A failed run can reboot or panic the phone. It is
> provided as-is, without warranty.

- **Exact device/kernel only:** Motorola Edge 70 Max (`avr`) on
  `6.12.58-android16-6-ga0924fec0959-ab16880834-4k`.
- **Shizuku** must be installed and running (e.g. via Wireless debugging),
  with this app granted permission.
- **Official KernelSU manager** `me.weishu.kernelsu` must be installed
  (tested with v3.3.2). Other KernelSU forks are rejected by preflight.
- Wait **at least 30 s** after boot/unlock and keep **at least 1 GB** of free
  memory.
- **One exploit attempt per boot.** The current boot ID is recorded in
  `/data/local/tmp/.avr_wacom_attempt` before `exp` launches; a second attempt
  on the same boot is refused.
- **Never kill a running or parked `exp`/`zkex*` process** and never run
  `ksud unload`. If an attempt fails or stops, capture the log, then perform a
  **full manual reboot** before retrying.
- Root is per-boot and disappears after reboot. The bootloader stays locked,
  no system partition is modified, and the exploit stages its files only under
  `/data/local/tmp`. The app keeps its own log in app-specific storage.

## Usage

1. *(Optional)* Install `AvrTempRoot-checks.apk`, open it, start Shizuku,
   grant access, and tap **Run checks**. Every line should be `PASS`; it
   performs read-only/zero-byte open probes and bundles no exploit.
2. Do a **full manual reboot** if the current boot already ran an exploit or
   any attempt (otherwise use the fresh boot). Wait at least 30 s, make sure
   Shizuku is running.
3. Install `AvrTempRoot-wacom.apk` and open **Avr Wacom Root**.
4. Grant Shizuku access when prompted. The status screen must show:
   - exact kernel `6.12.58-android16-6-ga0924fec0959-ab16880834-4k`
   - `KernelSU manager: me.weishu.kernelsu ✓`
   - boot guard clear
   - **Root (one attempt)** enabled
5. Tap **Root (one attempt)** once and keep the app in the foreground with
   the screen on. The run typically finishes in under a couple of minutes;
   monitoring is capped at 20 minutes.
6. On success, the app logs `ROOT READY — temporary KernelSU active until
   reboot` and tries to open KernelSU. **If KernelSU does not come to the
   foreground, open it manually** — `startActivity` is best-effort and Android
   can ignore background launches. The tested run verified the live
   `kernelsu` module, matching uapi 7/7 and root via `su`; open KernelSU
   manually to inspect or manage apps.
7. On failure, timeout or parked state: **do not kill the app or exploit
   process.** Use **Share logs** and reboot manually before any retry.

### What a successful log looks like

- `[+] preflight gates passed` (`SUMMARY pass=20 fail=0` on the tested run)
- `[+] kbase=...`, `512/512` pages leaked, UAF channel alive, evdev read/write
  gadget verified, `uid 0 with full capabilities`, `SELinux permissive`
- `KSU_LOADED`, `uapi manager=7 kernel=7`, `stage 6 done, SELinux enforcing
  again`, `exp process exited rc=0`
- `attempt summary: kbase=true arbRead=true arbWrite=true uid0=true
  permissive=true KSU_LOADED=true loaded=true stage6=true ... rc=0`
- `su: uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0`

The full tested target log is in
[`docs/logs/target-success-2026-12-29.txt`](docs/logs/target-success-2026-12-29.txt)
and the runs are summarized in
[`docs/VERIFICATION.md`](docs/VERIFICATION.md).

## How it works

The wrapper stages a pinned static `exp` binary and a dedicated
`ksu_stage.sh` into `/data/local/tmp`, runs uid-2000 preflight checks through
Shizuku, records the boot guard, launches `exp 6 6 48 2` once, tails its
O_SYNC debug log, and verifies the loaded module with `su`.

Under the hood, the upstream exploit defeats KASLR through tracefs, leaks
page-cache pages to get attacker-controlled kernel memory, reclaims a freed
Wacom `input_dev` through its dangling `shared->touch_input` with a unix skb
fake device, turns the evdev client store into an arbitrary read/write
gadget, patches `cred`, enters SELinux permissive through the writable
linear-map alias of `selinux_state`, and late-loads KernelSU. See
[`docs/CHAIN.md`](docs/CHAIN.md) for the full stage description, the wrapper's
safety controls, and the exact-build offsets.

## Repository layout

```text
app/                 main wrapper source (Manifest, MainActivity, LogProvider, assets)
checks/              read-only prerequisite checker source
exploit/             upstream LaudaRoot-exploit snapshot (exp.c, README, build.sh, LICENSE, hostmodel)
releases/            prebuilt APKs and SHA256SUMS
docs/CHAIN.md        technical chain / wrapper contract / device-specific constants
docs/VERIFICATION.md artifact hashes, target run summary, known observations
docs/logs/           byte-identical target success log
third_party/         third-party license texts (Shizuku API, AndroidX)
fetch-shizuku.sh     fetch pinned Shizuku API jars for building
build-exp.sh         rebuild the static aarch64 exploit binary
build-wacom-apk.sh   build the root wrapper APK
build-checks-apk.sh  build the read-only checks APK
```

## Build from source

Requirements on Linux:

- JDK (`javac`, `jar`, `keytool`) and `bash`
- Android SDK build-tools (`aapt2`, `d8`, `apksigner`)
- Android SDK platform `android.jar` (API 33 or newer; the scripts search
  API 36 through 33 in `ANDROID_HOME`, `ANDROID_SDK_ROOT` or `~/Android/Sdk`,
  or use `ANDROID_JAR`)
- `curl`, `zip`, `unzip`, `sha256sum`
- To rebuild the exploit binary: `clang` with aarch64 target + `lld` and
  `llvm-readelf`/`llvm-nm`

```sh
# 1. Fetch pinned Shizuku API jars into deps/shizuku/ (gitignored)
bash fetch-shizuku.sh

# 2. Build the root wrapper -> dist/AvrTempRoot-wacom.apk
bash build-wacom-apk.sh

# 3. Optional: build the read-only checks APK -> dist/AvrTempRoot-checks.apk
bash build-checks-apk.sh

# Optional: rebuild the exploit binary from exploit/exp.c
bash build-exp.sh
```

The APK build scripts check the pinned source/asset SHA-256 values
(`exploit/exp.c`, `app/src/main/assets/exp`,
`app/src/main/assets/ksu_stage.sh`) and verify the resulting manifest, DEX
markers and embedded assets. By default they generate a local signing key at
`keystore/avrroot.keystore` (gitignored); override with `KEYSTORE`,
`KEY_ALIAS`, `KEYSTORE_PASS`, `KEY_PASS`, and optionally enforce a signer
with `EXPECTED_CERT_SHA`. A local build signed with your own key cannot
update over the release APK signed by the project key; uninstall first if you
switch signers.

`exp` is compiled from the pinned upstream `exploit/exp.c`. A different
clang/lld version may produce a different binary; `build-exp.sh` warns when
its hash differs from the release-pinned `EXPECTED_EXP_SHA`. If you intend to
ship a rebuilt binary, update `EXPECTED_EXP_SHA` in
`app/src/main/java/com/motoavr/temproot/MainActivity.java` and `EXP_SHA` in
`build-wacom-apk.sh` (the wrapper rejects staging a binary whose SHA does not
match its compiled-in pin).

## Provenance and credits

- Exploit chain: [onlymykazari/LaudaRoot-exploit](https://github.com/onlymykazari/LaudaRoot-exploit)
  (`exploit/` snapshot at commit `e14839299aa216cc48f608e820594686d7143b4f`;
  original exact-device chain commit `d01244c209f408bce490581964131622da0bfa59`),
  MIT license.
- Shizuku API: [RikkaApps/Shizuku-API](https://github.com/RikkaApps/Shizuku-API)
  (`dev.rikka.shizuku:*:13.1.5`, MIT), fetched at build time by
  `fetch-shizuku.sh`.
- KernelSU: [tiann/KernelSU](https://github.com/tiann/KernelSU) (GPL-3.0) is
  not bundled; the user installs the official manager separately and the
  wrapper calls its `ksud late-load`.
- Wrapper, checks app and build scripts in this repository: MIT (see
  [`LICENSE`](LICENSE)); third-party notices are in
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## License

MIT. See [`LICENSE`](LICENSE), [`exploit/LICENSE`](exploit/LICENSE),
[`third_party/`](third_party/) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
