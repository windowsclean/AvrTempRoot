# Third-party notices

This repository builds on and/or links against the following third-party
projects. They are not owned by this project and remain under their own
licenses.

## LaudaRoot-exploit

- Upstream: <https://github.com/onlymykazari/LaudaRoot-exploit>
- Snapshot in this repository: `exploit/` (commit
  `e14839299aa216cc48f608e820594686d7143b4f`; original chain commit
  `d01244c209f408bce490581964131622da0bfa59`)
- License: MIT (see `exploit/LICENSE`)
- Copyright: LaudaRoot authors

The static exploit binary `app/src/main/assets/exp` is compiled from
`exploit/exp.c`.

## Shizuku API

- Upstream: <https://github.com/RikkaApps/Shizuku-API>
- Artifacts: `dev.rikka.shizuku:{api,aidl,shared,provider}:13.1.5`
  (Maven Central), downloaded at build time by `fetch-shizuku.sh`
- License: MIT (see `third_party/Shizuku-API-LICENSE`)
- Copyright: RikkaW

The Shizuku API/provider classes are compiled into the wrapper APKs. The
Shizuku app itself is a separate user-installed application and is not
redistributed here.

## AndroidX Annotation

- Artifact: `androidx.annotation:annotation:1.3.0` (Google Maven, runtime
  dependency of Shizuku API)
- License: Apache License 2.0 (see `third_party/AndroidX-LICENSE.txt`)
- Copyright: The Android Open Source Project

## KernelSU

- Upstream: <https://github.com/tiann/KernelSU>
- License: GPL-3.0

KernelSU is **not** bundled in this repository or in these APKs. The wrapper
invokes the user-installed official KernelSU manager's `ksud late-load` at
runtime; the user must install and license that manager separately.
