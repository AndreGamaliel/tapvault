# TapVault

All-in-one Android **NFC Card Vault, Live Volatile NCI 2.0 Emulator (LSPosed), Indonesian e-Money Reader, Dump Codec, Type-4A HCE, and Physical Magic/NTAG Card Writer**.

Ported to a standalone Android app + LSPosed module from [Yasvara's `tempel`](https://github.com/Yasvara/android_vendor_yasvara/tree/yasvara-17.0/tempel) Rust NFC engine and verified on **HyperOS 3 / Android 16 (`onyx`, NXP SN220U FW `01.01.3f`)**.

## Features

1. **Card Vault & Live Volatile NCI 2.0 Emulation (`com.android.nfc` LSPosed Bridge)**
   * Emulates **Type-A** (4/7/10-byte UID + ATQA + SAK + ATS), **Type-B** (PUPI + AppData), and **Type-F / FeliCa** (System Code + arbitrary 8-byte IDm + PMm) by writing strictly to **volatile RAM** NCI 2.0 registers (`0x30..0x59`, `0x85`) — never touches NFC chip EEPROM.
   * Snapshots your device's original Type-A listen registers before the first override so **Restore** cleanly reverts RAM state.
   * Authenticated IPC (`PendingIntent` creator package check) between the app UI and `com.android.nfc`.
2. **NFC Scanner & Indonesian e-Money Reader**
   * Scans NFC-A, NFC-B, NFC-F, and NFC-V tags, classifies cards, and reports honest emulation/write compatibility.
   * Read-only balance & card number inspector for **Mandiri e-Money**, **BCA Flazz**, **BNI TapCash**, and **BRI Brizzi**.
   * Reads default-key MIFARE Classic sectors and NTAG213/215/216 pages.
3. **Dump Import / Export**
   * Supports **Flipper Zero `.nfc`** (v4), **MIFARE Classic Tool `.mct`**, and raw **`.bin`** dumps.
4. **Physical Card Writer (with Anti-Brick Guards)**
   * Supports **MIFARE Gen2 / CUID**, **Gen3 APDU**, **Gen4 Ultimate Magic Card**, **NTAG213/215/216 (NDEF or user pages)**, **FeliCa Lite-S**, and **ISO 15693 / NFC-V**.
   * Validates MIFARE sector trailer access bits and blocks accidental writes to NTAG OTP/lock/CFG pages.
5. **Type-4A NDEF & Scripted ISO-DEP HCE**
   * Built-in `HostApduService` for virtual NDEF tags (URL, Text, Wi-Fi, vCard) and custom `REQHEX -> RSPHEX` APDU scripts with dynamic AID registration.

> **Note on hardware security limits:** Live UID/IDm emulation works on UID-based access readers (door locks, office/kos/apartment badges, elevators). Encrypted transit/payment balances (KRL KMT, Mandiri e-Money, Flazz, TapCash, Brizzi, EMV bank cards) are protected by hardware keys inside the physical chip and cannot be cloned for payment by any phone.

---

## Option 1: Download Prebuilt APK

1. Download **`TapVault-signed.apk`** from the [Releases](https://github.com/AndreGamaliel/tapvault/releases) page.
2. Install the APK on your phone.
3. *(Required for live NCI 2.0 UID/IDm emulation; optional for scanning, e-Money reading, HCE, and writing)*:
   * Open **LSPosed Manager** → enable **TapVault** → check **NFC Service** (`com.android.nfc`) in scope.
   * **Reboot** (or restart `com.android.nfc`).
4. Open **TapVault** — the top-right status pill will turn green when the `com.android.nfc` bridge is active.

---

## Option 2: Compile From Source

No Android Studio or Gradle is required — `build.sh` compiles directly using `javac`, `d8`, `aapt2`, `zipalign`, `apksigner`, and `python3` with compile-only Xposed stubs.

### 1. Install dependencies

**Arch Linux (via `paru` / `yay`):**
```bash
paru -S jdk21-openjdk android-sdk-build-tools android-platform
```

**Other Linux distros:**
Install **JDK 17 or 21**, **Python 3**, and the Android SDK **`build-tools`** + **`platforms;android-35` (or newer)**, then export `ANDROID_HOME=/path/to/android-sdk`.

### 2. Clone and build
```bash
git clone https://github.com/AndreGamaliel/tapvault.git
cd tapvault
./build.sh
```

The signed APK is written to `./TapVault-signed.apk`.

*(Optional)* Custom signing keystore:
```bash
KEYSTORE_PATH=/path/to/my.jks KEY_ALIAS=myalias KEY_PASS=mypass ./build.sh
```

### Project Layout (for UI customization)
* `src/com/andregamaliel/tapvault/ui/MainActivity.java` — Main UI (Vault, Scan, Writer, HCE/Tools tabs)
* `src/com/andregamaliel/tapvault/core/` — Pure-Java NFC codecs (`NciCodec`, `TagEngine`, `ApduEngine`, `VaultStore`, `HexUtil`)
* `src/com/andregamaliel/tapvault/hook/` — LSPosed `com.android.nfc` NCI 2.0 bridge (`NfcHookEntry`, `NfcBridgeProtocol`)
* `src/com/andregamaliel/tapvault/service/` — Hardware reader/writer (`NfcHardwareOps`) & HCE service (`TapVaultHceService`)
* `res/drawable/ic_launcher_*.xml` — Adaptive contactless card vector icon

### GitHub Actions Auto-Build & Release
Every push to `main` builds `TapVault-signed.apk` as a workflow artifact, and pushing a version tag (e.g. `git tag v1.1 && git push origin v1.1`) or running `workflow_dispatch` with a tag automatically publishes the signed APK to GitHub Releases.

---

## Credits & License

* NCI 2.0 encoders, tag/dump codecs, anti-brick guards, and e-Money decoders ported from **The Yasvara Project**'s [`tempel`](https://github.com/Yasvara/android_vendor_yasvara/tree/yasvara-17.0/tempel).
* Licensed under **Apache-2.0** — see [LICENSE](LICENSE).
