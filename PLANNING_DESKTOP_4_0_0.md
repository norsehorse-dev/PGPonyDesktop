# PGPony Desktop 4.0.0 Planning

Status: Rev 3, 2026-12-12. Base: 3.1.1 (merged into main on Dec 12, 5d7106e), plus the vendor sync to the Android
v4.8.5 tag. Where this document says "the v4.8.0 tag" for the sync, read v4.8.5 (decided Dec 12, below).
Release model: as 3.0.0, no release candidates; each stage is self-tested on the Mac, the Windows VM and Linux.

Size tags: S (an evening), M (a few evenings), L (a week or more of evenings).

## Theme

Split from 3.1.0 on Nov 2, when 3.1.0 grew too large for a minor version. 3.1.0 keeps the vendor sync to
Android v4.7.3, #14 (ML-DSA large files), portable mode, and the app lock with the duress PIN. 4.0.0 takes the
items that change how keys are held and how the app is installed: keys generated in the computer's TPM or Secure
Enclave (section 1), key files wrapped with an OS-held key (section 2), an apt repository (section 3), and the
desktop screens for the Android 4.7.0 engine that 3.1.0 already carries (section 4).

Nov 4: Android 4.8.0 now ships first, so 4.0.0 vendors from the v4.8.0 tag and waits for it (this reverses the
Nov 2 call that 4.0.0 would not wait). The item parked for 4.8.0 comes back in (section 5), and 4.0.0 gains the new
recipient picker and recipient groups (section 6), which Android builds first in 4.8.0.

Dec 12: 4.0.0 vendors from the Android v4.8.5 tag, not v4.8.0. Desktop 3.1.1 shipped Bouncy Castle 1.87 with
`BcPqcCompat`, and main took it by merging release-3.1.1. The v4.8.0 engine is written for 1.85 (the old ML-KEM and
ML-DSA packages, no `BcPqcCompat`) and does not compile on 1.87, so a sync to v4.8.0 would force Bouncy Castle back
to 1.85 or a third hand port of the same edits. Android carries the 1.87 work from 4.8.5 RC4, so the first tag
desktop can sync to without leaving 1.87 is v4.8.5. One sync, when that tag exists. Until then `vendor/` stays at
v4.7.3 with the 3.1.1 exception recorded in `vendor/README.md`.

## 0. Rules for this cycle

- Same rules as 3.0.0 and 3.1.0: vendor from an Android tag, never hand-edit vendored files, fixes to vendored code
  land upstream first, and a recorded exception in `vendor/README.md` when desktop takes a file ahead of the tag.
- No personal names or handles in this doc, commits or release notes. Issue numbers or "a user" only.
- No em dashes or en dashes.
- New strings land in all twelve languages (Polish joins with the 4.8.0 sync, section 8.1.5), translated by one
  agent and re-read by a second.

## 1. Keys generated in the computer's TPM or Secure Enclave (L, user request)

Origin: a user, Oct 2026: generate hardware-backed keys on the device itself (no separate hardware key), to use
in workflows that link his devices together.

Today: hardware-backed keys exist only through an OpenPGP card over PC/SC (YubiKey, Token2, Nitrokey):
on-card generation (DesktopCardKeygen, RSA; vendored EdDSA path), keytocard, and card sign / decrypt / ssh-agent.
There is nothing for the computer's own TPM 2.0 (Linux, Windows) or the Mac's Secure Enclave. Outside the app,
GnuPG 2.3+ has `keytotpm` (Linux, tpm2d), which moves an existing software key into the TPM; it does not
generate one there, and the key existed in software first.

Limits that shape the feature:

- TPM 2.0 and the Secure Enclave do P-256 (TPMs also RSA 2048, some 3072). No Ed25519 / X25519 on most TPMs and
  none on the Enclave, and no ML-DSA / ML-KEM anywhere. So these keys are OpenPGP v4 ECDSA P-256 (algo 19)
  primary + ECDH P-256 (algo 18) subkey, which gpg, Sequoia, OpenKeychain and PGPony mobile all read.
- The private key never leaves the chip: no backup, no export, no move to another computer. Clearing the TPM
  (fTPM reset on a firmware update, "clear TPM" in the BIOS, a new motherboard) or replacing the Mac loses it.
  For several devices the model is one key per device, shared as public keys (pairing already moves those).

Work:

1. Platform key seam. Mirror the card path, which already splits the private operation from the OpenPGP
   packets: a PlatformPGPContentSigner next to CardPGPContentSigner, a PlatformPublicKeyDataDecryptorFactory
   next to CardPublicKeyDataDecryptorFactory (reusing Rfc6637 / EcdhCipherData for the KDF and key unwrap),
   and P-256 ECDSA / ECDH public-key packet building next to CardKeyPacketBuilder (today hardcoded to EdDSA /
   Cv25519; the RSA twin is desktop-only). The P-256 packet code is portable, so it lands upstream in
   PGPonyAndroid first and is vendored (it would also serve Android Keystore / StrongBox later); only the OS
   bindings are desktop twins.
   Built Nov 10 (stage 1, desktop only so nothing changes in PGPonyAndroid before the v4.8.0 tag): `PlatformKey.kt`
   (the `PlatformPrivateKey` interface: sign a digest, do ECDH), `P256KeyPackets.kt` (key bodies and the
   certificate, signing injected, the twin of `RsaCardPackets`) and `PlatformPgp.kt` (the signer and the decryptor
   factory), with `PlatformKeyCoreTest` running a software P-256 key in the chip's place. The three files use no
   desktop class and move upstream as they stand after the tag. Still to do there: the engine entry points that
   take a card session today (encrypt and sign, `CardSigningService`, `CardDecryptService`, the ssh path) need a
   form that takes any signer or decryptor. That is engine code, so it lands in PGPonyAndroid after v4.8.0 and
   desktop takes it from 4.8.1 or as a recorded exception.
   Order of the OS bindings (Nov 10): Windows first, since it runs from a dev build in the VM.
   Stage 2, written Nov 10: `WindowsTpmKey.kt`, CNG's Platform Crypto Provider through JNA (a new dependency,
   `net.java.dev.jna:jna`, so `gradle/verification-metadata.xml` gains its entries). Two persisted keys per
   OpenPGP key, since CNG fixes a key's use: ECDSA_P256 to sign, ECDH_P256 to agree. The peer's public key is
   imported into the same provider, and the raw secret comes back little-endian from the "TRUNCATE" KDF. No PIN
   yet. `WindowsTpmKeyTest` makes and deletes real keys, on Windows only, with `-DrunTpm=true`.
   Run Nov 10 in the Windows 11 ARM VM (VMware's virtual TPM 2.0): 4 tests, 0 failures, 0 skipped. Keys made in
   the TPM, both self-signatures and a document signature verified by Bouncy Castle, and a message encrypted by
   Bouncy Castle alone opened through the TPM's ECDH. `tools/windows-tpm-test.cmd` runs it from Explorer. Not yet
   run on a physical TPM or on x64 Windows.
   Stage 3, built Nov 10: `PlatformKeyStore.kt` (platform-keys.json beside the key files ties a fingerprint to
   its two chip keys; the chip is behind `PlatformKeyProvider`, one per OS), the keyring hooks (a generated key's
   certificate goes through the normal import; a purge, Clear All Data and the duress wipe delete the chip keys;
   Recently Deleted keeps them; a portable copy gets no chip), "Generate in this computer's TPM" in Generate and a
   THIS COMPUTER badge on the key row, in eleven languages. Decided Nov 10: the keyring row stays a plain public
   key and desktop's own screens ask the store whether a fingerprint is in the chip, so nothing vendored changes
   and a backup or pairing carries it as the public key it is.
   Decided Dec 12: `PlatformKey.kt`, `P256KeyPackets.kt`, `PlatformPgp.kt` and the generalized entry points go into
   PGPonyAndroid in 4.8.5 RC4, and desktop takes them with the v4.8.5 sync. As of Dec 12 none of it is in any
   Android tag (checked v4.8.0 and v4.8.4) or in the Android working tree. Checked the same day on main: the signer
   and the decryptor factory are called from nowhere outside `PlatformPgp.kt`, and nothing gates the Generate choice
   (it shows whenever the chip answers), so the rule below still has to be enforced before a release.
   Sign and decrypt with a chip key wait for the v4.8.0 tag (decided Nov 10): they are built upstream, as the
   generalized entry points above, and not as desktop copies. Until then a chip key can be generated and listed
   but not used, so the Generate choice must not ship in a release before that lands. Not yet run in the app on
   Windows: only the store and TPM tests have run there.
   Dec 28, read before the release notes: still true on main after the v4.8.5 sync. The signer and the
   decryptor factory are called from nowhere outside `PlatformPgp.kt`, and nothing of them is in `vendor/`. So
   the rule is enforced now: "Generate in this computer's chip" shows only with `-Dpgpony.platformKeys=true`
   (`PlatformKeyStore.generateOffered()`, asked in Gui.kt before the chip is). 4.0.0 ships WITHOUT keys in the
   chip; the bindings, the store and their tests stay in the tree, and a key made by a development build keeps
   its badge and its wipe hooks. Using a chip key (sign, decrypt, ssh-agent, the git shim) moves to 4.1.0 with
   the engine entry points. The release notes must not mention it.
2. OS bindings:
   - Windows: CNG Platform Crypto Provider through JNA (`NCryptOpenStorageProvider` with
     `MS_PLATFORM_CRYPTO_PROVIDER`, ECDSA_P256 for signing, ECDH_P256 with `NCryptSecretAgreement` for decrypt).
     Nothing to install.
   - Linux: TPM 2.0. Either `tpm2-pkcs11` through the JDK's SunPKCS11 provider (least new code, but needs the
     user to install and init a token) or `libtss2-esys` through JNA (more code, needs `/dev/tpmrm0` access via
     the `tss` group). Decided Nov 2 (3.1.0 Q6): libtss2 through JNA.
     Changed Nov 10: PGPony writes the TPM 2.0 commands itself to `/dev/tpmrm0`, with no library. Six commands
     (CreatePrimary, Create, Load, Sign, ECDH_ZGen, FlushContext) are built in `Tpm2Wire.kt` and checked byte for
     byte in unit tests; libtss2's C structures would have had to be reproduced by hand in JNA with only a real
     TPM to check them. `LinuxTpmKey.kt`: the TPM stores nothing. Each key is a file of two TPM-wrapped blobs under
     `platform/` in the data folder, loaded under a storage key that is made again from a fixed template for each
     operation. The user still has to be in the `tss` group. Written Nov 10 and tested against a software TPM,
     then run on a physical TPM (Debian 13 amd64 server, `-DrunTpm=true`): 10 tests, none skipped, none failed.
     Two things found on the way. Debian leaves `/dev/tpmrm0` as `root:root` until `tpm-udev` is installed, so
     the Linux install notes must name that package as well as the `tss` group. And the Debian arm64 VM under
     VMware cannot be used for this: its kernel has no TIS driver (`CONFIG_TCG_TIS` is not set) and never
     creates the device for VMware's virtual TPM, so on arm64 Linux the binding is untested.
   - macOS: Secure Enclave P-256 through Security.framework (`kSecAttrTokenIDSecureEnclave`, sign and
     `SecKeyCopyKeyExchangeResult`). Needs the signed and notarized build with a keychain-access-groups
     entitlement, so it only works from the release dmg. A small Swift helper or JNA on Security.framework.
     Written Nov 10: `MacEnclaveKey.kt`, JNA on Security.framework, no helper. Checked first whether the
     entitlement could be avoided: a key that is not stored in the keychain needs none, and can be kept as a
     wrapped blob in a file, but restoring that blob from Security.framework uses an attribute Apple does not
     document. Decided Nov 10: the keychain, as planned. Keys are permanent items in the data protection
     keychain, found by application tag, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (the ssh-agent keeps
     working while the screen is locked), no Touch ID prompt yet. `isAvailable()` is false unless the running
     app carries `keychain-access-groups`, so a dev build shows no Secure Enclave choice.
     `MacEnclaveKeyTest` with `-DrunTpm=true` runs the real Enclave from a dev build with keys that are not
     stored (those need no entitlement): certificate, signature, ECDH and 300 signatures through the DER
     conversion. Not covered by any test: the three keychain calls (make permanent, find, delete), which only
     run in the signed app.
     Still to do before it can be used: the release build has to carry `com.apple.application-identifier` and
     `keychain-access-groups` for `app.pgpony.desktop`, authorised by a Developer ID provisioning profile
     embedded in the app. Setting an entitlements file in the Compose build replaces the plugin's default one,
     so the defaults the JVM needs have to be carried over, and JNA's native library has to load under the
     hardened runtime. Then one signed build, and Generate, sign, decrypt and delete checked in it by hand.
3. UI: "Generate on this computer" beside "Generate on card" in key creation, with an optional PIN (TPM
   authValue / Enclave user presence or Touch ID). The certificate list gets the same kind of badge planned for
   card-linked keys. Setup says plainly that the key cannot be backed up and suggests also encrypting to a second
   key (another device or a card).
4. Everywhere a card key works, a platform key works: sign, decrypt, git signing shim, ssh-agent (ecdsa-sha2-nistp256),
   SOP CLI. Backup and Clear All Data handle a key whose secret is a handle, not key material; Clear All Data and
   the duress wipe (3.1.0 section 2.2) also delete the TPM / Enclave key.

Test: per OS, generate, sign, decrypt, and a message encrypted by gpg and by PGPony Android to the new public key
opens; the key ring file copied to another computer decrypts nothing; deleting the platform key makes decrypt
fail with a plain message; an offline test with a software P-256 key in place of the chip checks the packets and
fingerprint against real gpg, the same way the RSA card keygen test does.

## 2. Key files wrapped with an OS-held key (M to L, from 3.1.0 Q2)

Origin: 3.1.0 Q2, answered Nov 2: wrap the key files with an OS-held key so a duress wipe can destroy that one key
and make the files unreadable at once, whatever the disk does. Installed copies only.

Why: on an SSD or a copy-on-write file system (APFS, btrfs), overwriting a key file does not guarantee the old
blocks are gone. 3.1.0 says so in the duress setup text. Destroying one small OS-held key closes that gap for every
key file at once.

Work:

- A random 256-bit wrapping key, held by the OS: macOS Keychain (a generic password item, this app only), Windows
  DPAPI (CurrentUser scope, the wrapped key in the data folder), Linux libsecret (Secret Service), with a plain
  message and the current behavior when no Secret Service is running.
- `KeyMaterialStore` encrypts every key file with it (AES-256-GCM, the file name as associated data). Existing files
  are wrapped on the first start after the update; a crash midway leaves each file readable either way.
- Clear All Data and the duress wipe delete the OS-held key first, then the files as today.
- Backups are unchanged: they carry the keys under the backup passphrase, not under the OS key.
- Portable copies never use it (3.1.0 section 3e.5 keeps the passphrase-only rule there), and `--data-dir`
  pointing at a drive is treated the same way.

Built Dec 12 (stage 1, the portable half, no OS binding yet): `KeyFileWrap.kt` and the hooks in
`KeyMaterialStore`, with `KeyFileWrapTest` on a fake OS key store.
- Format: `PGPonyKW` and a version octet, a 12-octet nonce, then AES-256-GCM. The associated data is that header
  and the file name. Public key files are sealed too, since the store holds both halves.
- The seam is `OsKeyStore` (load, storeIfAbsent, delete). `storeIfAbsent` never replaces a key, so two copies of
  the app starting together end with one key; each binding has to use the OS's own add-if-absent for that.
- `OsKeyStores.current()` answers null until a binding lands, so nothing changes in a build yet: installed copies
  still write plain files. The GUI, the command line, the git shim and the wipe's own keyring pass
  `KeyFileWrap.default()`; SOP scratch keyrings, the self-test and portable copies pass nothing and stay plain.
- Three states. Sealing; plain (no store, or the store refused to make a key while nothing was sealed); and key
  gone (sealed files with no key in the OS: no new key is made, reads and writes throw `KeyFileWrapException`,
  and no plain file is written beside sealed ones).
- Wipe order: `DesktopKeyEdits.purgeEverything` destroys the OS key as its first act, and both Clear All Data and
  the duress wipe come through it.
- Stage 2, written Dec 12: `MacKeychainKeyStore.kt`, a generic password item in the login keychain through JNA
  (service `app.pgpony.desktop.keyfiles`). The login keychain needs no entitlement, so the binding runs from a
  dev build; `MacKeychainKeyStoreTest` makes and deletes a real item under a service name of its own, with
  `-DrunKeychain=true`. Sealing stays off in every build unless it is started with `-Dpgpony.keyFileWrap=true`
  (`OsKeyStores.SWITCH`), because a dev build shares its data folder with the installed app and 3.1.1 cannot read
  sealed files. Open for the signed build, by hand: whether the `pgpony` command and the git shim inside the app
  read the item without a Keychain prompt of their own, and what a locked login keychain does over ssh.
- Stage 3, written Dec 12: `WindowsDpapiKeyStore.kt`, `CryptProtectData` for the current user through JNA, with
  the sealed key as `keyfile-wrap.dpapi` in the data folder. A blob that does not open is never replaced, so a
  data folder copied from another computer with its blob stays plain there until that file is removed by hand.
  `WindowsDpapiKeyStoreTest` runs in every test run on Windows (it writes only to a temporary folder);
  `tools/windows-dpapi-test.cmd` runs it from Explorer. Behind the same switch as the Keychain.
  Run Dec 12 in the Windows 11 ARM VM from a fresh clone: 3 tests, 0 skipped, 0 failures (the first build there
  took 17 minutes). Not run on x64 Windows.
- Stage 4, written Dec 12: `LinuxSecretServiceKeyStore.kt`, libsecret's password calls through JNA, the key as
  64 hex digits in the default collection. The Secret Service has no add-if-absent, so making a key is done
  under a file lock in the data folder (`keyfile-wrap.lock`). With no Secret Service or no libsecret every call
  fails and the files stay plain. `LinuxSecretServiceKeyStoreTest` makes and deletes a real item under an
  attribute value of its own, with `-DrunSecretService=true`, in a desktop session only. The SecretSchema is
  laid out by hand for 64-bit Linux and the calls take variable arguments, so this is the binding most in need
  of its run on both amd64 and arm64.
  Run Dec 12 in the Debian VM, in a desktop session: 2 tests, 0 skipped, 0 failures. Not run on amd64.
- Stage 5, written Dec 12: the messages, and who seals.
  - Decided Dec 12: only the packaged app seals (`OsKeyStores.sealsByDefault`, from `jpackage.app-path`). A
    development run shares its data folder with the installed app, which on 3.1.1 cannot read sealed files, so
    `gradlew run` and the tests keep plain files. `-Dpgpony.keyFileWrap=true` seals from a development run and
    `=false` keeps a packaged app plain. From this stage on, ANY packaged build from main seals the data folder
    of the user who runs it, the build made for the signed-build checks included.
  - `KeyFileWrapException` carries a sentence the user can read (key gone, store not reachable, file does not
    open), so the command line and a failed operation say it. The store finds the first two once, when it
    opens (`KeyMaterialStore.wrapProblem`), and the app says it in one dialog at start (`KeyFileWrapNotice`)
    with what to do: Clear All Data and restore from a backup, or unlock or start the key store.
  - About gets a Key files line: sealed and by which store, not sealed because no store answered, or the
    problem. Nothing is shown for a portable copy or a development run.
  - The duress PIN setup keeps its 3.1.0 disk note and, where the files are sealed, adds what that gives and
    no more: the wipe removes the OS-held key first, and what the disk still holds opens only with the user's
    sign-in to the computer.
  - Ten new strings in English and the eleven current languages, re-read by a second reader; Polish in the
    final sweep.
- What "destroy the key" is worth, found while building the bindings (Dec 12). The Why above says destroying
  one OS-held key closes the gap "whatever the disk does". That holds only as far as the OS store itself can
  forget. The DPAPI blob is a file on the same disk, and the login keychain and the Secret Service keep their
  items in files too, so old blocks of the key can outlive the delete like any other file's. What section 2
  does give: the leftover is one small item, not every key file, and it opens only with the user's OS sign-in
  (the Windows account, the login keychain password), where a plain key file needed nothing. The duress setup
  text must say that much and no more. A key a chip can be told to forget would close the gap for real
  (section 1's TPM and Secure Enclave keys are the nearest thing); wrapping the wrapping key with one is a
  possible later step, not in this plan.
- Stage 6, written Dec 12: the Linux TPM key files (`platform/*.tpm`, section 1) are sealed with the same key.
  A blob opens only in the TPM that made it, but that TPM stays in the computer, so a blob the disk still
  holds after a wipe could be loaded again; sealed, it also needs the OS-held key. A file from before sealing is
  sealed the first time it is read. A sealed file whose key is gone reads as a missing TPM key. Tested with the
  software TPM and a key store in memory. Decided the same day: `platform-keys.json` stays plain. It is an
  index of fingerprints and chip key names with no key material, and the Windows and macOS keys it names are
  deleted in the chip's own store.
- Stage 7, written Dec 14: the way back. `pgpony unseal-key-files [--forget-key]` (`KeyFileUnseal` in
  KeyFileWrap.kt) rewrites every sealed key file as a plain one, so 3.1.1 and a development run can read the
  folder again. Each file is opened first, replaced in one atomic step and read back; a file that does not
  open is left untouched and reported; the OS-held key is removed only with `--forget-key` and only once every
  file is plain. The verb does not open the keyring, since a copy that seals would seal the files again at
  once. Why it exists: the first signed build made for the checks below was run on a real data folder, which
  sealed it with no way back, and 3.1.1 and `gradlew run` could no longer read it. The signed-build checklist
  must say, at its first line, to use a spare macOS user.
- Signed build, first results (Dec 14, a Developer ID build with the hardened runtime, not notarized): the
  Keychain item was made and the key files were sealed, with nothing about JNA in the log, so the binding
  works in a release-style build. Not yet checked: the command line and git shim reading the item without a
  prompt, a locked login keychain over ssh, the dialog and About line for a missing key, and the duress note.
- The way back, first real run (Dec 14): `unseal-key-files` on a data folder a signed build had sealed, run
  from a plain `java` with the program jars on the class path: 93 files, 93 unsealed, none failed, the Keychain
  key kept; the files read as armored keys again and a development run showed the keyring. Two things learned.
  With a PGPony PIN set the verb needs a real terminal, so `./gradlew run --args=...` cannot run it. And that
  the count was 93, not the 29 secret key files: a sealing build seals every file in `keys/`, public ones too.
- Open, the same evening: `createDistributable` failed three times in `codesign` on a library of the bundled
  runtime, signed and unsigned alike (the unsigned run fails in `codesign --remove-signature`). A `jspawnhelper`
  left running from the first signed build, inside the build folder, was found afterwards and stopped; whether
  it was the cause is not known. With it stopped, `clean createDistributable` built and signed again at the
  first try (two things changed at once, the leftover and the clean, so the cause stays unproven). The same
  leftover held the single-instance lock, so a
  development run handed off to nothing and exited at once.
- Signed build checks on the Mac, done (Dec 14, in a spare macOS user, `docs/SIGNED_BUILD_CHECKS_MAC.md`
  sections 2 to 7, all passed): first start makes the Keychain item and seals every key file, with no
  Keychain prompt; the command line and the git shim read the item with no prompt; with the login keychain
  locked over ssh the command line does not hang, says the key store cannot be reached and exits non-zero,
  and works again after an unlock; the duress setup shows the sealed wording; with the item deleted the app
  shows "Key files cannot be opened" and the command line gives the same reason; Clear All Data, reached
  from Settings after the dialog, starts over with a new key; `unseal-key-files` and `--forget-key` behave
  as written. The build was Developer ID signed with the hardened runtime, not notarized.
- Dec 28, a crash found on a real data folder (Dec 25): sealed key files that could not be opened, 64 keys,
  and the app closed some seconds after the notice with an error box carrying the same sentence. Read from the
  code, not from a stack trace: the automatic key refresh (Settings, off by default, first pass 15 seconds
  after start) fetched a key and the merge read its sealed file, and `KeyFileWrapException` left the state's
  scope uncaught, which closes the window. The Dec 14 checks ran with one fresh key and the refresh off, so
  they never reached it. Fixed in Gui.kt: the refresh pass does nothing while `wrapProblem` is set and a key
  that throws is skipped; the state's scope has a supervisor job and an exception handler, so a failure nothing
  caught goes to the status line and the app stays open; Copy public key on a keyring row reads an unopenable
  file as no key, and the Key Detail pane (KeyDetailDialog.kt) shows no subkeys for one instead of throwing. NOT VERIFIED until the hand check below is run: a scratch folder with a published key, its
  `.pub.asc` overwritten with a sealed header, automatic refresh on, and the app still open after a minute.
  Known and left: the notice says the key store "cannot be reached" in a copy that does not seal (a
  development run); a truer sentence is a new string in twelve languages for a case only a developer meets.
- Still to do: the same wrap for 8.1.4's `ssh/` folder, when that is built; the runs on x64 Windows and
  amd64 Linux; and a release note that 3.1.1 cannot read a data folder once 4.0.0 has sealed it, with
  `unseal-key-files` as the way back.

Test: unit tests with a fake OS key store (wrap, unwrap, migration, a crash mid-migration, wipe order); per OS,
the key files copied to another account or computer decrypt nothing; after a duress wipe the old key files,
restored from a disk image, decrypt nothing.

## 3. apt repository on pgpony.app (M, from 3.1.0 Q4)

Origin: #12 follow-up and 3.1.0 Q4, answered Nov 2: an apt repository signed with the release key, so
`apt upgrade` picks up new .deb releases (today the in-app update notice sends Linux users to download the .deb by
hand).

Work:

- A repository under `pgpony.app/apt/` (`dists/stable/main/binary-amd64` and `binary-arm64`), `Release` and
  `InRelease` signed with the release key, built in the release job from the two .deb files and uploaded with
  the mirror copy.
- The release key published as a keyring file for `signed-by` (`/usr/share/keyrings/pgpony.gpg`), with the
  install lines on `/desktop` and in the README.
- The .deb installs the source list and keyring itself on first install (asked through debconf, default yes), so a
  .deb downloaded by hand also gets updates.
- The in-app update notice on a .deb install says `sudo apt update && sudo apt upgrade` instead of the download
  link.
- RELEASING.md: the repository step, and how to roll back a bad release (republish the previous `Release`).

Built Dec 12 (stage 1, the repository builder): `tools/build-apt-repo.py` takes the release's .deb files and
writes the unsigned tree (`pool/main/p/pgpony/`, `dists/stable/main/binary-amd64` and `binary-arm64` with
`Packages` and `Packages.gz`, and `Release`); `--check` re-hashes a tree against its own files. It runs on the Mac
at release time, not in CI, because the release key signs there: Python 3 and its standard library, plus the
`zstd` command (the CI's Ubuntu `dpkg-deb` compresses the control archive with zstd, which Python cannot read on
its own). The same input gives the same output.
- Checked Dec 12 against the two 3.1.1 .deb files, on Ubuntu 22.04: the SHA-256 values match `SHA256SUMS`; the
  entries match `apt-ftparchive packages`; with `InRelease` and `Release.gpg` made by a throwaway key, `apt-get
  update` accepts the repository for amd64 and for arm64 and `apt-get download pgpony` fetches the file through
  it; with any other key in `signed-by`, apt refuses it as not signed. Not checked: a real install from it, and
  `apt upgrade` from one version to the next.
- Found on the way, in the .deb itself (none of it new in 4.0.0):
  - `Depends` names `libasound2t64` and `libpng16-16t64`, the names Ubuntu 24.04 and Debian 13 use. Debian 12 and
    Ubuntu 22.04 have no such packages, so the .deb does not install there, from the repository or by hand. To
    decide: say so on `/desktop`, or build the .deb on an older base.
  - The .deb is zstd-compressed, which dpkg reads from Debian 12 and Ubuntu 21.10 on.
  - `Maintainer` reads `NorseHorse <Unknown>`, and `Description` carries an em dash. Both show in `apt show`.
- Stage 2, written Dec 14: the three things found in the .deb, decided the same day.
  - Either name in `Depends`: `tools/linux-deb-depends.py` rewrites a dependency whose name ends in `t64` as
    `libasound2t64 | libasound2`, and CI runs it in the step that already repacks the .deb for the launcher
    wrap. A new CI step fails the build when a `t64` name has no older name beside it. Checked on Ubuntu 22.04
    arm64 with the 3.1.1 control file in a package of its own: as shipped, apt says both dependencies are not
    installable; with the rewrite, the simulated install goes through. That is the dependency check only. Not
    done: a real install and a first run on Debian 12 or Ubuntu 22.04 (the app and its bundled runtime are
    still built on Ubuntu 24.04), and the CI steps themselves, which first run at the next tag.
  - `Maintainer` is `NorseHorse <NorseHorse@norsehor.se>` (`debMaintainer` in `build.gradle.kts`), checked by
    the same CI step.
  - The package description's em dash is a colon. It is also the app's description on macOS and Windows.
- Stage 3, written Dec 14: the release procedure. RELEASING.md section 5 gains "The apt repository": build in
  `~/pgpony-release/apt`, sign `Release` as `InRelease` and `Release.gpg`, export the release key as
  `apt/pgpony.gpg` for `signed-by`, check, upload pool before index, verify from the site, and the rollback
  (the previous index is kept on the server as `dists.prev`). The server half was run here against a scratch
  folder in place of `/var/www/pgpony`, two releases and a rollback; it has NOT run on the server. Not known
  until the first real upload: whether the site's web server hands out `/apt/` files as they are (the checks
  after the upload say so). A rollback does not downgrade a machine that already upgraded.
- Stage 4, written Dec 14: the in-app update notice. `AptInstall.updatesThroughApt` (UpdateCheck.kt) is true
  when dpkg installed the app (`/var/lib/dpkg/info/pgpony.list` exists; the AUR package also lives in
  `/opt/pgpony`, and dpkg knows nothing of it) AND a source list in use names `pgpony.app/apt`. Then the notice
  shows `sudo apt update && sudo apt upgrade` and no Download button. A .deb installed by hand with no source
  list keeps the download link, since apt would not upgrade it; this is narrower than the work item above, which
  said every .deb install. A source list that names the onion or i2p address also keeps the link. One new
  string in English and the eleven languages, re-read by a second reader with nothing to change; Polish in the
  final sweep. Unit test on a scratch folder. Not seen on screen: it needs a .deb install with the repository.
- Stage 5, written Dec 14: the .deb offers the repository itself.
  - CI adds it in the repack step (`tools/linux-deb-apt-source.py`, parts in `packaging/deb/`): the release
    key's keyring inside the app folder (`/opt/pgpony/lib/apt/pgpony.gpg`), a debconf question
    `pgpony/add-repository` (default yes; its text says `apt update` will then contact pgpony.app), and parts
    inserted at the top of jpackage's postinst and postrm. `Depends` gains debconf.
  - On a first install, or the first upgrade from a version older than 4.0.0, a yes writes
    `/etc/apt/sources.list.d/pgpony.list` and copies the keyring to `/usr/share/keyrings/pgpony.gpg`. A source
    list that is already there (`pgpony.list` or `pgpony.sources`) is left alone, and one the user removed
    later is not put back. On every later upgrade the keyring is refreshed for a list this package wrote, so a
    new release key reaches it. A remove keeps both, so `apt install pgpony` still works; a purge removes both,
    and only when the list is the package's own.
  - The keyring is `packaging/apt/pgpony.gpg` in the repo, the binary export of the release key. The build
    fails when it is missing, armored or another key (a CI step compares its fingerprint).
  - Checked Dec 14 on Ubuntu 22.04: the tool applied to the real 3.1.1 arm64 .deb gives a package `dpkg-deb`
    builds and lists with its config and templates, and all three scripts parse. The inserted parts were run
    as they are, with the paths they use mounted over and debconf's answers fed in by hand, through ten
    cases: yes, no, upgrade from 4.0.0 with the list removed, upgrade from 3.1.1, a hand-made list, a renewed
    key, a `.sources` file, remove then purge, purge beside a hand-made list, and a package with no keyring.
    NOT done: a real `dpkg -i` or `apt install`, so the question has never been shown by a real debconf, and
    jpackage's own postinst has not run after the inserted part. That needs the Debian VM and a .deb built
    by CI or repacked by hand.
  - Run Dec 14 in the Debian 13 arm64 VM, on a .deb built there with `packageDeb` and repacked by hand with
    both tools: `apt install` went through with no hang at "Setting up pgpony", so jpackage's own postinst runs
    after the inserted part; the source list had its two lines and the keyring was 644 and root-owned; `apt
    purge` removed both and `debconf-show pgpony` then printed nothing. The VM's debconf is the Dialog
    frontend at priority high. STILL OPEN from that run: whether the question was displayed (nobody was
    watching for it, and the answer was purged before `debconf-show` was run), and whether the app is in the
    menu and starts after this install. One more install in the VM settles both.
- No `Valid-Until` in `Release`, so an old signed `Release` stays acceptable to apt. That is what makes the
  rollback in the last work item possible, and it is also what a replay would use. Left as the plan has it.
- The pool holds its own copy of each .deb (about 220 MB a release) beside the ones in `downloads/`.
- Still to do: the signing and upload steps with the keyring file in RELEASING.md and on the server; the install
  lines on `/desktop` and in the README; the source list and keyring installed by the .deb (debconf); the
  in-app notice on a .deb install.

Test: a fresh Debian and Ubuntu VM (amd64) and a Raspberry Pi OS (arm64): add the repository, install, publish a
test version to a staging path, `apt upgrade` picks it up, and `apt` refuses a `Release` file signed with any other
key.

## 4. Desktop screens for the Android 4.7.0 engine (M to L)

3.1.0 synced the engine to Android v4.7.3, so these work in the vendored code but have no desktop UI yet:

- Own-key re-import (item 24, #78): importing a key the keyring already holds updates it instead of failing.
- SHA-1 User ID bindings kept and marked weak (item 27): the badge and its explanation in key details.
- Key certification (item 31): certify another key's User IDs, with the certification level, from key details.
- Trust levels and Don't use (item 10): the trust picker in key details and the Don't use warning on encrypt.
  Android 4.8.0 adds a derived level on top of the stored one (certifications and trusted introducers), so this
  screen is built as section 8.2.1 describes.
- Offline primary keys (item 22): show a key whose primary secret is offline, and the operations it still allows.

Each matches Android's screen and wording (the strings are already in `vendor/app-strings/`).

Test: per item, the Android 4.7.0 test cases replayed on desktop, plus the round trip with PGPony Android
(certify on one, see it on the other).

## 5. Vendor sync to Android v4.8.0, and the SOP v5 signers

Dec 12: the sync goes to the v4.8.5 tag (see Theme). `tools/sync-vendor.sh` and `tools/sync-strings.sh` copy from
the PGPonyAndroid folder they are given as it is on disk, not from a tag, so the sync is run against a separate
checkout of the tag (a `git worktree` outside both repos), never against a working tree with uncommitted work.

Back in 4.0.0 on Nov 4 (it was parked on Nov 2 while 4.0.0 was not going to wait for 4.8.0). The vendor sync moves
`vendor/` from v4.7.3 to the v4.8.0 tag. What each 4.8.0 item needs on the desktop side is noted per item in
PGPonyAndroid's docs/planning/PLANNING_4.8.0.md ("Desktop takes it from the sync" or "desktop changes it itself").
Section 8 collects all of it for desktop.

### SOP: v5 signatures in encrypted messages with several signers (S, from 3.1.0 3d)

`pgpony sop decrypt --verify-with` cannot check a LibrePGP v5 signature on its own when an encrypted message has
several signers: a v5 signature hashes the literal data fields, which sit inside the encryption. PGPonyAndroid
af491ba (4.8.0) returns them as `DecryptResult.literalExtra` (and on the streaming and card results).

Work: after the vendor sync to the 4.8.0 tag, `SopLibrePgpV5` checks every v5 packet in `signaturePackets` with
`literalExtra` instead of taking the engine's graded result, so each v5 signer gets its VERIFICATIONS line.

Test: an encrypted message signed by a GnuPG v5 (Ed448) key and a v4 key gives two VERIFICATIONS lines; a tampered
literal date fails the v5 one only.

## 6. Recipient picker and recipient groups (M, Nov 4)

Every usable key is a checkbox row, in full, on Encrypt text, Encrypt files and the watch folder rule editor, which
gets cluttered past 8 to 10 keys. Decided Nov 4:

- Picker: Android's design. Chips for the selected recipients (click one to remove it) and a Choose recipients
  button that opens a dialog with a search field (focused on open; matches name, email and fingerprint), Select All
  and Clear over the filtered list. Used in all three places. Its strings are already in `vendor/app-strings/` in
  all eleven languages.
- Order: your own keys first, then everyone else A to Z by name (email when there is no name). Android's picker
  changes to the same order.
- Groups: built in PGPonyAndroid 4.8.0 (item 4n there) and taken from the sync. A group is a named set of keys,
  stored by primary fingerprint. Groups show at the top of the picker dialog and search matches their names.
  Picking a group adds its usable keys as chips and names the ones it left out (revoked, expired, or a card row
  without its public certificate).
- Managing groups: "Save as group" in the picker turns the current selection into one; a Groups section on the Keys
  screen creates, renames, edits members and deletes; key details list the groups the key is in, with add and
  remove.
- Deleted keys: a key in Recently Deleted stays a member but cannot be picked, and restoring it puts it back; a key
  deleted for good leaves every group.
- Moving: the full backup and the full-backup pairing transfer carry groups; public-key-only transfers do not.
- Command line: `pgpony encrypt -r @name` takes a group, adds its usable keys, and names any left out on stderr.
  A missing group is an error. `pgpony sop` is not affected (SOP takes certificates, not names).
- Portable mode: groups live in the data folder with the keyring.

Test: 30 keys, search by part of a name, an email and a fingerprint; a group with one revoked and one Recently
Deleted member; `-r @name` with a missing group; a full backup with groups restored on Android and on desktop;
groups through pairing both ways.

## 7. Encrypted packages that Android opens (M, #15, Nov 7)

Desktop decrypts a package made by PGPony Android's bundle mode ("All files and the message, encrypted together
into one file", Android 4.7.0 items 15 and 38), but cannot make one, so the round trip only works from Android to
desktop. Decided Nov 7: in 4.0.0. The Files tab gets Android's package output for several files, in Android's
format, taken from the vendored code where it lives there, so a package made on either platform opens on the other.

Placement (Nov 10, Q8): the package option is on the Files tab, shown when several files are listed. Ticking it
shows an optional message field, since Android's package is the files and the message together. Attachments on
the Message tab stay as they are.

Test: a package of several files made on desktop opens on Android and on desktop, and one made on Android still
opens on desktop; signed and unsigned; a package over 512 MB.

## 8. The desktop side of Android 4.8.0 (Nov 10)

Dec 12: with the base at v4.8.5, this section covers 4.8.0 only. Android 4.8.1 to 4.8.5 change 38 files in the
vendored trees (about 2,950 lines added, measured v4.8.0 to v4.8.5-rc3) and have NOT been read for what desktop
has to build. That read (PLANNING_4.8.1.md to PLANNING_4.8.5.md) is done once v4.8.5 is tagged and before the sync,
and lands here as section 8.9. Dec 14: done, as section 8.10 (8.9 went to a user report).

Section 5 moves `vendor/` to the v4.8.0 tag. This section lists what desktop has to build itself for 4.8.0, read
from PGPonyAndroid's PLANNING_4.8.0.md (through RC10), BEFORE_DESKTOP_4_0_0.md, PGPONY_BACKUP_FORMAT.md and
PAIRING_PROTOCOL.md, and checked against desktop's code at 3df849b. The answers to Q1 to Q4 (section 9) are built
in.

### 8.0 Before Android tags v4.8.0 (Q5: fixed upstream)

`backup/BackupFileSniff.kt` (new in 4.8.0 RC5, #67) calls `BackupService.FILE_EXTENSION` in code, and its test
calls `BackupService.ARMOR_COMMENT`. `BackupService.kt` is excluded on desktop, so the vendored file would not
compile here. BEFORE_DESKTOP_4_0_0.md checked imports, and this is a same-package reference with no import, so it
was missed.

Decided Nov 10: fixed in PGPonyAndroid before the tag. The constants (armor comment, format version, file
extension) move to `backup/BackupFormat.kt`, plain Kotlin that desktop vendors; BackupService keeps its three names
as aliases, and BackupFileSniff and its test read BackupFormat. Written Nov 10 after RC10, to be built and
committed there before the tag. Desktop then takes `BackupFileSniff` from the sync, and
`DesktopBackupService.detectKind` calls it in place of its own sniffing.

### 8.1 Would break or lose data if left out

1. Database, schema v12 to v14 (S to M). The vendored `PGPDatabase` is v14 at the tag and desktop's chain
   (`Db.kt`, `DbMigrations.kt`) stops at `DESKTOP_MIGRATION_11_12`, so 3.1.0 databases would not open.
   - `DESKTOP_MIGRATION_12_13`: read every `pgp_keys` row into a map, run the vendored
     `DuplicateKeyRows.groups` and `DuplicateKeyRows.plan` over them, apply each plan (the kept row's merged
     columns, then the deletes), then `CREATE UNIQUE INDEX IF NOT EXISTS index_pgp_keys_fingerprint`. Same order
     as Android's `collapseDuplicateKeyRows`. Desktop's key files are per fingerprint, so a merge touches no file.
   - Check before the index goes on: desktop looks a fingerprint up as given, then lowercase, then uppercase
     (`DesktopKeyRepository.byFingerprint`), so two rows can hold one fingerprint in different case.
     `DuplicateKeyRows.normalize` groups them; confirm the kept row cannot collide with the unique index, which
     compares the text as stored.
   - `DESKTOP_MIGRATION_13_14`: run `RecipientGroupSchema.MIGRATION_13_14` statement by statement.
   - Fresh databases create at v14. Tests: a v12 file with duplicate rows (secret plus public, live plus Recently
     Deleted, mixed case) opens at v14 with one row each; a v12 file with none; a v7 file through the whole chain.
   - The 4c gap on desktop's own paths. Already closed since 3.0.0: an armored import (the Bouncy Castle and the
     raw composite paths both go through `rowForImport`) lands on a row in Recently Deleted and restores it;
     `DesktopKeyEdits.purge` leaves the key files alone while another row holds the fingerprint; `restore` drops a
     binned row when a live one exists. Still open: `importCardKey` and `importGeneratedCardKey` look only for a
     live row, so reading a card whose key sits in Recently Deleted adds a second row (after the migration, a
     unique index failure). Route both through `rowForImport`. Check the GnuPG import and the backup restore the
     same way; both end in the armored import, so they are expected to be fine.
2. Backup (M). `DesktopBackupService` reads only `keys/*.asc` and writes no groups, so a 4.0.0 backup would drop
   groups and SSH keys, and a restore of an Android 4.8.0 backup would skip them without a word.
   - Write, in the format's order: `pgpony-meta.json`, `keys/`, `ssh-keys/index.json` and `ssh-keys/<hex>.key`
     through the vendored `backup/SshKeyBackup.kt`, then `recipient-groups.json` through
     `backup/RecipientGroupBackup.kt` (only members whose key is in the backup, no empty group).
   - Read: keys first, then SSH keys merged by fingerprint, then groups merged by name. The restore report gains
     SSH keys added, SSH keys that failed (by label), groups added and groups that gained members. An entry
     desktop does not know is still skipped.
   - A backup may now hold only SSH keys (the format allows one OpenPGP key or one SSH key).
   - The file header's citation of BACKUP_FORMAT_4_0_0.md becomes docs/PGPONY_BACKUP_FORMAT.md in PGPonyAndroid.
   - Tests: desktop to Android and Android to desktop with keys, SSH keys and groups; a 4.0.0 backup restored by
     desktop 3.1.0 and by Android 4.7.3 gives the OpenPGP keys and nothing else breaks; `gpg -d` and `tar` open it.
3. Pairing (S). `PairDialog` sends `PairResult(item.id, false, tr("d_pair_skipped_reason"))` on Skip and matches
   nothing on the way in.
   - Send `"skipped": true` next to the reason text on a skip, and read the member first on RESULT; without it,
     fall back to the vendored `PairSkip.isSkip` on the reason text. The ledger counts a skip as a skip, not a
     failure (the 4.7.0 item 21 rows).
   - A `backup` item restores through 8.1.2, so the count desktop shows and reports includes SSH keys, like the
     phone's. Since Q1 makes desktop hold SSH keys, none are named as left out, except on a portable copy (Q6),
     which names them and still answers `ok` true when the rest restored.
   - `vendor/app-pair/PAIRING_PROTOCOL.md` comes with the sync. Test both directions against Android 4.8.0, and
     a skip against Android 4.7.3, which sends only the text.
4. SSH keys of the type ssh-mldsa44-ed25519 (M to L, Q1: served by the agent).
   - Storage: exclude `data/ssh/SecureSshKeyVault.kt` and implement `SshKeyVault` (names, readSecret, readMeta,
     write, writeMeta, delete, deleteAll) as `DesktopSshKeyVault`: files in an `ssh/` folder beside the key
     files, owner-only, written with `OwnerOnlyPaths.writeAtomically`, secret before meta. Recorded in
     `vendor/README.md` (exclude table and the 4.0.0 sync notes). `SshKeyStore` itself is vendored.
   - At rest: Android seals the seeds with the Keystore. On an installed desktop copy the files get section 2's
     OS-held wrapping key like every other key file.
   - Portable copies hold no SSH keys in 4.0.0 (Q6). A portable copy has no OS-held key and its rule is
     passphrase only (3.1.0 section 3e.5), which these keys do not have. There the SSH keys screen says so in
     place of its list, the agent serves none, a backup writes none, and a restore or a pairing transfer names
     the SSH keys it carried as left out, never as failures. `--data-dir` on a drive is treated the same way.
   - Agent: `SshAgentKeys.identities` adds every SSH-only key (blob and label as comment) after the OpenPGP
     ones, and `sign` routes a request for one to `SshKeyStore` (the flags are ignored, as in Android's
     provider). Check with OpenSSH 10.6 on the Mac and the Debian VM: `ssh-add -L` lists the key and a login to a
     10.6 sshd works. The Windows agent pipe gets the same check if Windows ships OpenSSH 10.6 by then; if not,
     the release notes say so.
   - Settings: an SSH keys screen under the ssh-agent section, marked experimental, matching Android's: generate
     with a label, copy the authorized_keys line, export as an OpenSSH file under a passphrase typed twice,
     import an ssh-keygen file (passphrase prompt when encrypted, other key types named, a 10.4 or 10.5 file
     re-encoded under the new name), rename, delete. The strings are in `vendor/app-strings/`.
   - Clear All Data and the duress wipe call `SshKeyStore.deleteAll`.
   - Tests: the vendored `SshKeyStoreTest` and `crypto/ssh/` tests, a vault test on a temp folder (a half-written
     key is not listed), the agent wire test with a stored key, and a portable copy restoring a backup with SSH
     keys.
5. Polish (M, multi-agent). `tools/sync-strings.sh` brings `values-pl` into `vendor/app-strings/`.
   - Desktop's own `i18n/values-pl/strings.xml`: all 770 strings, translated in parts by several agents, each
     part reviewed by an agent that did not translate it, then one terminology pass against Android's Polish
     glossary (pęk kluczy, odcisk klucza, hasło, the trust level names) so the two layers read as one.
   - `d_pair_skipped_reason` in Polish is exactly "Pominięte przez drugiego użytkownika", the text `PairSkip`
     knows, for a phone that does not read the member.
   - `Strings.kt`: "pl" in `SUPPORTED`, Polski in the picker, and the Polish plural rule (one, few, many, other;
     few is 2 to 4 except 12 to 14) next to the Russian and Ukrainian one. `tools/i18n-audit.py` runs on the
     new folder.
   - Section 0's rule now says twelve languages. The download page and README language lists gain Polish at
     release, and the release notes say the translation is mostly machine-made and ask for corrections.
6. 4e, inline text signatures that GnuPG reports as BAD (S). `SopInline.literal` (SopCleartext.kt) writes the data
   into the 'u' packet with the line endings it was given. For a text signature it writes canonical CR LF (the
   helper is already in SopCrypto.kt), in `inline-sign --as=text` and `encrypt --as=text --sign-with`, and the v5
   path in `SopLibrePgpV5` hashes the same bytes. Test: gpg 2.4 and 2.5 report Good for v4, v5 and v6 signers;
   gpg's own text-mode messages still verify; binary mode is unchanged. Needs nothing from the sync.
7. `tools/sync-vendor.sh` and the build (S). Add the test trees `backup/` (whole), `data/` (whole, with
   `data/groups/`, `data/ssh/` and `data/settings/`); `crypto/ssh/` already comes with `crypto/`. Tests that name
   a class desktop excludes cannot compile and get a test-set exclude, each recorded in `vendor/README.md`:
   `data/KeyDeduplicationExpiryGuardTest.kt` (KeyDeduplicationService) and `data/ArmorCommentValidatorTest.kt`
   (its validator lives in the excluded ArmorCommentSettings.kt). `backup/BackupFileSniffTest.kt` compiles once
   8.0 is in the tag. Main-tree exclude to add: `data/ssh/SecureSshKeyVault.kt`. `data/CertifiedTrust.kt` uses Compose's `mutableStateOf`,
   which Compose Desktop has. Then the whole suite on the Mac, Windows and Debian.

### 8.2 Desktop screens to build (the engine comes from the sync)

1. Trust from certifications and trusted introducers (M; 4w and RC10). This replaces the plain trust picker
   planned in section 4.
   - Wire the vendored `data/CertifiedTrust` to `DesktopKeyRepository` (it caches per key and recomputes when
     a key file or the set of Ultimate keys changes; check at the sync how it finds the key files, and give it
     a desktop seam if it reaches for an Android path).
   - Everything that shows or acts on a level uses the effective one: the Keys list, key details, the recipient
     picker (section 6), the decrypt and verify banner (`SignatureSummary`), and the git signing shim's
     `TRUST_FULLY` and `TRUST_ULTIMATE` status lines (`GpgShim`). The stored level stays what the trust picker,
     the backup and the GnuPG import read and write.
   - Key details says why: the certifying key, the introducer and your key at the top of the chain, and the
     User IDs covered when not all are. Mark as Verified after certifying (section 4) is hidden when the
     certification already makes the key Verified.
   - Test: the vendored TrustFromCertificationTest, TrustIntroducerTest and CertifiedTrustChainTest, plus the #115
     case by hand (your Ultimate key trust-signs an old key, which certifies a third) and
     `git log --show-signature` on a commit signed by a key that is Verified only through a certification.
2. 3a, private key export asks for the passphrase (S). Export private key and Export for GnuPG in key details
   (`SaveTarget.SECRET`, `SECRET_GPG`) ask for the key's passphrase first and unlock the key with it before any
   armor is made, for every key type. A cached passphrase does not count. A key with no passphrase keeps today's
   flow. The command line is unchanged.
   This half waits for the sync (found Nov 10): the check is the vendored `SecretKeyCheck.exportNeedsPassphrase`
   and `passphraseUnlocks`, and the prompt text is Android's `key_detail_export_private_passphrase_body`, all
   new in 4.8.0. Building it earlier would mean a desktop copy of both.
   Backup (Q3): with the app lock on, Back up asks for the PGPony PIN first, with the lock screen's wrong PIN
   count and delay; the duress PIN there wipes, as on the lock screen. With the app lock off there is no check.
   Restore is not gated. Built Nov 10: the app lock's own PIN dialog with its title alone, so no new string.
3. 4h, export file names (S). The four names in `KeyDetailDialog` (`abcd1234-public.asc` and so on) come from the
   vendored `crypto/ExportFilename.kt`: `Name_email_KEYID_public.asc`, `_private.asc` and the revocation name.
   The GnuPG export keeps a suffix of its own, and the QR image takes the same stem.
4. The key composer and Add subkey (M; 4i, 4j, 4x). `GenerateKeyDialog` and the Add subkey sheet in
   `KeyDetailManage` both build their lists from `classicalFor` and `postQuantumFor`.
   - Both move to `AddSubkeyChoice.optionsFor`: grouped Signing, Authentication, Encryption, with a curve field
     for the ECDSA and ECDH entries (an ECDSA key starts on its own curve), and `allowedOn` deciding by the
     key's version.
   - The composer gets the v4 or v6 base choice, v6 by default. Switching the base drops the subkeys the new
     base cannot hold and says so. `DesktopKeyRepository.generateGranularKey` stores the algorithm of the base
     (it is fixed to `V6_ED25519` today) and calls the vendored v4 assembly; if that lives in Android's excluded
     KeyRepository, desktop mirrors it.
   - The default encryption subkey switch says it adds a classical X25519 subkey and defaults to off when the
     list holds only post-quantum subkeys.
   - An Authenticate subkey on brainpool or secp256k1 says it is for a card's AUT slot; the ssh-agent passes it
     over, and a NIST key's SSH subkey from Generate is ECDSA on its curve.
   - Test: a v4 composed key with RSA, Ed25519 and X25519 subkeys and one with ML-KEM-768 read as v4 in gpg;
     ECDSA and ECDH subkeys on all seven curves; a key with an ML-DSA subkey on a classical primary signs (4j).
5. #71, primary-signed edits on a key whose primary is on a card (L, Q2: all of it in 4.0.0). The vendored
   `PrimarySigner` and `CardPrimarySigner` do the signing; desktop wires them under `DesktopKeyEdits` and adds the
   card PIN prompt and reader wait to key details, over PC/SC.
   - Edits, as Android RC4: Add subkey (the new subkey stays on the computer, classical types only, and the key
     becomes a key pair linked to the card so Move to security key is offered for it), add User ID, make
     primary, revoke User ID, expiry of the primary and of a non-signing subkey, Refresh self-signatures, revoke
     a subkey. PW1 is verified again before every signature.
   - When no secret of the key on the computer has a passphrase, Add subkey asks for a new one. Portable mode
     already requires it.
   - Left out, as on Android: revoking the key, notations, removing a User ID or subkey when every secret is on
     the card, a signing subkey's expiry, post-quantum subkeys.
   - A card whose Signature slot holds another key is refused before the PIN is sent.
   - Test: the vendored CardPrimaryEditTest; on the Token2, each edit on a card-generated key and on a key moved
     with Move to security key, then gpg reads the result and the key still works on Android.
6. 4p, Read card and the move messages (S). The attribute plan comes with the sync (`KeyToCard.attributePlan`), and
   desktop's keytocard is `DesktopCardKeyImport`, so it calls the plan: Keep, Write or Refuse per slot, decided
   from the Application Related Data before any PIN, and the RSA import retried once as format 03 after 6984 or
   6A80 on a written slot. Desktop's own optional reads treat 6A83 like 6A88, and the refusal text carries the
   protocol detail Android's `CardRefused` does (slot, command, status) after the localized message. Test: the
   Token2 with slots at RSA 2048 (Keep) and at Ed25519 (Write); the NEO case rests on the vendored fake-NEO test.
7. 4q, a passphrase-locked ML-KEM key on the streamed file decrypt (S). The Files tab's stream path
   (`FileCryptoOps`) shows the passphrase prompt when `decryptStream` answers PassphraseRequired for a locked
   composite key, and asks again on a wrong one. The watch folder reports that the key needs its passphrase.
   Test all four composite formats, with a file over the buffered limit.
8. #105 and 4d, Enter and show or hide on passphrase fields (S to M). Desktop has 45 password fields in 12 files;
   only the app lock handles Enter and only the password store has show or hide. One shared passphrase field
   (show or hide, Enter runs the dialog's default action once something is typed and nothing is in flight)
   replaces them. Card PIN and app lock PIN fields get Enter and no show or hide, as on Android. In a longer form
   Enter moves on without confirming (Revoke key must not revoke on Enter). Needs nothing from the sync.
9. 4v, the commit hash on About (S, Q4: yes). `build.gradle.kts` reads `git rev-parse --verify HEAD` at build time
   into the generated version object, empty without git, no dirty marker. About and the copied bug-report line
   show "4.0.0 (1a2b3c4)". Android's keyserver labels and lookup changes (#88, #90) need no screen work beyond a
   check that desktop's lookup cards and Check use the vendored labels and every lookup server.

### 8.3 Comes with the sync, test only

- 4g (#110): a message whose first partial chunk is under 512 octets opens, in the GUI, `pgpony` and `pgpony sop`.
- 4j: signing with an ML-DSA subkey on a classical primary, in every desktop sign path (text, files, the git
  shim, SOP, the watch folder).
- 4j, the verify half, does NOT come with the sync (found Dec 8 from a 3.1.0 CLI report): Android's fix is in
  `KeyRepository.loadCompositeSignerCerts`, which desktop does not vendor. The desktop twin,
  `DesktopCompositeVerify.certificates`, still lists only rows labelled `isCompositeSign`, so a signature from an
  ML-DSA subkey on a classical v6 primary reads "Signed by a key not in the keyring" with the public key imported.
  After the sync, mirror upstream there: take `isCompositeSign || isV6Key` rows and keep a classical one only when
  `CompositeSignerGate.hasCompositeSigningKey(cert)` is true (new in the v4.8.0 engine). Test with a message signed
  on Android by such a key (Ed25519 v6 primary, ML-DSA-87 signing subkey), in the GUI, `pgpony verify` and decrypt.
- 4j, the report behind both halves (a tester's emails, Dec 8 and 9, Desktop 3.1.0 Linux portable, CLI). Signing: a
  key made with `gen-key --subkey mldsa-87 --subkey mlkem-1024` (Ed25519 v6 primary) fails `sign --sign-as` and
  `encrypt --sign-as` with "Incorrect passphrase for signing key", though the passphrase is right and a composite
  `--algo mldsa-87` key signs. Treat that as the test for the signing half that comes with the sync, and check the
  message itself: a wrong-passphrase error for a key shape the engine cannot sign with is its own bug if it is still
  there afterwards. Verifying: the tester sent a sample on Dec 9, a message signed and encrypted on Android 4.8.5 RC2
  by such a key (Ed25519 v6 certify-only primary; Ed25519 sign, ML-DSA-87 sign, Ed25519 auth and ML-KEM-1024 encrypt
  subkeys) plus its public key, reading "Signed by a key not in the keyring (D29342E797CED921)" on 3.1.0. The files
  stay out of the repo (private mail); make an equivalent throwaway key for the fixture. A signed-only sample, one
  signature from each signing subkey, was asked for in the reply.
- 4j, the signed-only sample (same tester, Dec 9 evening): clear-signed text "combo-key signature test" from the
  ML-DSA-87 subkey. Checked: a v6 signature, type 0x01, algorithm 31 (ML-DSA-87 + Ed448), SHA-256, issuer fingerprint
  the ML-DSA-87 subkey's. So desktop verify must find a composite signing SUBKEY by its fingerprint under a classical
  v6 primary. Android 4.8.5 RC3 moves ML-DSA-87 document signatures to SHA-512, so test verify with both hashes. A
  second sample from the Ed25519 signing subkey followed (v6, Ed25519, SHA-256, issuer the Ed25519 subkey; it verifies
  against the public key), so the test has both: desktop must name the signer for each. Android's sign screen picker
  did not offer that subkey; he set it on Key Details instead (Android 4.8.5 plan, item 17).
  The key has an X25519 encryption subkey as well as ML-KEM-1024 + X448, though the first report said no X25519.
- #108: encrypt adds a recipient's ADSKs; a secret ADSK decrypts; a card decrypts through its authentication slot
  with MSE over PC/SC (Token2).
- #88 and #90: algorithm labels for keys the enum does not model, and Check across the lookup servers in order.
- 4l and 4u: brainpool, secp256k1 and NIST generation appear in the Advanced group through the vendored
  `KeyAlgorithm` lists. Check the gpg 2.4 and 2.5 round trips on desktop too, since that check is still open on
  Android.
- #86: the SHA-256 or SHA-512 choice when re-signing self-signatures is in the engine; desktop's Refresh and
  expiry dialogs keep the default unless the choice is cheap to add while #71 touches them.
- #104: the compress large files policy is in the engine; desktop has no switch for it and keeps the default.

### 8.4 Nothing to do

QR (#95 and 4t: desktop only shows codes, of up to 32 parts), 4m reorder mode, 4y the keyboard's private mode,
the five-tab change, #103, #72, #67 and #106 (Android share and picker entry points), 4r, 4s (covered here by
8.2.8) and the form sheets of 4x.

### 8.5 Order

Dec 12, from the code on main: of the items before the tag, 8.0, 8.1.6, 8.2.2's backup check, 8.2.8, 8.2.9 and the
card import fix in 8.1.1 are built. 8.7 is the one left, and is next. Sections 2 and 3 need nothing from the sync
and fill the time until v4.8.5 is tagged. "At the tag" below now means the v4.8.5 tag, with the 8.9 read first.

Before the v4.8.0 tag, beside sections 1 to 3: 8.0 (the Android side, first, since the tag waits on it), 8.1.6,
8.2.2's backup check, 8.2.8, 8.2.9, 8.7 and the card import fix in 8.1.1. None of them needs 4.8.0
code.

At the tag: the sync with 8.1.7, then 8.1.1 so the app opens, then 8.1.2 and 8.1.3 with 8.1.4's storage, then
the screens (8.2.1, 8.2.3, 8.2.4, 8.2.6, 8.2.7, the SSH keys screen and agent), then #71 (8.2.5), with Polish
(8.1.5) last so it covers every new desktop string in one pass.

### 8.6 Backlog checked against this scope

- The per-row Remove button on the encrypt file list: an old report, dropped (Q7). Both lists have gone through
  `PathListOps.remove` since 1.1.0, with `CryptoScreenListOpsTest` pinning it.
- Store releases: Flathub and Snap are not in 4.0.0. The Microsoft Store was looked into on Dec 12 (section 8.8):
  4.0.0 settles the open checks, and the submission itself comes after 4.0.0.
- The email wording is in 4.0.0 (Q7): section 8.7.
- A tab layout split by what is operated on (Message and Files): already shipped in 1.1.0
  (PLANNING_DESKTOP_1_1_0.md section 3; `CryptoTab` and its two operation selectors in CryptoScreen.kt). No
  layout change in 4.0.0, and Encrypt stays one entry in the rail (Q8). The one placement 4.0.0 decides is the
  package option, in section 7.

### 8.7 Made-up emails and keys.pgpony.app verification mail (S, in 4.0.0)

A key made with an invented address gets a verification mail sent to that address when it is published.

- The publish screen names the address the verification mail goes to and says to skip publishing if the address
  is not yours.
- The email field in Generate asks for a real address or none, in the iOS wording.
- New strings in twelve languages, in the Polish pass's final sweep. Android has the same gap; note it there so
  the wording lands in the shared strings and desktop retires its own keys later.

Test: generate with no email, publish offers the key with no address to verify; generate with an address, the
publish screen names it.

### 8.8 Microsoft Store (looked into Dec 12; checks in 4.0.0, submission after)

Read from Microsoft's publishing pages on Dec 12. There are two ways in, and the Windows msi is not signed today,
which decides between them.

- Submitting the msi as it is: the Store only points at a versioned HTTPS URL the publisher hosts, and it does not
  sign anything. The msi and every exe and dll inside it must carry an Authenticode signature from a certificate
  that chains to a CA in Microsoft's root program (an OV certificate, roughly 150 to 300 USD a year). Silent install
  is required. Updates are not managed by the Store, so the app's own update notice stays the mechanism.
- An MSIX package: the Store signs it at no cost, hosts it and manages updates. Compose and jpackage do not make
  one, so it is a new packaging lane with its own manifest.

Recommendation: MSIX is the Store package, built after 4.0.0. It needs no certificate and gives Store updates. The
msi route is only worth taking first if a signing certificate is bought anyway for the direct download (it removes
the SmartScreen warning there and helps the winget listing); that purchase is its own decision and is not assumed.

In 4.0.0 (S, no build work):

- Open the Partner Center account. The current sign-up says no registration fee is charged, but the same page
  still mentions a payment email: confirm at sign-up. Identity verification is required.
- Check which publisher name the Store shows for an individual account before registering.
- Check whether Azure Artifact Signing (about 10 USD a month, open to individuals in the USA) is accepted for a
  Store msi. Microsoft's page describes it as meant for distribution outside the Store. This only matters if the
  msi route is ever taken.

After 4.0.0, the MSIX lane has these to design and test in the Windows VM. They come from how packaged apps
behave in general and are NOT tested:

- Key storage first: a packaged app's writes under `%APPDATA%` are redirected into the package's own storage,
  which is removed on uninstall. A key manager cannot ship that way without a decision on where keys live.
- `pgpony` on the command line needs an app execution alias, and the path of the git signing shim changes.
- The in-app update notice is off in the Store build, and portable mode does not apply.
- Hardware keys over PC/SC, the ssh-agent and the file associations each get a test in a full-trust package.

### 8.9 From a user report (Dec 14): the CLI drops carriage returns, and a card row with no encryption subkey

Decided Dec 14: the CLI fix is in 4.0.0. No 3.1.2 for it.

**CLI `encrypt` removes every `\r` (S, a bug that changes data).** On 3.1.1 (Linux portable, reported with a
reproduction) `pgpony encrypt` reading stdin turns `\r\n` into `\n` and drops a lone `\r`. Every other byte comes
through. `gpg --list-packets` on the result shows a literal packet of format `u` with the shorter length, so the
bytes are gone before the packet is written. The CLI is being used to re-encrypt stored secrets, so a round trip
hands back a different secret with no warning.

- Find where the CLI reads its input as text (stdin, and check `--input`) and read bytes there.
- Default to a binary literal (`b`) with the bytes unchanged, as `gpg --encrypt` does.
- Text mode, if 4.0.0 has one, is an explicit option that converts to `<CR><LF>` as RFC 9580 section 5.9 says and
  never removes a byte (Q12).
- Check the same path in the Windows CLI (`pgpony-cli.exe`), in `sign`, and in the GUI's Encrypt text and Encrypt
  files. If the conversion sits in the vendored engine, fix it upstream in PGPonyAndroid and take it with the
  v4.8.5 sync.

Test: for each of `a\r\nb\r\n`, `lone\rcr`, `\x00\xff\x80binary`, trailing spaces, no final newline and UTF-8,
encrypt from stdin and from `--input`, decrypt with PGPony and with gpg, and compare the bytes. On Linux, macOS
and the Windows VM.

**A card key that is not offered for a message encrypted to it (to trace, not sized).** Same report, 3.1.1 on
Windows: an RSA 4096 key on a YubiKey 4 beside a post-quantum key. A v6 message is encrypted to both, and PGPony
does not offer the card for it. On the Keyring screen the card row shows one key and no subkeys, and its key ID is
not the RSA key ID the message names. Asked: is that ID the encryption subkey of the key on the card, how was the
card row added, and does importing the full public key give the row its subkeys and let the card decrypt.

- If the row was made from the card alone, linking a card should read all three slots, and when the public key
  is not in the keyring it should say so and offer to fetch it (the card's URL field, or a keyserver).
- Decrypt should be able to match a message's recipient key ID against the card's decryption slot, not only
  against keyring rows.
- Wait for the answers before putting a size on it.

**Traced Dec 15: the card is never offered when the message also has a post-quantum recipient (S to M, in
4.0.0, no 3.1.2).** The reporter's answers: the card row is now right (paired through Hardware Keys, Read Card,
Pair With Keyring after importing the public key from keys.pgpony.app; card badge, primary, authentication
subkey and the RSA encryption subkey the message names), and decrypt still says "No matching decryption key
found". So this is not the missing subkey. The pasted message has two v6 PKESK packets: one for the v4 RSA
subkey on the card and one for a v6 ML-KEM-1024+X448 key (algorithm 36).

Cause, read in the code at v3.1.1 and unchanged on main: `DesktopCardOps.matchCardDecryptKey` calls
`pkeskKeyIds`, which runs the recipient list through `BcPqcCompat.refuseCompositePkesk`. That throws an
`IOException` for any algorithm 35 or 36 PKESK, the call sits in `runCatching { ... }.getOrDefault(emptyList())`,
and the matcher returns null. The card dialog never opens, the message goes to software decrypt, and that path
holds no secret for either recipient. The software path does not have the problem because
`PGPCryptoService` runs `CompositePkeskStripper.strip` before Bouncy Castle reads the message. The card paths
never call it. Any message to a post-quantum recipient plus a card key fails this way.

- `DesktopCardOps.pkeskKeyIds`: leave the algorithm 35 and 36 packets out of the list (or strip them first) and
  match on the classical ones. Do not swallow a read failure into "no card".
- `CardDecryptService.findEncryptedData` (vendored) runs the same guard, so the card decrypt itself would throw
  on this message once the matcher is fixed. Fix it upstream in PGPonyAndroid, which has the same gap in its card
  path, and take it with a sync.
- `DesktopPassDecrypt.messageRecipientKeyIds` and the vendored `PassDecryptCoordinator.messageRecipientKeyIds`:
  same guard, same fix, for pass entries encrypted to a card key and a post-quantum key.
- Check the file path too (`CryptoScreen.buildCardFileDecrypt`, `FileCryptoOps.decryptFileWithCard`) and the
  pass screen, which all go through `matchCardDecryptKey`.
- Not checked yet: that a v6 PKESK naming a v4 subkey by fingerprint gives the right key ID from Bouncy Castle
  for `ring.getPublicKey`. Cover it in the test.

Test: a message encrypted to an RSA card key and an ML-KEM key (35 and 36), as v6 PKESK and as v3, text and
file, with the post-quantum secret absent and present. The card is offered and decrypts when the post-quantum
secret is absent; with it present, software decrypt still wins. A message to the card key alone behaves as
before. Same for a pass entry.

From the same report, smaller:

- Pairing a card to a key already in the keyring is hard to find on desktop (Hardware Keys, Read Card, Pair With
  Keyring is the only way in; the phone offers it from the key). Give Key Details a way in, and offer the pairing
  when a card is read whose keys are already in the keyring.
- keys.pgpony.app search by email returned one key where the reporter says several were uploaded and confirmed.
  Asked which fingerprints were expected. A server-side check, not a desktop change.

### 8.10 Android 4.8.1 to 4.8.5, read for the desktop (Dec 14)

The read section 8 promised, of PGPonyAndroid's PLANNING_4.8.1.md to PLANNING_4.8.5.md at the `v4.8.5` tag, against
the desktop's code after the sync (a598d8e). It was meant to come before the sync and came after it; nothing in it
would have changed the sync. The pattern to know: most of these Android fixes live in `KeyRepository` and the
screens, which the desktop does not vendor, so the engine half arrived with the sync and the half that calls it is
the desktop's to write. "Checked" means the desktop code was read for it; the rest is from the Android plan alone
and is confirmed when the item is built.

**A. Fixes the desktop does not have yet, in its own repository code (do these first; they are bugs today).**

| Android | What | Desktop today | Size |
|---|---|---|---|
| 4.8.1 item 1 | Expiry on ML-DSA keys: primary, a subkey, Refresh self-signatures | `setKeyExpirationSoftware` loads Bouncy Castle rings only and has no composite branch, so all three fail on an ML-DSA key (checked) | M |
| 4.8.1 item 2 | Revoke the key, notations, revoke a User ID, make a User ID primary, on ML-DSA keys | `revokeUserId`, `setPrimaryUserId`, `setNotations` and `readNotations` have no composite branch; add, remove User ID and the subkey edits do (checked). `applyRevocation` to check | M |
| 4.8.1 review | A composite edit merges its public copy into the stored one | `storeCompositeEdit` writes the public copy over the stored one (checked), so an edit can drop a subkey or a third-party certification only the stored copy has | S |
| 4.8.1 item 3, 4.8.5 item 5 | Importing a held ML-DSA or v4 ML-KEM key merges, and reads the expiry from the newest self-signature | The desktop never had the overwrite that lost subkeys: a held composite key returns "already in keyring" and nothing is written (checked). So no loss, but also no merge: the owner's full copy adds no subkey back and an expiry changed elsewhere is not taken | M |
| 4.8.1 item 7 | `SubkeyKeep`: a write of a stored public key may not drop a bound subkey | Not called anywhere (checked). The guard belongs in `KeyMaterialStore.storePublic` or its callers | S |
| 4.8.1 item 6 | A subkey's shown expiry comes from the same binding as its Expired label (`SubkeyAdmission.shownExpiry`) | Rows read Bouncy Castle's `validSeconds` (checked), the reader that disagreed | S |
| 4.8.1 item 8 | Keys made by OpenPGP.js (Proton): User ID edits keep the flags, a key with no Key Flags signs | Engine, came with the sync. The report named the desktop too; test it there | test |
| 4.8.5 items 1, 6 | A v4 key's ML-KEM-768 subkey decrypts (`decryptsWithRawKey`); a key whose encryption flag was dropped still decrypts | Read Dec 15: the desktop does not need `decryptsWithRawKey`. `compositeDecryptRing` hands the raw key over for any key whose stored secret has an ML-KEM subkey, by what the key holds and not by its algorithm label, so the v4 case is covered in code. No desktop test decrypts a message sent only to a v4 key's ML-KEM subkey yet; that test is the work. Item 6 is engine | test |
| 4.8.5 item 9 | Importing your own public key adds its new bound subkeys (`newBoundSubkeys(ownImport)`) | Not called (checked) | S |
| 4.8.2 item 2 | An Ed25519 subkey on a protected ML-DSA key | Engine, came with the sync | test |
| 4.8.3 item 3, 4.8.5 item 14 | Secret keys from GnuPG 2.5 with a Kyber subkey (`GnuCompositeSecret`) | Came with the sync: the fix is inside the vendored `PGPCryptoService`, which the desktop's import, reload, passphrase change and exports go through. Tested end to end (stage 4) | test, done |

**B. Screens and settings to build (the engine is here).**

| Android | What | Size |
|---|---|---|
| 4.8.4 item 7 | Signature hash, SHA-256 or SHA-512 (`SignatureHashPref`), in Settings; the Android plan names the desktop for parity. The CLI and the git shim follow it | S |
| 4.8.4 item 5 | Use for SSH: which authentication subkey the agent offers (`AuthSubkeyPins`); the desktop has an agent, and `SshAuth.authSubkey` already reads the pin | S |
| 4.8.5 item 3 | Export Private Key, Subkeys only (`SubkeysOnlyExport`) | S |
| 4.8.5 item 10 | The Algorithm row and badge name the primary too (`KeyAlgorithmLabel`); the desktop shows `algorithm.displayName` (checked) | S |
| 4.8.2 item 4 | LibrePGP key without the X25519 subkey: the existing switch shown for the LibrePGP options | S |
| 4.8.2 item 5 | Certify your own key pair. The desktop has no Certify screen at all yet (section 4), so this rides with it | with section 4 |
| 4.8.5 item 2 | A security key whose primary stays offline, and certificate lookup for a card (`CardCertificateLookup`, `CardPlaceholders`). This is the second half of the 8.9 report | M |
| 4.8.4 item 4 | Alphanumeric security key PINs: check every desktop PIN field for a digits filter and the byte-length minimums | S, check first |
| 4.8.5 item 15 | ML-DSA-87 document signatures are SHA-512 now: verify both hashes (already noted in 8.3) | test |
| 4.8.5 item 13 | Arabic: Q11 | with the translation pass |

**C. To check on the desktop, each small.**

- 4.8.1 item 11: a PGP/MIME message decrypted from a file shows the decoded body (the desktop has `MimeOps.kt`).
- 4.8.4 item 3: Verify says "could not read" and why, instead of "too large", for a signature file it cannot read.
- 4.8.5 item 17: the sign screen and Key Details list the same signing subkeys (Ed25519 beside ML-DSA-87).
- 4.8.5 item 16: a key with no passphrase can refresh its self-signature and set a passphrase (not reproduced on
  Android either).
- 4.8.5 item 19: importing an SLH-DSA public key is refused with a message, not a crash.
- 4.8.3: a LibrePGP v5 key's key ID and Format row.

**D. Android only, nothing to do.** The OpenPGP API provider and mail apps (4.8.1 items 4, 9, 10; 4.8.2 item 1;
4.8.3 item 1; 4.8.4 items 1, 2, 9; 4.8.5 items 4, 7, 8, 12, 18), Quick Action (4.8.1 items 5 and 9, apart from
ECDSA card certify, which is engine), expiry reminders for other people's keys (4.8.1 item 12; check
`ExpirationNotifier` once), text selection (4.8.2 item 3), the Last checked row (4.8.3 item 2), hiding bottom bar
tabs (4.8.4 item 6), the PassPony notice (4.8.4 item 8), pass entries on a card (4.8.1 item 13, with the offline
primary work in B), and blocking screenshots (4.8.5 item 11; a desktop cannot stop a screenshot).

**Group A, stage 1 (Dec 15): key edits on ML-DSA keys.** Built: `DesktopKeyRepository.compositeSelfSigEdit`, the
twin of Android's (the edit on the packets, every new signature checked by sanitize, a wrong passphrase told from
any other failure, the public copy merged into the stored one), and on it the expiry of the primary, revoking the
key, revoking a User ID, making a User ID primary, and setting and reading notations. `userIdRows` reads which
User ID is primary and which are revoked from the packets. The add and revoke edits that were already there now
merge too; removing a User ID or a subkey does not, since a merge would put it back. `MlDsaKeyEditsTest`, both
suites, with and without a passphrase. Not in this stage, because the desktop offers them for no key yet: a
subkey's expiry and Refresh self-signatures (section 4). No new strings. The new test found an older bug on the way: adding a
User ID to, or revoking a subkey of, an ML-DSA key with a passphrase failed with the right passphrase (Android
fixed it in 4.6.3, item 20; the desktop never took it). Fixed the same way.

**Group A, stage 2 (Dec 15): a copy of a held key is merged.** `importRawKey`, the path for ML-DSA keys and v4 keys
with an ML-KEM subkey, took nothing from a copy of a key already held. It now calls `mergeImportedPublic`, the twin
of Android's: a verified union into the stored copy, the owner's own secret export allowed to add what it bound, a
key pair's stored copy otherwise authoritative, and the row's expiry read from the merged certificate's newest
self-signature (4.8.1 item 3, 4.8.5 item 5). An upgrade from contact to key pair merges too. `RawKeyImportMergeTest`.
Still to come in group A's import part: your own public key adding its new subkeys (4.8.5 item 9), and GnuPG 2.5
secrets with a Kyber subkey.

**Group A, stage 3 (Dec 15): your own public key adds its new subkeys.** 4.8.5 item 9, in the Bouncy Castle import
path: when the import is the public key of a key pair already held, the subkeys it verifiably binds that the stored
certificate lacks are added (`SubkeyAdmission.newBoundSubkeys` and `withSubkeys`); their secrets stay where they
are. `OwnPublicKeyImportTest`. Found while reading for it, and NOT built: the desktop also lacks the three 4.7.0
import items this one sits beside on Android. Importing your own SECRET key over a key pair already held takes
nothing from the secret: no new subkeys with their secrets (item 40, #82), no secret for a subkey held only as a
stub (item 22), no replacing of stored secrets (item 47, #78). The table above sized 4.8.5 item 9 as S on the
assumption those were there. They are a stage of their own (M), with the offline primary work in section 4.

**Group A, stage 4 (Dec 15): GnuPG 2.5 secrets with a Kyber subkey, read first.** The table above had this as M, on
the Android plan's line that the desktop "reads the same file the old way". That line was written before the sync.
Read from the code: on Android almost all of the fix is inside the vendored `PGPCryptoService` (the import, the
key data reload, the passphrase change, both exports, the split of a multi-key file) and
`CompositeLibrePGPKeyMaterial`; the one caller outside the vendored trees is the pairing protection check. So the
desktop has it wherever it goes through `crypto`. Where it differs: the desktop stores the secret block as it was
imported and re-reads it through `crypto.importArmoredKey` on every load, where Android stores the converted
ring; and after an edit it stores the ring's encoding. `GnuKyberSecretImportTest` runs the whole path (import of
the gpg form, decrypt with the Kyber subkey, a passphrase change, both exports read back) for both suites,
protected and not, to find what, if anything, the desktop has to add. Result: all four pass with no change
to the app. The item came with the sync. Still worth one hand check before release: a file from a real gpg 2.5.

**Group A, stage 5 (Dec 15): the stored subkeys.** Three small ones. `KeyMaterialStore.storePublic` runs every
write through the vendored `SubkeyKeep`: a subkey the stored copy verifiably binds and the new copy lacks is carried
over and the write logged with its caller; `removeSubkey` is the one edit allowed to take a subkey out, and only
the one it names (4.8.1 item 7). The subkey rows on Key Detail, both lists, show the expiry of the newest verified
binding through `SubkeyAdmission.shownExpiry` (4.8.1 item 6). And the test that was missing for 4.8.5 item 1: a
message sent only to a v4 key's ML-KEM subkey decrypts. `StoredSubkeysTest`.

**Group A, stage 6 (Dec 15): your own secret key over a key pair already held, the adding half.** DECIDED (Dec 15):
add now, replace as the next stage. Built: in the Bouncy Castle import path, when the import carries a secret for
a key pair already held (not card backed), the subkeys it binds are added once the secret is proven to be this
key's (`ownSecretProven`, the check that upgrades a contact; a protected secret with no passphrase given passes on
its structure, as on Android), and their secrets are grafted, with a stub getting its secret
(`graftNewSecretSubkeys` on `SubkeyAdmission.graftSecrets`; 4.7.0 items 40 and 22). A secret already held is never
replaced. `OwnSecretKeyImportTest`. Next stage: item 47, "Use the secret keys from this file", which does replace,
and needs its choice and passphrase field in the import dialog (strings are in `vendor/app-strings/`).

**Group A, stage 7 (Dec 15): "Use the secret keys from this file" (4.7.0 item 47).** Stage 6 is in, with one
thing learned from its test: a signing subkey added elsewhere under a changed passphrase is the one signing picks,
so after the adding half alone the key has two passphrases. This stage is the cure and the two ship together.
Built: `DesktopKeyRepository.importReplacingSecrets` (twin of Android's: `replaceTargetsFor` proves every secret in
the file with the passphrase given before anything changes, throws `SecretsNotReplaced` otherwise;
`replaceStoredSecrets` on `SubkeyAdmission.replaceSecrets`), `ImportPreviewItem.replaceableSecrets`, and in the
import preview dialog, for one key that is a key pair held here with secrets the file protects differently, a
checkbox with the file's passphrase field; a refusal shows under the field and the dialog stays open. All strings
are Android's, in `vendor/app-strings/`, so there is nothing to translate. Not offered: a portable copy and a file
with no passphrase (it would not be stored), card backed keys, ML-DSA keys and v4 keys with an ML-KEM subkey, as on
Android. Desktop has no passphrase recovery wrap to refresh. Reached only from the preview dialog (paste, QR, link):
import from a file went straight in with no preview. DECIDED (Dec 15): a file opens the preview only when it
matters, that is when it holds one key pair held here with secrets it protects differently
(`replaceableSecretsText`, armored or binary); every other file imports directly as before. A file dropped on the
window still imports directly. `OwnSecretKeyReplaceTest`.

**Group A is done (Dec 15).** The file import check passed by hand.

**Group B, stage 1 (Dec 15): signature hash (4.8.4 item 7).** The engine half came with the sync: `SignatureHashPref`
reads `signature_hash` in the data folder on every signature, and the window, the CLI `sign` verb and the git shim
all sign through `SigningService` with its default, so they follow it with no change. Built: the Settings section
(SHA-256 or SHA-512), and Clear All Data removes the file. One new desktop string in English and the ten translations,
`d_settings_signature_hash_help`: Android's `settings_signature_hash_help` with "this phone" replaced by the wording
each desktop translation already uses for "this computer". These eleven lines go into the second read of the
translation pass. Found on the way: the git shim told git every signature was EdDSA with SHA-256, whatever the key; it now reads both from the signature made (`ShimSigner.algorithmsOf`). `SignatureHashSettingTest`.

**Group B, stage 2 (Dec 17): Use for SSH (4.8.4 item 5).** The table above said `SshAuth.authSubkey` already reads the
pin. It does not: it takes the pinned fingerprint as an argument, and the desktop's two callers passed none. Built:
the agent (`SshAgentKeys.identityFor`) and Copy SSH public key (`sshPublicKey`) pass `AuthSubkeyPins.pinnedFor`;
Key Detail shows the chooser under the SSH key when there are two or more usable authentication subkeys or a choice
that no longer applies (`SshSubkeyChooser`, Android's strings); a purge forgets the key's choice and Clear All Data
removes the file. Software key pairs only, as on Android. `SshSubkeyChoiceDesktopTest`. Not built: Use for signing
(4.7.0 item 46), which the desktop has never had a chooser for; the engine honours a pin from a restored file, and
Clear All Data removes it, but a purge does not clear that one. Listed for the Key Detail stages.

**Group B, stage 3 (Dec 17): Export secret key, Subkeys only (4.8.5 item 3).** The engine half is the vendored
`SubkeysOnlyExport`. Built: `canExportSubkeysOnly` and `exportArmoredSubkeysOnly` on the repository (twins of
Android's); on Key Detail a "Subkeys only" checkbox with Android's caption, shown when the key can be exported this
way, applying to both Export secret and Export for GnuPG, with `-subkeys` in the suggested file name; and
`export --secret --subkeys-only` in the CLI. Android's strings, nothing to translate. Not offered for ML-DSA keys,
v5 keys, card backed keys, or a key whose primary secret is not held here, as on Android.
`SubkeysOnlyExportDesktopTest`.

**Group B is paused after stage 3 (Dec 17)** for section 8.11, the Key Detail redesign. Left in B: the Algorithm row
naming the primary, the LibrePGP key without X25519 switch, the offline-primary security key and
`CardCertificateLookup`, the alphanumeric card PIN check, certify with section 4. The ones that add rows to Key
Detail are built into the new layout.

**Order.** Group A before any new screen: A is what a user with an ML-DSA key hits today. Within A, the expiry and
the other key edits first (4.8.1 items 1 and 2, with the merge), then import (the merge, own subkeys, GnuPG 2.5
secrets), then the readers (shown expiry, `SubkeyKeep`, the raw key decrypt). Then B, smallest first, then 8.1.2
to 8.1.5 and 8.2.x as 8.5 has them.

## 9. Questions for Kevin

Answered Nov 10:

- Q1. SSH keys of the type ssh-mldsa44-ed25519: desktop's ssh-agent serves them, with an SSH keys screen in
  Settings, marked experimental (8.1.4).
- Q2. #71, primary-signed edits on a card-held primary: in 4.0.0, all of it (8.2.5).
- Q3. The 3a backup check: Back up asks for the PGPony PIN when the app lock is on, and has no check when it is
  off (8.2.2).
- Q4. The commit hash on About: yes (8.2.9).

- Q5. `BackupFileSniff.kt` (8.0): fixed upstream in PGPonyAndroid before v4.8.0 is tagged.
- Q6. SSH keys in a portable copy: left out in 4.0.0 (8.1.4).
- Q7. Backlog: the Remove button report is old and dropped; the email wording is in 4.0.0 (8.7).

- Q8. The tab layout: the Message and Files split shipped in 1.1.0, so nothing changes in 4.0.0 (8.6). The
  package option goes on the Files tab with an optional message field (section 7).

Answered Dec 12:

- Q9. How main takes the 3.1.1 Bouncy Castle work: merge release-3.1.1 now, and vendor 4.0.0 from v4.8.5 (Theme).
- Q10. Where the chip key sign and decrypt entry points land: PGPonyAndroid 4.8.5 RC4 (section 1).
  Changed, Dec 14: Android 4.8.5 was released with no RC4 (tag `v4.8.5`, commit 14f07ae) and without
  these files. DECIDED (Dec 14): `PlatformKey.kt`, `P256KeyPackets.kt` and `PlatformPgp.kt` stay
  Desktop-owned for 4.0.0; moving them upstream is an Android 4.9.0 item. The tag does carry Bouncy Castle
  1.87 and a `BcPqcCompat.kt` identical to the one vendored for 3.1.1, so the vendor sync retires that
  recorded exception.
- Vendor sync, read before running (Dec 14, vendor at v4.7.3 against `v4.8.5`): crypto 43 files changed and
  17 new; data 7 changed and 6 new (among them the `groups` and `ssh` folders); backup 1 changed and 4 new;
  network 1 changed; keyserver 1 new; pair 1 changed and 1 new; lock unchanged; crypto tests 8 changed and
  40 new; 4 new fixtures. Nothing was removed upstream.
- Vendor sync, done (Dec 14): `tools/sync-vendor.sh` from the `v4.8.5` tag, every compiled tree and the tests. The
  engine compiled against the desktop with one error, on the desktop side (a `when` over the subkey types). Item
  8.1.1 came with it: the 12 to 13 and 13 to 14 migrations, with a test for a 3.x database and one for a key
  held in two rows. 1,859 tests, 27 skipped, none failed. `vendor/README.md` has the record. Not synced yet:
  the strings (Q11). Not done: any screen for the 4.8.x features.
- Found on the way: the test process aborted twice at the same place (exit 134), losing the last 18 test
  classes. The macOS crash report (in `/Library/Logs/DiagnosticReports`, not the one in the home folder) showed
  AWT starting AppKit and the registration being refused, nothing of ours in the stack. The tests now run AWT
  headless, as on the Linux CI runner. The cause showed itself afterwards: `./gradlew run` aborted the same
  way, and after `./gradlew --stop` it opened a window again. The Gradle daemon had been running since before
  a fast user switch to another macOS user, and what it launched after the switch was refused a window. After
  switching users on the Mac, stop the daemon before running tests or the app.

Open:

- Q11. Arabic. Android has `values-ar` from 4.8.5, so the v4.8.5 string sync brings it into `vendor/app-strings/`.
  Either desktop gains a thirteenth language (its own strings translated in the same pass as Polish) or the
  folder is left unmounted for 4.0.0. To answer before the sync.
  DECIDED (Dec 14): Arabic is added to the desktop in 4.0.0, a thirteenth language with Polish the twelfth.
  The v4.8.5 string sync itself stays at the eleven languages the desktop has: `values-ar` and `values-pl`
  join `LOCALES` in `tools/sync-strings.sh`, `I18n.SUPPORTED` and the audit together, in the translation
  pass that gives the desktop its own strings in both (several agents, a second read), with a right-to-left
  check of the layout for Arabic.

- Q12. A `--text` option on CLI `encrypt` (8.9): 4.0.0 makes binary the default either way. Either add the
  option in 4.0.0 or leave text mode out of the CLI until someone asks.

## 10. Status of this document

Dec 15: 8.9 gains the traced cause of the card report (the card matcher gives up on a message that also has a
post-quantum recipient; fixed in 4.0.0, part of it upstream in PGPonyAndroid), plus the pairing entry point and a
keyserver search check.

Dec 14: section 8.9 added (CLI `encrypt` dropping carriage returns, fixed in 4.0.0; a card row with no encryption
subkey, to trace); Q12 (a `--text` option) open.

Rev 3 (Dec 12): 3.1.1 merged into main; the vendor base moves from v4.8.0 to v4.8.5 (Theme, sections 5 and 8);
the platform key engine work goes to Android 4.8.5 RC4 (section 1); 8.5 records what is built; Q9 and Q10
answered, Q11 (Arabic) open.

Dec 12: section 8.8 added (Microsoft Store: findings, recommendation, and the checks that are in 4.0.0); the 8.6
backlog line points to it.

Rev 2 (Nov 10): section 8 added (the desktop side of Android 4.8.0, through RC10), with Q1 to Q8 answered; Questions and Status move to sections 9 and 10; twelve languages in section 0; the trust screen in
section 4 points to 8.2.1.

Nov 7: section 7 (#15, encrypted packages that Android opens) added.
Rev 1 (Nov 4): Android 4.8.0 ships first, so 4.0.0 vendors from its tag; section 5 (the parked 3.1.0 3d) is back
in, and section 6 (recipient picker and groups) is added.

Nov 2: section 5 added: 3.1.0 3d, parked until the Android 4.8.0 tag (neither 3.1.0 nor 4.0.0 waits for it).
Rev 0 (Nov 2): split from 3.1.0. Section 1 is 3.1.0 section 3c with its number, the Q6 answer and one
cross-reference updated; sections 2 and 3
are 3.1.0 Q2 and Q4 written out; section 4 is the UI half of 3.1.0 section 3.

### 8.11 Key Detail redesign (added Dec 17)

Why: Key Detail was a dialog capped at 540 dp, one scrolling column of about fourteen sections, with 14 outlined
buttons, about 40 text buttons of the same weight, and capsule badges for status. Each 4.0.0 stage added a row.

DECIDED (Dec 17):
- Container: a pane beside the keyring list (list on the left, the selected key on the right), not a dialog.
- Grouping: tabs. Overview (identity, fingerprint, expiry, trust, notes, default); Identities and subkeys;
  Share and export (copy, export, QR, key servers); Advanced (passphrase, SSH, notations, fallbacks, signing
  defaults, revoke and the revocation certificate).
- Order: before the rest of Group B.

Rules: the human-grade UI rulebook. Lists are rows with hairline dividers, not boxes. Status is an icon and a word,
no capsule. One filled action at most per tab, the rest outlined or text. Row actions that do not fit go into a
per-row menu. Sentence case, no uppercase(), monospace for fingerprints and key lines only.

Stages, one at a time:
1. Container (Dec 17, built): `KeyDetailPane` replaces `KeyDetailDialog`; the list narrows to 340 dp while a key is
   open, the open key's row is outlined, clicking it again or the close button closes the pane. Content unchanged.
2. Tabs (Dec 17, built): five tabs, not four, each named by a string every translation already has, so there is
   nothing to translate: Details (fingerprint, Key ID and dates, trust, notes, default signing key), User IDs (with
   notations), Subkeys (with the SSH key and Use for SSH), Sharing (copy, export, QR, Subkeys only, key servers),
   Security (passphrase, decryption fallbacks, signing defaults, revoke, revocation certificate; left out for a
   contact with nothing to show there). Above the tabs: the badges, the unpublished changes notice, and Encrypt to /
   Decrypt with. Trust level is a menu, not four radio rows. `KeyManageSections` takes a `ManagePart`. The list row
   is compact while the pane is open: Key ID in place of the fingerprint and dates, and no copy button (it is on
   Sharing). Not restyled yet: badges, headings, button weights.
3. Rows and actions, in two parts.
   3a (Dec 17, built): the pane header and the Details and Sharing tabs. The capsules in capitals are gone: one
   line of plain words (algorithm, Key pair or Public Key, Hardware key, Default Key), with Revoked and Expired as
   an icon and a word in the error colour. Details is a list of rows with a fixed label column and hairlines
   (`DetailRow`): fingerprint with a copy icon, Key ID, created, expires with Edit, last backed up, trust level as
   a menu, default key, notes. Sharing is three groups split by a hairline: the public key (Copy public is the one
   filled button), the secret exports, key servers. Headings are titleMedium semibold. Every word used is a string
   all languages already have. Android's own headings keep their capitals ("Trust Level"): they are vendored.
   3b (Dec 17, built): the User IDs, Subkeys and Security tabs. User IDs and keys are rows with a hairline under
   each (the keys were cards); what can be done to a row (make primary, revoke, remove) is in a menu at its end
   (`RowMenu`), where there were up to three text buttons under every row. Add user ID, Add subkey and Change
   passphrase are outlined buttons. The tab name is the heading, so the "User IDs" and "Keys (n)" headings are
   gone. Groups on a tab are split by a hairline. The keyring list rows say what a key is in plain words on one
   line, like the pane's header. Left as a badge: "THIS COMPUTER" for a chip key, which has no sentence-case
   string yet, and the same-address count, which is a button. Tab row: only the open tab carries the accent, and
   its hairline spans the pane. `ScrollableTabRow` is deprecated in this Material 3 version; it works, and the
   replacement is to be chosen where it can be compiled.
4. Review (Dec 17, done) by an agent that had seen none of the work: the code read as a compiler would, and the
   screen against the rulebook. It found no compile error. Fixed from it:
   - a tab was blank while its sections reloaded, on every tab switch (each tab loaded from nothing): the pane
     now holds the last load above the tabs (`ManageHolder`);
   - picking another key showed the old key's primary row for a moment (`subkeys` was not keyed by the key);
   - Security could show a "Danger zone" heading over nothing, or open with a divider over nothing;
   - Revoked and Expired were drawn three ways: now one `KeyStatusWord` (icon and word) in the list, the pane
     header and the key rows, and an expired subkey says so;
   - `Label`, `StatusWord`, `GroupDivider` and the hairline existed twice: one copy each, in `KeyDetailParts.kt`;
   - the last card in the pane (unpublished changes) is a line with its button; the key server dates are rows
     like Details, which retires `InfoLine` and its colon glued on in code; no bodySmall is left in the pane
     (three sizes per tab); off-grid gaps (6, 10 dp) are on the grid; the Key ID is in groups of four as on
     Subkeys; all three menus that open from a button show the arrow; Use for SSH dates match the rest;
   - a key on a security key reads "Key pair" in the header and the list, however its row is stored.
   Not fixed, each with its reason:
   - needs new strings, so it goes to the translation pass: a short User IDs tab label for Russian and
     Ukrainian (theirs is 27 characters; the tab row scrolls, it does not cut), sentence-case "This computer"
     for the chip badge, "No subkeys" and "None" empty lines, a line for a failed read of the User IDs or
     subkeys, translated capability words (Certify, Sign), and desktop copies of Android's Title Case headings
     ("Trust Level", "Key Servers", "Add Subkey…", "Make Primary", "Decryption Fallbacks", "Signing Defaults");
   - app-wide, not Key Detail: the keyring rows are still filled cards with a gradient avatar, and the filled
     button is the brand gradient. They belong to an app-wide pass, with the same-address count that is a
     button drawn as a badge;
   - behaviour, not look, and older than the redesign: edit errors can show an exception's own message and
     every PGPException reads as a wrong passphrase (`editErrorMessage`); Decrypt with this key is not offered
     for a card key stored as public only; the pane has no minimum width beside the 340 dp list.
   The look by hand and the full test run close the stage.

### 8.12 Passphrase-protected ML-DSA keys open only in PGPony (Dec 25, from Android 4.8.6 RC3)

4.0.0 NEEDS THIS before it is released. The vendored `CompositeSecretProtection.protect` binds the secret of an ML-DSA
primary (algorithms 30 and 31) to the Secret-Subkey packet type, 0xC7, in the HKDF info and in the associated data.
RFC 9580 section 5.5.3 wants 0xC5 for a primary, so other readers, PGPony iOS among them, report a wrong passphrase.
`vendor/` at v4.8.5 has it, and so does 3.1.1 (checked at its tag).

- The fix is upstream in Android 4.8.6 RC3 (PLANNING_4.8.6.md, item 6): `CompositeSecretProtection.kt`,
  `CompositeKeyFacade.kt`, `CompositePrimaryKeyGen.kt`, with `CompositePrimaryPacketTypeTest` and its two `pqc/`
  fixtures. The desktop's own code needs no change: it protects these keys through `CompositeKeyFacade.reprotect`
  (`DesktopKeyRepository`, `DesktopKeyEdits`), whose signature is the same.
- Keys already on a computer keep opening. Changing the passphrase repairs one for export.
- Release notes: ML-DSA keys exported with a passphrase before 4.0.0 can't be unlocked in other apps; change the
  passphrase and export again, or generate a new key.
- Test: generate an ML-DSA key with a passphrase on the desktop, export it, import it into PGPony iOS.

DECIDED (Dec 25): 4.0.0 waits for the final v4.8.6 tag and syncs to it; no files are taken ahead of the tag.
DECIDED (Dec 25): no 3.1.x update; the fix reaches the desktop with 4.0.0.
DECIDED (Dec 28): 4.0.0 does not wait for the final tag after all. The sync goes to `v4.8.6-rc4` (commit 06fc215,
tagged Dec 28), the whole tag and nothing ahead of it. Read before the sync, v4.8.5 to v4.8.6-rc4 in the vendored
trees: 16 files, four of them new and plain JVM, no string removed, two added, and nothing the desktop calls
changed its signature (`CompositePrimaryKeyGen.generate` is gone and the desktop never called it). That read
missed two things, which the first full test run on the synced tree found (1,951 tests, 3 failed): the desktop
twins of two changed readers (`DesktopPassDecrypt.messageRecipientKeyIds` and `DesktopCardOps.pkeskKeyIds`)
needed Android 4.8.6 item 2 by hand, and the fixture `gnupg448/signed.asc` is desktop-made and was deleted by
the sync. Both fixed the same evening. Arabic and Polish are switched on in the same stage (`I18n.SUPPORTED`, `DISPLAY_NAMES`,
`LOCALES` in `tools/sync-strings.sh`, `LOCALE_DIRS` in `tools/i18n-audit.py`). Android's Polish lacks two
translatable strings (`clipboard_will_clear_in`, `key_count_summary`), which show in English. Before 4.0.0 is
tagged: `git diff v4.8.6-rc4 v4.8.6` over the vendored trees, and a second sync if anything there differs.
Not taken on the desktop, for 4.1.0: what Android's `KeyRepository` gained in 4.8.6 and `DesktopKeyRepository`
has no twin of (an ML-DSA key imported with an offline primary, secrets added to a composite key pair from a
second export, every User ID of an ML-DSA key searchable (#143), Add subkey signed on a hardware key). None
loses data by waiting.
NOT VERIFIED until the two failed test classes pass and the full suite has passed once more before the tag.

### 8.13 What 4.0.0 ships, and what moves to 4.1.0 (Dec 25)

DECIDED (Dec 25): 4.0.0 is cut to what is built plus the items that would lose data or break. Arabic and Polish
stay in 4.0.0.

Left to do for 4.0.0, in order:
1. Backup writes and restores recipient groups (8.1 item 2).
2. Pairing: the Skip reply Android 4.8 expects (8.1 item 3).
3. Vendor and string sync to the final v4.8.6 tag (8.12), when it is tagged. It brings `values-pl` and `values-ar`.
4. The translation pass, multi-agent with a second read: Arabic and Polish for every desktop string, the eleven
   `d_settings_signature_hash_help` lines, and a right-to-left check of the window in Arabic.
5. Release: the full test run, the x64 Windows and amd64 Linux runs of section 2, the signed build checks, the
   release notes (sealed key files and `unseal-key-files`; the ML-DSA passphrase note from 8.12; the one-way
   database upgrade).

Moved to 4.1.0, none of which loses data by waiting: the rest of 8.10 Group B (the Algorithm row naming the
primary, the LibrePGP switch, the offline-primary security key and `CardCertificateLookup`, the card PIN check,
certify) and all of Group C; 8.1 item 4 (ML-DSA SSH keys) and the SSH keys screen; 8.2 items 1 and 3 to 8 (trust
from certifications, export file names, the key composer, #71 card-primary edits, Read card, the streamed ML-KEM
decrypt, Enter and show or hide on passphrase fields); the section 4 screens; 8.9 (the CLI and carriage returns);
the strings and the app-wide items the 8.11 review listed; Use for signing; the Microsoft Store submission.
Read from the code on Dec 28: sections 6 and 7 are NOT built, and both move to 4.1.0. Section 6: no picker, no
Groups section, no groups on Key Detail, no `encrypt -r @name`; what exists is the tables, the backup round trip
(item 1 below), the full-backup pairing transfer (it sends `DesktopBackupService.exportBackup`, so it carries
groups; not run against a phone), and a purged key leaving every group. Section 7: the Files tab has no package
option (`batch_output_package_*` is not referenced); a package from Android still opens. The release notes
must not claim either.


**8.13 item 1 (Dec 25, built): recipient groups in the backup.** Found on the way: the desktop has no recipient
groups at all (no picker, no screen; section 6 is not built), only the tables from the 13 to 14 migration. So the
loss was on a round trip: a phone backup restored on a desktop lost its groups, and a backup made there had none.
Built: restore merges `recipient-groups.json` by name through the vendored `RecipientGroupStore.mergeFromBackup`
(a member is kept when its key is in the keyring), export writes the entry after the keys through
`RecipientGroupBackup.entry`, a purged key leaves every group, and Clear All Data removes the groups.
`MergeReport` carries the names of the groups added and extended. `DesktopBackupGroupsTest`. Not done: the restore
summary does not mention groups (it needs two new strings; they go to the translation pass), and SSH keys in a
phone backup are still skipped, since the desktop holds none in 4.0.0 (release notes).

**8.13 item 2 (Dec 25, built): the pairing Skip.** A skip is sent with `"skipped": true` beside the reason text
(`pairSkipResult`), and a RESULT that comes back reads as "skipped" when it carries the member or, from a sender
that does not write it, a reason text the vendored `PairSkip` knows (`pairResultLine`); it used to read as a failed
import. `PairSkipTest`. The desktop keeps no ledger of pairing results, only the log in the window, so there are no
counts to correct. The rest of 8.1 item 3 is about SSH keys in a paired backup, which moved to 4.1.0 with them.
To check by hand before release: a skip in both directions against Android 4.8.

**8.13 item 4 (Dec 25, first round done): Arabic and Polish.** Started before the v4.8.6 sync, DECIDED Dec 25, since
the desktop's own strings do not depend on it.
- Translated: all 823 desktop entries (794 strings, 29 plurals) into each language, by ten translators working on
  five chunks per language, with a glossary of 981 terms taken from the Arabic and Polish that Android ships.
- Second read: four readers who translated nothing, two per language, against the English, the glossary and one
  list of decisions (`_to_delete/i18n-pass/DECISIONS.md`). They changed 152 Arabic and 37 Polish entries. Two
  were mistranslations (a "default signature" for the default signing key; a lost "still"), the rest terms and
  grammar. Settled there: Arabic "secret key" is Android's word for private key, one word for "computer", an SSH
  agent word that is not the proxy's, Latin menu letters in Arabic, four different menu letters in Polish, button
  names inside sentences matching the button, Polish counts as "Label: n" where a case would be wrong.
- Checked by script: the same 823 keys in the same order as the English, placeholders, six plural items in Arabic
  and four in Polish, valid XML, no em or en dash, no exclamation mark, `d_pair_skipped_reason` exactly the text
  the vendored `PairSkip` knows.
- In the repo: `i18n/values-ar/strings.xml` and `i18n/values-pl/strings.xml`; the CLDR plural rules for both in
  `I18n.pluralCategory` with their rows in `I18nTest`; right-to-left layout for the whole window when the
  language is Arabic (`I18n.isRightToLeft`, `PGPonyTheme`).
- Not switched on yet: a language needs the vendored Android file too, and `values-ar` and `values-pl` arrive
  with the v4.8.6 sync. In that stage: add both to `LOCALES` in `tools/sync-strings.sh`, to `I18n.SUPPORTED` and
  `DISPLAY_NAMES` (العربية, Polski), and to `LOCALE_DIRS` in `tools/i18n-audit.py`; translate whatever desktop
  strings were added since Dec 25; then the look by hand in both, and the right-to-left check in Arabic (arrows
  in menu paths, the Key Detail pane, the tab row).
- Left for a native reader, not blocking: the Arabic name of the Recently deleted list (Android uses two forms),
  verb form on buttons (Android mixes imperatives and verbal nouns, the desktop follows it string by string).


### 8.14 #17: "Incorrect passphrase" on every edit of an ML-DSA key in 3.1.1 (Dec 28)

Reported on 3.1.1, Windows: a new ML-DSA-87+Ed448 (v6) key with a passphrase refuses Change passphrase and Add
subkey with "Incorrect passphrase". The same with ML-DSA-65, not with ML-KEM-1024+X448 (v6). The reporter's key
carries an Ed25519 Authenticate subkey (the SSH option at creation).

- Cause, read at the `v3.1.1` tag: 3.1.1 vendors Android v4.7.3, from before the Android 4.8.2 fix. In
  `CompositeSecretProtection.protect` the subkey to protect is picked by algorithm alone, and the throwaway
  primary it rides on is Ed25519 too, so for an Ed25519 subkey the throwaway primary's secret is protected in
  the subkey's place. The subkey's own secret is lost. `CompositeKeyFacade.reprotect` then fails on that subkey
  in every later edit (`storeCompositeSubkeyEdit` and `changePassphrase` both go through it), and
  `editErrorMessage` shows any `PGPException` as a wrong passphrase.
- Who is hit: an ML-DSA key (algorithms 30 and 31) with a passphrase and an Ed25519 subkey, whether from the SSH
  option at creation or added later. A key with a classical primary takes the Bouncy Castle path and is not.
- 4.0.0 has the fix with the v4.8.5 sync (checked on main): `protect` skips the throwaway primary, and
  `reprotect` keeps a subkey that cannot be opened once the primary has opened, so the key can be edited again
  and the broken subkey removed and added fresh. The lost secret does not come back.
- Confirmed by the reporter (Dec 28): the option was ticked at creation; a key made without it edits normally,
  adding the Ed25519 SSH subkey afterwards works once, and every edit after that fails. That is the cause above.
  The issue stays open until 4.0.0 is published.
- No 3.1.x update (the Dec 25 decision in 8.12 stands).
- Release notes: ML-DSA keys made in 3.1.x with an SSH authentication subkey, or given an Ed25519 subkey there,
  could not be edited and that subkey does not work; in 4.0.0 remove it and add a new one.
- Hand check before release, NOT DONE: on 4.0.0, generate ML-DSA-87+Ed448 with a passphrase and the SSH option,
  then change the passphrase, add an RSA 4096 signing subkey, and copy the SSH public key. If a 3.1.1 key with
  the broken subkey is at hand (a scratch data folder), open it in 4.0.0, remove the subkey and add a new one.
- Still open from the stage 4 review: `editErrorMessage` reads every `PGPException` as a wrong passphrase, which
  is what hid this one.

### 8.15 After 4.0.0: a 4.0.1 with the two fixes that missed it (Dec 28)

4.0.0 was tagged and published on Dec 28. Two bugs that should have been in it were found the same night, while
the replies were written. DECIDED (Dec 28): a small 4.0.1 right after the 4.0.0 site steps, with these two and
nothing else.

- #16, open since Dec 20 with no reply and never in this plan: a hardware key cannot decrypt a Curve25519 message
  from a go-crypto sender (OpenBao, GopenPGP), "bad ECDH pad length: 21". Confirmed in the code:
  `Rfc6637.stripPad` (vendored, `crypto/card/Rfc6637.kt`) accepts a pad of 1 to 8 octets only, and never checks
  that the pad octets all equal the pad length. RFC 6637 section 8 allows padding to 40 octets, which is what
  go-crypto always does. The fix: accept 1 up to the unwrapped length and require every pad octet to equal it.
  The file is vendored and unchanged at v4.8.6-rc4, and Android 4.8.5 has the same failure over NFC, so it is
  fixed in PGPonyAndroid first and taken by a sync, or as an exception recorded in `vendor/README.md`. Test: the
  vectors 19+21, 27+13, 35+5 and GnuPG's short pads, a pad octet that differs, and a pad longer than the data.
- 8.9, the CLI that drops every carriage return. Promised for 4.0.0 on Dec 14, moved to 4.1.0 in the Dec 25 cut
  without anyone noting the promise, so it comes back here. The reporter was told 4.0.1.

4.0.1, written Dec 28 (NOT VERIFIED until the tests below have run):

- #16: `Rfc6637.stripPad` accepts a pad of 1 up to the unwrapped length and requires every pad octet to equal
  it. Taken on the desktop as an exception recorded in `vendor/README.md`, since Android has no tag with it yet;
  PGPonyAndroid has to take the same change. It also serves the two other callers, `GnuPgX448` and the desktop's
  `PlatformPgp`. `Rfc6637PadTest` (desktop-side): 21, 13 and 5 pad octets to 40, GnuPG's short pads, a pad
  octet that differs, a pad longer than the data. Not run with a card: the reporter's OpenBao message is the
  check that counts.
- 8.9, the carriage returns: the cause was not where the plan looked. The CLI reads standard input as octets
  and the engine writes them unchanged. But the engine writes a text literal (format `u`) when it is given no
  file name, and standard input has none; GnuPG converts the line endings of a text literal when it decrypts and
  drops every carriage return. That is also why `gpg --list-packets` showed format `u`. Fixed in `Cli.kt` only:
  `literalName` gives the literal an empty name for standard input, so it is binary, as `gpg --encrypt` writes
  it, for `-r` and for `--symmetric`. `--input` already named the file. `CliEncryptBytesTest`: the literal's
  format and octets for the six vectors of 8.9, and a round trip through `encrypt` and `decrypt` from standard
  input and from a file. NOT checked here: a decrypt of the result with gpg itself, which is the reporter's
  case; one command by hand before the release. The GUI's Encrypt text still writes a text literal on purpose.

