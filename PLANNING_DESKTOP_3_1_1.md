# PGPony Desktop 3.1.1

A small patch on top of v3.1.0, ahead of 4.0.0. Branch `release-3.1.1`, cut from the `v3.1.0` tag, so
none of the 4.0.0 work on main ships in it. Started 12 December 2026.

## 1. Why

A user evaluating the CLI for offline verification of release manifests asked (11 December 2026) whether a
release carries the Bouncy Castle fixes for CVE-2026-71886, CVE-2026-71887, CVE-2026-103607 and
CVE-2026-103608, with an updated bundled Java runtime. 3.1.0 ships bcprov and bcpg 1.85, which predates all
four. DECIDED (11 December 2026): a 3.1.1 with Bouncy Castle 1.87 and a current runtime, before 4.0.0. The
user was told a reply follows when it is tagged.

## 2. What the four issues are, and where PGPony stands on 1.85

Read from the code at v3.1.0, not tested against the published reproducers.

- CVE-2026-71886 (fixed in 1.86): a certification accepted from a subkey without certification authority.
  CVE-2026-71887 (fixed in 1.86): a data signature accepted from a signing subkey without cross-certification.
  Both are in Bouncy Castle's high-level API (`OpenPGPCertificate` and the signature classes around it).
  PGPony uses that API to generate keys only (`OpenPGPKeyGenerator`, `OpenPGPKeyEditor`). Verification goes
  through `VerifyService` and `SignerStatus` to `CertificateBindings.Report.signerValidityAt`: a signing
  subkey needs a binding that verifies under the primary, key flags on that binding that allow signing, and
  an embedded 0x19 back-signature that verifies under the subkey. A binding with no key flags is refused.
- CVE-2026-103607 (fixed in 1.87): a key merge drops a genuine revocation after an altered invalid copy of it.
  CVE-2026-103608 (fixed in 1.87): certificate merge time quadratic in the number of certifications. Both are
  in Bouncy Castle's merge, which PGPony does not call. `CertificateMerge` is PGPony's own, a union over
  copies sanitized by `CertificateBindings`, so a signature that does not verify never enters the merge.
  NOT checked: `CertificateMerge` against the altered-revocation case itself, and its cost on a certificate
  with thousands of certifications. Worth a test in the Android repo, where that code lives.
- Also in 1.86 and on a path PGPony does use: CVE-2026-85515, a truncated message not reported, bypassing the
  SEIPDv1 integrity check. This one is the practical reason to move, more than the four asked about.

## 3. Scope

1. `bcprov-jdk18on` and `bcpg-jdk18on` 1.85 to 1.87 in `build.gradle.kts`.
2. `gradle/verification-metadata.xml` regenerated from an empty Gradle home (RELEASING.md, Dependency
   verification).
3. Version 3.1.1 in `Config.kt` (`AppVersion.VERSION`) and `packageVersion`.
4. The bundled runtime. CI's Linux and Windows jobs take the newest Temurin 17 on their own. The Mac dmgs
   take whatever JDK 17 builds them, and the local one was 17.0.20.1 when this was written: install the
   newest Temurin 17 for both architectures before the Mac builds, and record the versions in the release
   notes.
5. The ML-KEM and ML-DSA classes moved between 1.85 and 1.87, from `org.bouncycastle.pqc.crypto.mlkem` and
   `.mldsa` to `org.bouncycastle.crypto.params`, `.generators`, `.kems` and `.signers`. Found when the first
   build failed to compile (12 December 2026). The class names, constructors and methods PGPony uses are the
   same in the 1.87 source (checked against the r1rv87 tag), so the fix is the import lines only: 23 files,
   all under `vendor/` (12 in the engine, 11 in its tests). That is a recorded exception to the verbatim rule for this branch; Android main
   takes the same change, so the next sync brings the trees back together.
6. Nothing else. The vendored engine otherwise stays at Android v4.7.3.

## 4. Risks to watch in the test run

- The vendored engine carries workarounds written against 1.85 (`GnuPgX448`, `LibrePgpV5Sig`, `PonySigGen`,
  the Argon2 policy read in `PGPCryptoService`). If 1.86 or 1.87 fixed the same thing upstream, a workaround
  can start doing the work twice. The engine's own tests under `vendor/app-crypto-tests` cover these.
- Three vendored tests skip themselves when 1.85 cannot parse a fixture (`assumeNoException`). On 1.87 they
  may start running. A new failure there is information, not a regression in 3.1.0 behaviour.
- 1.86 changed how a truncated message is reported (CVE-2026-85515). Decrypt paths that relied on the old
  exception type could show a different error text.
- Card decryption goes through `CardPublicKeyDataDecryptorFactory`, which was sensitive to a Bouncy Castle
  change once before (1.84). Check a hardware key by hand before the release.

- bcpg 1.87 has classes of its own for the post-quantum composite keys (`MLKEMCompositePublicBCPGKey`,
  `MLDSACompositePublicBCPGKey` and the secret forms), which 1.85 did not. PGPony's composite layer was built on
  1.85 not understanding algorithms 30, 31, 35 and 36: where the code expects Bouncy Castle to refuse such a
  packet and then takes its own path, 1.87 may now parse it. This is the largest risk in the move and the
  reason the whole test suite, the sq and gpg fixtures included, has to pass before the tag.

## 5. Known mismatches this leaves

- Desktop is ahead of Android (1.85) on Bouncy Castle until Android moves. README line 15 says both use the
  same version. Open: whether Android 4.8.5 takes 1.87 in its next RC.
- The vendored Android strings name "Bouncy Castle 1.85" in three strings per language. Desktop shows none of
  them, so they are left alone; they follow Android when it moves.
- main still has 1.85. After 3.1.1 is tagged, main takes the same dependency change and the regenerated
  metadata, and this file is carried over.

## 6. Status

- Branch cut and the patch for items 1 and 3 applied (12 December 2026). The first build failed in
  `compileKotlin` on the moved ML-KEM and ML-DSA packages (item 5). Imports rewritten.
- Second build compiled; 9 of 1,488 tests failed, all from 1.87 reading post-quantum packets (section 4, last
  point). DECIDED (12 December 2026): fix the engine for 1.87, in Android first. Android's fix is
  `BcPqcCompat` (PGPonyAndroid `docs/planning/PLANNING_4.8.5.md`, section 20) and its suite passes on 1.87
  (1,858 tests).
- Ported here, not compiled: `BcPqcCompat.kt` copied into `vendor/app-crypto`; the same edits in the vendored
  `PGPCryptoService` (both import functions, the key splitter, `findEncryptedData`), `CertificateBindings.verified`
  and `CardDecryptService`; `isEncryptionKey` and `isMasterKey` read through it (36 lines, vendored engine and
  desktop code); the desktop twins `DesktopKeyRepository` (three rings built from merged or incoming octets),
  `DesktopCardOps.pkeskKeyIds` and `DesktopPassDecrypt`; the vendored test that pinned Bouncy Castle's refusal
  now pins the compat answer. Vendored files changed beyond the imports: 11, all to be replaced by the next
  sync once Android carries the same code.
- `./gradlew test` passes on 1.87 with the port (12 December 2026). `gradle/verification-metadata.xml`
  regenerated from an empty Gradle home: the only change is the three Bouncy Castle components (bcprov, bcpg,
  bcutil) from 1.85 to 1.87. `createDistributable` stopped in codesign ("internal error in Code Signing
  subsystem"), which is the login keychain being locked, not the change.
- Review of the untested paths done in Android (its plan, section 20) and carried here: `SecretKeyCheck` goes
  through `BcPqcCompat` too, and an SLH-DSA primary is refused. Signature routing does not depend on Bouncy
  Castle failing, so 1.87 reading ML-DSA signatures changes no route. Not compiled since.
- 12 December 2026: `./gradlew test` passes with those edits in (1,488 tests, 13 skipped). Two failures on the way
  were not from this change. `GnupgImportGpgTest` failed because gpg 2.5.21 on the build Mac found no default
  secret key in the test's fresh home ("no default secret key: No public key"); the test now names its signing
  key. Why gpg does that is not known, and the app never asks gpg to sign. `KeyEditsTest` failed once on a
  one-millisecond race in its days-left check and passed on every rerun; left as it is.
- Still to do before a tag: a hardware key decrypt by hand, and the newer Temurin 17 for the Mac builds.
- 12 December 2026: tagged v3.1.1 and released. The branch was then merged into main (5d7106e), so main has
  Bouncy Castle 1.87 and the same vendored edits; the two AUR files were the only conflict. On main the suite
  passes on 1.87 with the 4.0.0 work in (1,536 tests, 20 skipped). The exception is now recorded in
  `vendor/README.md`, which this branch did not do. 4.0.0 vendors from Android v4.8.5, the first tag that carries
  the same change (PLANNING_DESKTOP_4_0_0.md, Theme).
