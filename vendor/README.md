# vendor/ — verbatim PGPonyAndroid sources

Verbatim copies from `PGPonyAndroid/app/src/main/java/com/pgpony/android/`:

- `app-crypto/` = the `crypto/` tree (OpenPGP engine: packet handling, v4/v6 keys, PQC
  composite, card protocol, MIME, util). Synced D1. The `pass/` subtree joined the compile
  at D8: `PassModels.kt`, `PassEntryParser.kt` and `PassTotp.kt` (RFC 6238, added upstream
  in D8) are pure Kotlin/JDK and compile VERBATIM; the three Android-coupled files there
  are excluded with twins (table below).
- `app-data/` = the `data/` tree (Room entities, DAOs, `PGPDatabase` schema v7,
  services). Synced D2a — after the upstream move-only refactor that relocated the
  migration chain from `PGPKeyEntity.kt` into `data/RoomMigrations.kt`.
- `app-backup/` = the `backup/` tree (Crockford recovery codes, strict-ustar archive). Synced
  D6. `BackupService.kt` excluded (app-coupled: KeyRepository, org.json, Android settings) —
  desktop twin `src/…/desktop/DesktopBackupService.kt`.
- `app-network/` = the `network/` tree (KeyServerRepository, WkdService, DTOs) + the
  `keyserver/` tree (MultiKeyServerService + the excluded KeyServerDirectory). Synced D4. The
  ktor "Android" client engine is a plain-JVM artifact, so the vendored services run
  unchanged; three Android-coupled files are excluded with twins (table below).
- `app-strings/` = Android's `res/values*/strings.xml` files: en, de, es, fr, ja, pt-rBR and ru, and
  since 3.0.0 also ko, tr, uk and b+zh+Hans (Simplified Chinese), to match the mobile apps. The
  last three do not exist at the v4.6.1 tag, so the 3.0.0 translation pass (2026-09-30) syncs
  every locale from PGPonyAndroid main: a recorded exception to the tag rule, for resources only.
  Main's English carries 4.7.0 keys the desktop does not use yet; they cost nothing. Synced
  D11. NOT compiled — mounted as RESOURCES by `processResources` under `/i18n/android/…`, beside
  the desktop-owned `i18n/` tree at `/i18n/desktop/…` (the two use Android's identical directory
  shape, so they need distinct prefixes or they overwrite each other in the jar). A key belongs
  to whichever layer's ENGLISH file declares it, so a desktop key can later be retired in favor
  of an upstream one with no call-site change. Refreshed by `tools/sync-strings.sh`, NOT by
  `sync-vendor.sh`. A placeholder or parity finding in this tree is an UPSTREAM bug — fix it in
  PGPonyAndroid and re-sync.
- `app-pair/` = the `pair/` tree (3.0.0 F1): the pairing protocol shared with Android and iOS
  (handshake, key confirmation, sealed session, invite QR), pure JVM, plus a copy of
  PGPonyAndroid's `docs/PAIRING_PROTOCOL.md`. Its tests (`pair/`) sync into `app-crypto-tests/` and
  its vectors (`pairing/`) arrive with `app-test-resources/`. Until 2026-09-30 this code lived in
  `src/…/com/pgpony/pair` on top of a vendored copy of PonyDirect-Kotlin; the package now carries
  the few PonyDirect wire pieces it uses (framing, identify tags), pinned by the vectors, so
  `vendor/ponydirect/` and `tools/sync-ponydirect.sh` are gone.
- `app-lock/` = the `lock/` tree (3.1.0, Android 4.7.0 item 32): the PGPony PIN app lock core (PIN
  hashing, duress PIN, wrong PIN count and delay, wipe flag, file store), pure JVM. Its test
  (`lock/AppLockCoreTest.kt`) syncs into `app-crypto-tests/`. The three Android-coupled files are
  excluded (table below); the desktop side is `src/…/desktop/DesktopAppLock.kt`.
- `app-crypto-tests/` = the crypto unit-test suite (+ `data/PGPKeyEntityKeyIdTest.kt`,
  `backup/BackupCodecTest.kt`) and `app-test-resources/` = its fixtures (rfc9580 vectors, pqc
  interop artifacts). Synced D5/D6; compiled into the desktop `test` source set, gates
  (`-DrunInterop`, `-DiosSecPass`) preserved.

Exception since the last sync, desktop 4.0.1 (2026-12-28, PGPonyDesktop #16): `app-crypto/.../crypto/card/Rfc6637.kt`,
`stripPad` only. It accepts a pad of 1 up to the unwrapped length and checks that every pad octet equals it; the
tag's version stopped at 8 octets and checked none, so a hardware key could not open a Curve25519 message from a
go-crypto sender (padding to 40 octets, RFC 6637 section 8). PGPonyAndroid has the same limit at `v4.8.6-rc4` and
has to take the same change; once it is in a tag, the next sync replaces this file and the exception ends. The
test is desktop-side, `src/test/kotlin/com/pgpony/desktop/Rfc6637PadTest.kt`.

Last sync: 2026-12-28 (desktop 4.0.0), every compiled tree and the test trees from the PGPonyAndroid
`v4.8.6-rc4` tag (commit 06fc215) with `tools/sync-vendor.sh`, no exceptions: every file is the tag's whole file.
A release candidate, taken on purpose so 4.0.0 does not wait for the final tag (plan 8.12, decided Dec 28); the
vendored trees are compared with the final `v4.8.6` tag before 4.0.0 is tagged. It brings the 4.8.6 engine: the
packet type an ML-DSA primary's secret is bound to (0xC5), the composite secret merge and offline-primary
helpers, `DecryptKeyRouting`, `GarbledText`, `PastedSignature`, `UnsupportedKeyType`, and enum names in the
keyring database that read as unknown where they threw. Desktop-side changes it needed: the two desktop twins that read who a message is for
(`DesktopPassDecrypt.messageRecipientKeyIds`, which the vendored `MixedRecipientRoutingTest` calls under the
excluded `PassDecryptCoordinator`'s name, and `DesktopCardOps.pkeskKeyIds`) take the 4.8.6 change and use
`BcPqcCompat.classicalSessionKeys`; and the desktop-made fixture `gnupg448/signed.asc` (SopLibrePgpV5Test) is
not in the tag, so the sync removed it from `app-test-resources/` and it lives in `src/test/resources/gnupg448/`
again (the Dec 14 note below that calls it upstream was wrong). `app-strings/` followed
the same day with `tools/sync-strings.sh`, the same tag, now thirteen languages: Android's `values-ar` and
`values-pl` are vendored, beside the desktop's own Arabic and Polish in `i18n/`.

Sync before that: 2026-12-14 (desktop 4.0.0), every compiled tree and the test trees from the PGPonyAndroid `v4.8.5`
tag (commit 14f07ae) with `tools/sync-vendor.sh`, no exceptions: every file is the tag's whole file. It brings the
4.8.0 to 4.8.5 engine (plan section 8) and supersedes the two recorded exceptions for code below (Bouncy Castle
1.87 with `BcPqcCompat.kt`, and `AppLockCore.kt`): both are in the tag, byte for byte. `app-strings/` followed the
same day with `tools/sync-strings.sh`, the same tag, the eleven languages the desktop has (2,648 keys each), which
supersedes the 2026-11-02 exception for strings below. Android's `values-ar` and `values-pl` are not vendored
yet: they join with the desktop's own Arabic and Polish (plan Q11).
Desktop-side changes it needed:
- The schema went from 12 to 14. `DbMigrations.kt` gained `DESKTOP_MIGRATION_12_13` (one row per fingerprint: the
  collapse runs the vendored `data/DuplicateKeyRows.kt`, then the unique index) and `DESKTOP_MIGRATION_13_14` (the
  recipient group tables, SQL from the vendored `data/groups/RecipientGroupSchema.kt`), the KMP-form twins of the
  Android migrations.
- `data/ssh/SecureSshKeyVault.kt` is excluded (table below): it is built on `SecureKeyStore`.
- `ClassicalSubkeyGen.ClassicalSubkeyType` gained the ECDSA and ECDH types (4.8.0, #109); the one desktop `when`
  over it (`KeyDetailManage.kt`) falls back to the engine's own name for them. The dialog does not offer them yet.
- Six strings the desktop screens use were retired upstream when Android regrouped its Generate and Add
  Subkey screens (`key_detail_add_subkey_group_classical`, `…_group_pq`, `keyring_generate_algorithm_group_advanced`,
  `keyring_generate_ssh_auth_caption`, `…_failed`, `…_toggle`). They are desktop-owned now, as `d_` plus the old
  name in `i18n/`, each language as Android last had it, until the desktop screens follow (plan section 8).
- The fixture `gnupg448/signed.asc` is upstream now, identical to the desktop-made copy, so the copy in
  `src/test/resources/gnupg448/` is gone.
- `KeyStoreHardeningTest` no longer builds two rows for one fingerprint by hand: the unique index does not allow
  it, and the collapse of such rows is tested in `DbUpgradeTest`.
- The 4.8.x additions (recipient groups, the SSH key store, trust from certifications, ADSK, the card and
  subkey work) compile here; the desktop UI does not call them yet (plan section 8).
The three chip key files (`PlatformKey.kt`, `P256KeyPackets.kt`, `PlatformPgp.kt`) are desktop-owned, in `src/`,
and are not in the tag (plan Q10).

Earlier sync: 2026-11-02 (desktop 3.1.0), every tree from the PGPonyAndroid `v4.7.3` tag with
`tools/sync-vendor.sh` and `tools/sync-strings.sh`, no exceptions. It brings the 4.7.0 to 4.7.3 engine
(plan section 3) and supersedes the scoped 3.0.3 sync below: every file is now the tag's whole file.
Desktop-side changes it needed:
- `data/AppReset.kt` (4.7.x Clear All Data: Context, WorkManager, the Android repository) is excluded;
  the desktop has `ClearAllData.kt`.
- `AndroidAppShim.kt` gained the two `trust_level_dont_use_*` strings (the new `TrustLevel.DONT_USE`)
  and `PGPonyApp.filesDir`, which `crypto/SigningSubkeyPins.kt` reaches for; on the desktop that is
  `Config.dataDir`, so the pins live beside the keyring (and on the drive in portable mode).
- The desktop-made fixture `gnupg448/signed.asc` (SopLibrePgpV5Test, 3.0.3) is not upstream, so the sync
  removed it from `app-test-resources/`; it now lives in `src/test/resources/gnupg448/`.
- `tools/sync-vendor.sh` gained the `lock/` tree (`app-lock/`), new in this sync; its three
  Android-coupled files are excluded (table below).
- `CertificationService.kt`, `card/KeyToCardService.kt` and the other 4.7.x additions compile here; the
  desktop UI does not call them yet (plan section 3).

Recorded exception, 2026-12-12, superseded by the 2026-12-14 sync (desktop 3.1.1, merged into main the same day): Bouncy Castle 1.85 to 1.87, ahead
of any Android tag that carries it. Hand edits to vendored files, the one case where this tree is not a verbatim copy
of a tag:
- `app-crypto/com/pgpony/android/crypto/BcPqcCompat.kt` is new, byte-identical to the file in the PGPonyAndroid
  working tree on 2026-12-12 (4.8.5 RC4 material, not yet committed there).
- 20 files in `app-crypto/` changed: the import lines for the ML-KEM and ML-DSA classes that moved in 1.87 (the
  twelve files under `crypto/pqc/` that the diff touches), and the `BcPqcCompat` calls in `PGPCryptoService.kt`,
  `CertificateBindings.kt`, `KeyExpirationService.kt`, `SecretKeyCheck.kt`, `SignerStatus.kt`,
  `SubkeyAdmission.kt`, `card/CardDecryptService.kt` and `card/KeyToCard.kt`.
- 12 files in `app-crypto-tests/…/crypto/pqc/` changed: the same import lines, and the test that pinned Bouncy
  Castle's refusal of a composite primary now pins the compat answer.
The list is `git diff --stat v3.1.0 v3.1.1 -- vendor`. The reasons and the test runs are in
PLANNING_DESKTOP_3_1_1.md and PGPonyAndroid's docs/planning/PLANNING_4.8.5.md, section 20. Every other file is still
the v4.7.3 tag's. The sync to the v4.8.5 tag supersedes all of it; a sync to any earlier tag would undo it and must
not be run while the build is on 1.87.

Recorded exception, 2026-11-03, superseded by the 2026-12-14 sync (desktop 3.1.0): `app-lock/com/pgpony/android/lock/AppLockCore.kt` taken from
PGPonyAndroid main ahead of the 4.8.0 tag, the whole file, byte-identical to the Android tree. Its atomic write used
`File.renameTo`, which fails on Windows when the target exists, so the app lock saved its first PIN and then failed
every later save there (found by the first Windows run of the test suite). The fix replaces the rename with an atomic
`Files.move` and lands upstream first; the next sync to a tag supersedes this.

Recorded exception, 2026-11-02, superseded by the 2026-12-14 sync (desktop 3.1.0): `app-strings/` re-synced with `tools/sync-strings.sh` from
PGPonyAndroid main at af491ba, ahead of the 4.8.0 tag, for resources only (the same exception 3.0.0 made). Desktop
3.1.0 ships before Android 4.8.0, and af491ba fills the 389 Korean error messages Android was missing. The only file
it changed is `app-strings/values-ko/strings.xml`. Every compiled tree stays at `v4.7.3`; the `literalExtra` engine
change in the same commit comes with the 4.8.0 tag.

Earlier: 2026-09-30 (desktop 3.0.0, F1 for phones): the pair tree added. Every other tree was
byte-identical to the PGPonyAndroid working tree before it, so the sync changed nothing else.

Scoped sync for 3.0.3 (2026-10-28), superseded by the 3.1.0 sync above: PGPony Android 4.7.3, LibrePGP v5 keys (GnuPG and Kleopatra's
Ed448 primary with an X448 encryption subkey). Taken from the PGPonyAndroid working tree ahead of its
v4.7.3 tag, which did not exist yet: a recorded exception to the tag rule, and for the second list
below to "verbatim" as well.
1. Byte-identical to the Android tree: `crypto/GnuPgX448.kt`, `crypto/LibrePgpV5Sig.kt`,
   `crypto/PonySigGen.kt`, the tests `crypto/GnuPgX448Test.kt` and `crypto/GnuPgX448InteropTest.kt`,
   and the fixtures `gnupg448/`.
2. Android's 4.7.3 hunks only, applied onto the files as they were here, not the whole Android file:
   `crypto/PGPCryptoService.kt`, `crypto/VerifyService.kt`, `crypto/SigningService.kt`,
   `crypto/SecretKeyCheck.kt`, `crypto/KeyExpirationService.kt`, `crypto/RevocationService.kt`,
   `crypto/UserIdService.kt`, `crypto/card/CardSigningService.kt`. The whole files would also bring the
   4.7.0 to 4.7.2 changes they carry (offline primary keys, signing subkey pins and more), which the
   desktop takes with 3.1.0 section 3. Five hunks had moved context and were placed by hand; each
   makes exactly the upstream change (`PGPSignatureGenerator` to `PonySigGen`).
3. Not taken, no desktop counterpart: `crypto/CertificationService.kt` (4.7.0 item 31, not synced yet)
   and `crypto/card/KeyToCardService.kt` (desktop keytocard is `DesktopCardKeyImport`, which makes no
   test signature).
The next full sync from a tag replaces all of this. The SOP wrapper's own v5 handling is desktop code
(`src/…/desktop/SopLibrePgpV5.kt`), not vendored.

Previous sync: 2026-09-27 (desktop 3.0.0, stage 3). All trees, delete-and-recopy, from the
PGPonyAndroid working tree at commit b19b82e on main: the v4.6.1 tag (versionCode 461) plus two
recorded 4.7.0 changes. `git diff v4.6.1` over the synced trees shows only these:
1. The settings seam: `data/settings/KeyValueSettings.kt` (new) and the four stores moved onto it
   (`crypto/FallbackPrefs.kt`, `data/KeyPublicationStore.kt`, `data/RemovedUserIdStore.kt`,
   `network/WkdLookup.kt`), plus the test-only move of the ScratchFiles.safeChild case out of
   `crypto/LiteralFilenameTest.kt` into an Android-only UI test.
2. 4.7.0 item 18, found by the desktop 3.0.0 port: `crypto/UserIdService.kt` (a User ID
   revocation wins a tie with the newest certification) and its test
   `crypto/UserIdRevokeTieTest.kt`.
`app-strings/` synced from the same tree (seven locales, Russian included); the res tree was
identical to v4.6.1.
Re-sync: `tools/sync-vendor.sh` (delete-and-recopy), then `./gradlew test`, EXCEPT
`app-strings/`, which is `tools/sync-strings.sh` (also delete-and-recopy, and it runs
`tools/i18n-audit.py` at the end).
NEVER hand-edit files here. Fix upstream in PGPonyAndroid and re-sync.

The 17 August 2026 scoped WkdService sync (#41) is superseded by this full sync.

## The settings seam (3.0.0)

Portable stores that only need key/value settings reach storage through
`data/settings/KeyValueSettings.kt` (`SettingsStores.open(name)`). Android installs a
SharedPreferences implementation in PGPonyApp.onCreate; desktop installs
`src/…/desktop/DesktopPrefsSettings.kt` (java.util.prefs, node `app/pgpony/desktop/kv/<name>`)
first thing in `main()`. A store that moves onto the seam upstream loses its exclude and its
desktop twin here. Candidates still twinned: ProxyPrefs, OfflineMode, CardPinCache, PassStorePrefs.
With no implementation installed (unit tests), reads return defaults and writes do nothing.

## Excluded in build.gradle.kts

Excludes are SET-WIDE (every srcDir, including `src/`), so a desktop twin must never share an
excluded file's name (D1 Fix1).

| Path | Why | Path back |
|---|---|---|
| `crypto/pass/PassStorePrefs.kt` | SharedPreferences | Desktop twin `src/…/android/crypto/pass/DesktopPassStorePrefs.kt` (declares `object PassStorePrefs` over java.util.prefs + org.json; oldest-store trimming to fit `Preferences.MAX_VALUE_LENGTH`) |
| `crypto/pass/PassStoreService.kt` | SAF `DocumentFile` tree access | Desktop replacement `src/…/desktop/DesktopPassStore.kt` (java.nio; same tree/entry/`.gpg-id` semantics, no SAF) |
| `crypto/pass/PassDecryptCoordinator.kt` | imports the Android KeyRepository | Desktop twin `src/…/android/crypto/pass/DesktopPassDecrypt.kt` (declares `PassRoute` + `object PassDecryptCoordinator` over `DesktopKeyRepository`) |
| `crypto/card/CardPinCache.kt` | `Context` + `PGPonyApp` SharedPreferences | Desktop twin `src/…/card/DesktopCardPinCache.kt` (declares `object CardPinCache`, java.util.prefs). Upstream seam candidate: KeyValueSettings interface |
| `data/ArmorCommentSettings.kt` | DataStore + Context | Shim `src/…/data/ArmorCommentShim.kt`; superseded by the D2b+ Settings port |
| `data/SecureKeyStore.kt` | Android Keystore | Desktop counterpart `src/…/desktop/KeyMaterialStore.kt` (armored files, 0600, D0-3 posture) |
| `data/ssh/SecureSshKeyVault.kt` | Built on `SecureKeyStore` (4.8.x SSH key store) | Desktop side comes with plan item 8.1.4, sealed like the key files (plan section 2) |
| `data/KeyDeduplicationService.kt` | Android platform imports | D2b — port with the normalized-dup scan |
| `data/SubkeyMigrationService.kt` | Android-only one-time migration | Never needed on desktop |
| `data/KeyRefreshService.kt` | Imports the Android KeyRepository | Desktop mirror `src/…/desktop/DesktopKeyRefresh.kt` (same five steps, same result vocabulary, directory-wide entry point) |
| `network/HttpClientFactory.kt` | Context-typed client cache | Desktop twin `src/…/network/DesktopHttpClientFactory.kt` (same object, signature-keyed cache, ktor Android engine + SOCKS) |
| `network/ProxyPrefs.kt` | SharedPreferences | Desktop twin `src/…/network/DesktopProxyPrefs.kt` (java.util.prefs; MODE_ORBOT = local Tor daemon; prefsOverride test hook) |
| `keyserver/KeyServerDirectory.kt` | Context + DataStore | Desktop twin `src/…/keyserver/DesktopKeyServerDirectory.kt` (declares `KeyServer` verbatim + the directory over java.util.prefs; no serversFlow — every caller uses readOnce) |
| `data/AppReset.kt` | 4.7.x Clear All Data: Context, WorkManager, the Android repository | Desktop counterpart `src/…/desktop/ClearAllData.kt` |
| `lock/AppLock.kt` | Android `Context` and `SystemClock` (the app-wide lock state and clock) | Desktop counterpart `src/…/desktop/DesktopAppLock.kt` (same core, clock from `/proc` or `sysctl`) |
| `lock/AppLockBiometricKey.kt` | Android Keystore biometric key | No desktop counterpart: the desktop lock is PIN only |
| `lock/AppWipe.kt` | Android process and task handling after a wipe | `DesktopAppLock.wipe` (ClearAllData) and `relaunchFresh` |
| `data/PgpSubkeyEntity.kt` | Not in `PGPDatabase.entities` — Android-side vestige | Follows upstream if it ever rejoins the schema |
| `data/RoomMigrations.kt`, `data/migrations/**` | `SupportSQLiteDatabase` is Android-only; fresh desktop DBs create at the current version (14) | Future desktop schema bumps join the chain KMP-style |
| `data/repository/**` | Android KeyRepository (SharedPreferences seam) | Desktop twin `src/…/desktop/DesktopKeyRepository.kt`; grows toward full parity D2b/D2c |

## Shims (desktop-side, packages com.pgpony.android.*)

| Shim | Stands in for | Superseded by |
|---|---|---|
| `src/…/android/data/ArmorCommentShim.kt` | `ArmorCommentHeader` / `ArmorCommentDefaults` (DataStore-coupled file excluded) | D2b+ armor-comment Settings port |
| `src/…/android/AndroidAppShim.kt` | `PGPonyApp.instance.getString` + `R.string.trust_level_*` reached inline from vendored `TrustLevel` | The upstream cleanup moving localized helpers off the enum (logged in PHASE_D2_NOTES.md). D11 deliberately left its eight strings in English: nothing under `src/` calls them — the UI maps `TrustLevel` to a key at the boundary in `trustName()` — so the shim exists only to make the vendored entity file compile (see PHASE_D11_NOTES.md) |
| `src/…/android/crypto/card/DesktopCardPinCache.kt` | The excluded Android CardPinCache (java.util.prefs; D7 added a `prefsOverride` test hook) | Upstream KeyValueSettings seam, or stays as the permanent twin |
| `src/main/kotlin/android/util/Log.kt` | `android.util.Log` (diagnostic Log.d/w/e in vendored network code; stdout when `-Dpgpony.debug=true`) | An upstream logger seam, if one ever lands |

## Desktop replacements for Android-only packages (not vendored, not excluded)

Some Android packages have no vendored copy at all — they're platform glue with a
desktop-native equivalent under `src/…/desktop/`:

| Android package | Desktop replacement | Notes |
|---|---|---|
| `nfc/` (IsoDep transport + reader) | `desktop/PcscCardTransport.kt` (+ `DesktopCardReader`) | D7. Implements the vendored `CardTransport` seam over `javax.smartcardio` (PC/SC/USB). The rest of `crypto/card/` is vendored verbatim and runs unchanged. Needs the `java.smartcardio` JDK module (wired in build.gradle.kts). |
| `intent/IntentHandler` (Android Intent/Uri routing) | `desktop/DesktopFileRouter.kt` | D9. Same open-a-file decision tree and thresholds, over `java.nio.file.Path` + bytes instead of `Intent`/`ContentResolver`. |
| `notifications/KeyExpirationService` (AlarmManager) | `desktop/ExpirationNotifier.kt` (+ Compose `Tray` notifications in Gui) | D9. Same 30/7/1/0-day windows; scan-on-change instead of scheduled OS alarms. |

The declared end state (plan D0-1) is that this whole directory shrinks as portable pieces are
promoted into PGPonyCore-Kotlin and consumed as a versioned dependency by both apps.
