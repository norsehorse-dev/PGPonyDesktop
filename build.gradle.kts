import org.gradle.api.provider.ListProperty
import org.jetbrains.compose.desktop.application.dsl.TargetFormat

// Plugin set + versions: the RelayPonyDesktop-proven combination (Kotlin 2.2.10 · Compose
// Multiplatform 1.11.1 · Gradle wrapper 9.4.1) plus, from D2a, KSP pinned to this exact Kotlin
// (2.2.10-2.0.2) for Room. Room 2.8.4 + sqlite-bundled 2.6.2 are the same-day androidx release
// train (2025-11-19), i.e. the pairing Google shipped together.
plugins {
    kotlin("jvm") version "2.2.10"
    kotlin("plugin.serialization") version "2.2.10"
    kotlin("plugin.compose") version "2.2.10"          // Compose compiler (matches Kotlin)
    id("org.jetbrains.compose") version "1.11.1"       // Compose Multiplatform + native packaging
    id("com.google.devtools.ksp") version "2.2.10-2.0.2"  // Room codegen (D2a)
}

kotlin {
    jvmToolchain(17)
    // D7 — javax.smartcardio lives in the JDK module `java.smartcardio`, which is NOT part of
    // the `java.se` aggregator, so it isn't in the compiler's default root-module set. Add it
    // so the PC/SC transport compiles. (Runtime needs the JVM `--add-modules` too — set on the
    // application and Test tasks below; the packaged jlink image gets it via modules(...).)
    compilerOptions {
        freeCompilerArgs.add("-Xadd-modules=java.smartcardio")
    }
}

// --- macOS signing + notarization, opt-in via environment (nothing secret is committed) ---
// Same contract as RelayPonyDesktop: set MACOS_SIGN_IDENTITY plus the three NOTARIZATION_* vars,
// then `./gradlew notarizeDmg -Pcompose.desktop.mac.notarization.teamID=$NOTARIZATION_TEAM_ID`
// builds a signed, stapled dmg. With them unset, `packageDmg` builds an unsigned dmg.
val macSignIdentity: String? = System.getenv("MACOS_SIGN_IDENTITY")
val notaryAppleId = providers.environmentVariable("NOTARIZATION_APPLE_ID")
val notaryPassword = providers.environmentVariable("NOTARIZATION_PASSWORD")

// PGPony Desktop is not a rewrite: it compiles the exact OpenPGP engine and (from D2a) the exact
// Room schema the Android app ships. Sources are vendored VERBATIM under vendor/ (sync:
// tools/sync-vendor.sh). Only com.pgpony.desktop under src/ is desktop-specific, plus the shims
// inventoried in vendor/README.md. Every exclude below is an Android-coupled file with a desktop
// twin/shim or a deferred phase; excludes apply SET-WIDE (all srcDirs), so desktop twins must
// never share an excluded file's name (D1 Fix1).
sourceSets {
    main {
        kotlin {
            srcDir("vendor/app-crypto")
            srcDir("vendor/app-data")                       // D2a — entities, DAOs, PGPDatabase
            srcDir("vendor/app-backup")                     // D6 — Crockford + strict-ustar codecs
            srcDir("vendor/app-network")                    // D4 — keyserver/WKD/VKS stack
            srcDir("vendor/app-pair")                       // 3.0.0 F1: pairing protocol (docs/PAIRING_PROTOCOL.md upstream)
            srcDir("vendor/app-lock")                       // 3.1.0: app lock core (PIN hashing, duress, attempt count)
            exclude("**/lock/AppLock.kt")                   // Android Context and SystemClock; desktop: DesktopAppLock.kt
            exclude("**/lock/AppLockBiometricKey.kt")       // Android Keystore biometric key; no desktop counterpart
            exclude("**/lock/AppWipe.kt")                   // Android process and task handling; desktop: DesktopAppLock.wipe
            exclude("**/backup/BackupService.kt")           // app-coupled (KeyRepository, org.json,
                                                            //   Android settings) — desktop twin:
                                                            //   DesktopBackupService
            exclude("**/network/HttpClientFactory.kt")      // Context-typed — twin: DesktopHttpClientFactory.kt
            exclude("**/network/ProxyPrefs.kt")             // SharedPreferences — twin: DesktopProxyPrefs.kt
            exclude("**/network/OfflineMode.kt")     // 4.4.0 offline flag; SharedPreferences+Context, desktop twin deferred to parity P4
            exclude("**/keyserver/KeyServerDirectory.kt")   // Context+DataStore — twin: DesktopKeyServerDirectory.kt
            // D8 — the pass (password-store) layer. PassModels.kt, PassEntryParser.kt and
            // PassTotp.kt (RFC 6238, added upstream in D8) are pure Kotlin/JDK, so they compile
            // VERBATIM: the entry format, the parser's tolerances and the TOTP generator are
            // identical on both apps by construction, not by copy.
            exclude("**/crypto/pass/PassStorePrefs.kt")     // SharedPreferences — twin: DesktopPassStorePrefs.kt
            // crypto/FallbackPrefs.kt, data/KeyPublicationStore.kt, data/RemovedUserIdStore.kt and
            // network/WkdLookup.kt compile VERBATIM since 3.0.0: they reach storage through the
            // vendored settings seam (data/settings/KeyValueSettings.kt), which DesktopPrefsSettings
            // implements over java.util.prefs.
            exclude("**/crypto/pass/PassStoreService.kt")   // SAF/DocumentFile — desktop: DesktopPassStore.kt (java.nio)
            exclude("**/crypto/pass/PassDecryptCoordinator.kt") // imports KeyRepository — twin: DesktopPassDecrypt.kt
            exclude("**/card/CardPinCache.kt")              // desktop twin: DesktopCardPinCache.kt
            exclude("**/data/ArmorCommentSettings.kt")      // DataStore+Context — shim: ArmorCommentShim.kt
            exclude("**/data/SecureKeyStore.kt")            // Android Keystore — desktop: KeyMaterialStore
            exclude("**/data/ssh/SecureSshKeyVault.kt")     // 4.0.0 sync: built on SecureKeyStore; desktop side comes with 8.1.4
            exclude("**/data/KeyDeduplicationService.kt")   // D2b — normalized-dup scan port
            exclude("**/data/SubkeyMigrationService.kt")    // Android-only one-time migration
            exclude("**/data/KeyRefreshService.kt")         // D4 — depends on network layer
            exclude("**/data/PgpSubkeyEntity.kt")           // not in PGPDatabase.entities — vestige
            exclude("**/data/AppReset.kt")                  // 4.7.x Clear All Data (Context, WorkManager); desktop: ClearAllData.kt
            exclude("**/data/RoomMigrations.kt")            // SupportSQLiteDatabase (Android-only API);
            exclude("**/data/migrations/**")                //   fresh desktop DBs create at v7, no chain
            exclude("**/data/repository/**")                // desktop twin: DesktopKeyRepository
        }
    }
    test {
        kotlin {
            // D5 — the Android crypto unit suite runs VERBATIM on desktop (41 files: packet
            // handling, v4/v6, PQC composite incl. the gated gpg/sq/iOS interop harnesses,
            // card protocol, MIME, util, RFC 9580 vectors) plus its fixtures below.
            srcDir("vendor/app-crypto-tests")
        }
        resources.srcDir("vendor/app-test-resources")
    }
}

dependencies {
    implementation(compose.desktop.currentOs)                          // Compose runtime + Skiko for this OS
    implementation(compose.material3)
    implementation(compose.materialIconsExtended)
    // Bouncy Castle. Through 3.1.0 this was pinned to the Android app's exact version (1.85, see
    // PGPonyAndroid app/build.gradle.kts for that rationale).
    // 3.1.1: 1.87, ahead of Android, for the OpenPGP fixes in 1.86 (CVE-2026-71886, CVE-2026-71887,
    // CVE-2026-85515) and 1.87 (CVE-2026-103607, CVE-2026-103608). PGPony's own verify and merge
    // code does not call the affected classes; see PLANNING_DESKTOP_3_1_1.md.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpg-jdk18on:1.87")
    // ── Room KMP (JVM target) — D2a ─────────────────────────────────────
    // Same schema file as Android (vendored PGPKeyEntity.kt: entities, DAOs, PGPDatabase v7);
    // bundled SQLite driver so users install nothing.
    implementation("androidx.room:room-runtime:2.8.4")
    ksp("androidx.room:room-compiler:2.8.4")
    implementation("androidx.sqlite:sqlite-bundled:2.6.2")
    // Legacy D1 keyring.json read (one-shot migration into Room) + future settings JSON.
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    // ── D4: keyserver/WKD stack — SAME ktor version as the Android app. The "Android" engine
    // is a plain-JVM artifact (HttpURLConnection-based), so the vendored network code runs
    // unchanged, SOCKS proxy support included.
    implementation("io.ktor:ktor-client-android:2.3.12")
    implementation("io.ktor:ktor-client-content-negotiation:2.3.12")
    implementation("io.ktor:ktor-serialization-kotlinx-json:2.3.12")
    // org.json — bundled on Android, a dependency here (vendored VKS/directory code uses it).
    implementation("org.json:json:20240303")
    // ── D9: QR — ZXing. `core` encodes/decodes; `javase` bridges BufferedImage (render to PNG,
    // read a QR out of an image file). Android uses ZXing too, so the QR wire format matches.
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.google.zxing:javase:3.5.3")
    // ── 4.0.0 (plan section 1): keys in the computer's own chip. JNA calls the OS libraries that
    // reach it (ncrypt.dll on Windows; libtss2 and Security.framework follow). The jar carries
    // its native stub for every platform PGPony ships, Windows on ARM included.
    implementation("net.java.dev.jna:jna:5.17.0")

    testImplementation(kotlin("test-junit"))
    testImplementation("junit:junit:4.13.2")

    // Verification metadata only (RELEASING.md, "Dependency verification"). -PallPlatforms puts
    // every desktop platform's Compose runtime on the classpath, so one run of
    // --write-verification-metadata on the Mac also lists what the Linux, Windows and Intel Mac
    // builds download. Never set for a build that ships.
    if (providers.gradleProperty("allPlatforms").isPresent) {
        implementation(compose.desktop.macos_arm64)
        implementation(compose.desktop.macos_x64)
        implementation(compose.desktop.linux_x64)
        implementation(compose.desktop.linux_arm64)
        implementation(compose.desktop.windows_x64)
    }
}

// Downloads every runtime dependency without building anything. With -PallPlatforms and
// --write-verification-metadata it is how the other platforms' natives get into the metadata.
tasks.register("resolveRuntimeClasspath") {
    val classpath: FileCollection = configurations.runtimeClasspath.get()
    inputs.files(classpath)
    doLast { println("${classpath.files.size} runtime files resolved") }
}

// 4.0.0 (Android 4.8.0 item 4v, #114): the commit the build was made from, shown on About next to
// the version. HEAD's full hash goes into the resource /pgpony/build-commit, read by BuildCommit.kt.
// No dirty marker, so two clean checkouts of a tag write the same file. Without git (a source
// archive, a sandbox with no git binary) the file is empty and About shows the version alone.
val gitCommit: String = runCatching {
    providers.exec {
        commandLine("git", "-c", "safe.directory=*", "rev-parse", "--verify", "HEAD")
        workingDir(rootDir)
        isIgnoreExitValue = true
    }.standardOutput.asText.get().trim()
}.getOrDefault("").takeIf { Regex("[0-9a-f]{40}|[0-9a-f]{64}").matches(it) } ?: ""

val writeBuildCommit = tasks.register("writeBuildCommit") {
    val commit = gitCommit
    val out = layout.buildDirectory.file("generated/buildinfo/build-commit")
    inputs.property("commit", commit)
    outputs.file(out)
    doLast {
        out.get().asFile.apply { parentFile.mkdirs() }.writeText(commit)
    }
}

// D11 — the two string layers. BOTH trees contain a `values/strings.xml`, so they cannot be
// plain `resources.srcDir`s: the second would silently overwrite the first on the classpath.
// They are copied under distinct prefixes instead, matching I18n.ANDROID_LAYER /
// I18n.DESKTOP_LAYER in Strings.kt:
//   vendor/app-strings/values-de/strings.xml  ->  /i18n/android/values-de/strings.xml
//   i18n/values-de/strings.xml                ->  /i18n/desktop/values-de/strings.xml
// vendor/app-strings/ is VERBATIM Android (never hand-edited; tools/sync-strings.sh refreshes
// it). i18n/ holds only keys the desktop app has and Android doesn't.
tasks.named<Copy>("processResources") {
    from("vendor/app-strings") { into("i18n/android") }
    from("i18n") { into("i18n/desktop") }
    from(writeBuildCommit) { into("pgpony") }
}

// --- D13 — OS-level file associations (deferred from D9) ---------------------------------------
// jpackage registers these so a double-clicked file opens PGPony: macOS writes CFBundleDocumentTypes
// into the .app's Info.plist, the .msi writes Windows registry entries, and the .deb writes MimeType=
// into the .desktop file. The runtime half already shipped in D9 batch 1 — DesktopFileRouter
// classifies the bytes and java.awt.Desktop.setOpenFileHandler receives the Finder open. This is the
// half that tells the OS we own the extension in the first place, without which that handler never
// fires (D9 notes, "Deferred to D12").
//
// Declared per-platform rather than through the set-wide overloads on purpose. Compose's
// FileAssociation data class holds exactly ONE iconFile, so the set-wide forms taking two or three
// Files must be per-OS icons in an order the API does not document. Per-platform is unambiguous.
//
// No icon is passed, and the generated bundle shows that costs nothing: jpackage gives every
// association CFBundleTypeIconFile = PGPony.icns, the app icon, on its own. Passing one explicitly
// is in fact a build FAILURE — Compose copies an association's icon into Contents/Resources/ under
// the SOURCE file's name, and Resources already holds the app icon renamed to PGPony.icns, so
// packaging/pgpony.icns collides with it on a case-insensitive volume and createDistributable dies
// with FileAlreadyExistsException. Distinct per-type document icons would need a separately-named
// file per type per OS; that is a 1.x nicety, not a 1.0 requirement.
//
// .sig is deliberately NOT registered. Every extension below is unambiguously OpenPGP; .sig is also
// claimed by plenty of unrelated signing tools, so taking it system-wide is a product decision, not
// a technical one. DesktopFileRouter still routes a .sig passed as a CLI argument to Verify.
val pgponyDocTypes = listOf(
    Triple("application/x-pgpony-backup", "pgpony", "PGPony Backup"),
    Triple("application/pgp-encrypted", "asc", "OpenPGP Armored File"),
    Triple("application/pgp-encrypted", "gpg", "OpenPGP Encrypted File"),
    Triple("application/pgp-encrypted", "pgp", "OpenPGP Encrypted File")
)

// One binary, two faces (RelayPony pattern): no args opens the GUI, args run the CLI.
// D1 ships `selftest` and `version`; the real verb set lands in D10.
// Native installers: `./gradlew packageDmg` / `notarizeDmg` (macOS), `packageDeb` (Linux),
// `packageMsi` (Windows, WiX 3.x required). jpackage builds only for the OS it runs on.
compose.desktop {
    application {
        mainClass = "com.pgpony.desktop.MainKt"
        // D7 — resolve java.smartcardio at runtime for `./gradlew run` and the packaged
        // launchers (the full dev JDK doesn't put it in the root set; jlink includes it via
        // nativeDistributions.modules("java.smartcardio")).
        jvmArgs += listOf("--add-modules=java.smartcardio")
        // 3.0.0 (SOP interop run): keep the JVM's own messages off stdout. HotSpot's unified
        // logging prints warnings to stdout by default, so a warning at startup (a busy or
        // unwritable /tmp/hsperfdata_<user> is the one the interop suite hit, on a third of its
        // calls) lands in the middle of armored output from the CLI, pgpony-sop and the git shim.
        // No perf-data file at all (it also named every running PGPony process in /tmp), and
        // warnings and errors go to stderr instead.
        jvmArgs += listOf("-XX:-UsePerfData", "-Xlog:disable", "-Xlog:all=warning:stderr")
        // 3.0.0 (5d-3): heap up to half the machine's memory (the JVM default is a quarter), so a
        // message or key whose Argon2 cost is up to 2 GiB can be opened on a machine that has
        // the memory. The heap only grows when something needs it.
        jvmArgs += listOf("-XX:MaxRAMPercentage=50")
        nativeDistributions {
            targetFormats(TargetFormat.Dmg, TargetFormat.Deb, TargetFormat.Msi)
            packageName = "PGPony"
            packageVersion = "3.1.1"
            description = "OpenPGP on the desktop: encrypt, decrypt, sign, verify, manage keys"
            vendor = "NorseHorse"
            copyright = "Copyright 2026 NorseHorse"
            // D7 opens smart cards over PC/SC via javax.smartcardio. The JDK module that
            // exports that package is java.smartcardio (NOT jdk.smartcardio — that name doesn't
            // exist; the D1 placeholder was wrong and would have silently dropped card support
            // from the jlink image at D12). `./gradlew run` works on the full dev JDK either
            // way; only the packaged runtime needs this right.
            modules("java.smartcardio")
            macOS {
                bundleID = "app.pgpony.desktop"
                // Both read out of the D13 build's own Info.plist rather than assumed: jpackage
                // otherwise writes the literal string "Unknown" for LSApplicationCategoryType, and
                // defaults LSMinimumSystemVersion to 10.13, which nothing here was ever tested on.
                // 11.0 is the floor for the Apple silicon dmg (no Apple silicon Mac ran anything
                // older) and is kept for the Intel dmg too (packaging/macos/build-intel-dmg.sh),
                // since an Intel build on an older macOS has never been tried.
                appCategory = "public.app-category.utilities"
                minimumSystemVersion = "11.0"
                // D12 — the three installer icons, all regenerated from the single 1024px iOS
                // master by tools/make-icons.py (which also writes the in-app PNGs). jpackage
                // wants a different container per platform, hence three files rather than one.
                iconFile.set(project.file("packaging/pgpony.icns"))
                pgponyDocTypes.forEach { (mime, ext, desc) -> fileAssociation(mime, ext, desc) }
                if (!macSignIdentity.isNullOrBlank()) {
                    signing {
                        sign.set(true)
                        identity.set(macSignIdentity)
                    }
                    notarization {
                        appleID.set(notaryAppleId)
                        password.set(notaryPassword)
                    }
                }
            }
            linux {
                packageName = "pgpony"                                 // lowercase for the .deb package id
                // 4.0.0 (plan section 3): without this the .deb says "Maintainer: NorseHorse <Unknown>",
                // which is what `apt show pgpony` prints. jpackage puts the vendor name in front.
                debMaintainer = "NorseHorse@norsehor.se"
                iconFile.set(project.file("packaging/pgpony.png"))
                pgponyDocTypes.forEach { (mime, ext, desc) -> fileAssociation(mime, ext, desc) }
            }
            windows {
                iconFile.set(project.file("packaging/pgpony.ico"))
                pgponyDocTypes.forEach { (mime, ext, desc) -> fileAssociation(mime, ext, desc) }
                menu = true
                menuGroup = "PGPony"
                shortcut = true
                dirChooser = true
                // Fixed identity so each new .msi upgrades the previous install in place.
                upgradeUuid = "31cd9332-799e-4963-bc22-1ebb1e9517bc"
            }
        }
    }
}

// D13 — the .deb's runtime dependencies. javax.smartcardio dlopens libpcsclite, and D7's card
// support is dead without the pcscd daemon, but Compose's linux {} block exposes no dependency
// field at all (checked against the plugin itself: debMaintainer and debPackageVersion are the
// whole deb surface). jpackage does expose one, --linux-package-deps, reached through the jpackage
// task's freeArgs.
//
// Addressed by task NAME, and through Gradle's dynamic-property API rather than by importing
// AbstractJPackageTask: that type lives in the plugin's internal package, and a build file in a
// public repo should not depend on it staying accessible. If freeArgs ever disappears this
// degrades to a no-op rather than failing the build — so `dpkg-deb -f` on the artifact is the
// check that matters, not the absence of an error here.
tasks.matching { it.name == "packageDeb" }.configureEach {
    val free = runCatching { property("freeArgs") }.getOrNull()
    if (free is ListProperty<*>) {
        @Suppress("UNCHECKED_CAST")
        // NO SPACE after the comma. jpackage is invoked as `jpackage @argfile`, and a Java
        // argfile splits on whitespace unless the value is quoted — so "pcscd, libpcsclite1"
        // arrives as three tokens and jpackage rejects `libpcsclite1` as an unknown option,
        // failing packageDeb outright. Debian's Depends field accepts a comma with no space.
        (free as ListProperty<String>).addAll("--linux-package-deps", "pcscd,libpcsclite1")
    }
}

// 1.0.1 — the Windows CLI had no console. jpackage builds a GUI-subsystem executable, and a
// GUI-subsystem process on Windows has no stdout, so every `pgpony <verb>` ran and silently
// discarded its output: a documented 1.0 feature that did nothing on one of three platforms.
// Nothing caught it because the release checklist never exercised the CLI on any OS.
//
// Compose's windows { console = true } is the WRONG fix — it makes the GUI app console-subsystem
// too, so a black window flashes up behind it. jpackage's --add-launcher builds a SECOND
// executable from its own properties file, so pgpony.exe gets win-console=true while PGPony.exe
// stays windowless. Scoped to packageMsi: win-console means nothing elsewhere, and an extra
// launcher on macOS and Linux is clutter (both already have a console).
tasks.matching { it.name == "packageMsi" }.configureEach {
    val free = runCatching { property("freeArgs") }.getOrNull()
    if (free is ListProperty<*>) {
        @Suppress("UNCHECKED_CAST")
        // The launcher is named pgpony-cli, NOT pgpony, and that is not cosmetic. Windows
        // filesystems are case-insensitive, so an added launcher called `pgpony` resolves to the
        // same file as the main GUI launcher `PGPony.exe`, and jpackage dies with
        // FileAlreadyExistsException on ...\win-msi.image\PGPony\pgpony.exe.
        //
        // This is the SECOND time case-insensitivity has broken packaging in this phase: the first
        // was packaging/pgpony.icns colliding with Resources/PGPony.icns on macOS. Any packaging
        // artifact whose name differs from "PGPony" only by case will collide.
        //
        // Forward slashes are belt-and-braces, not the fix — a Java argfile treats backslash as an
        // escape character, so a raw D:\a\... path is a hazard in principle. It was NOT the cause
        // of the failure above: jpackage located the properties file and got as far as writing the
        // launcher. Normalizing costs nothing, so it stays.
        (free as ListProperty<String>).addAll(
            "--add-launcher",
            "pgpony-cli=" + project.file("packaging/pgpony-cli.properties").absolutePath.replace('\\', '/')
        )
    }
}

// Keep the CLI's interactive stdin on `./gradlew run` (defensive: no-op if run isn't a JavaExec).
tasks.matching { it.name == "run" }.configureEach {
    (this as? JavaExec)?.standardInput = System.`in`
}

// Forward selected -D properties to the forked unit-test JVM (the PGPonyAndroid pattern —
// Gradle does not propagate command-line system properties to test JVMs). Gated harnesses:
//   -DrunInterop=true    enables the gpg/sq/iOS interop tests (vendored + GpgInteropTest)
//   -DiosSecPass=…       passphrase for the protected iOS composite secret fixture
//   -Dpgpony.gpg=…       explicit gpg binary path for the desktop gpg harness
//   -DrunNetwork=true    enables the live keyserver/WKD tests (D4) — real network traffic
//   -DrunTpm=true        enables the tests that make and delete keys in this computer's TPM (4.0.0)
//   -DrunKeychain=true   enables the test that makes and deletes an item in the macOS login keychain (4.0.0)
//   -DrunSecretService=true  enables the test that makes and deletes an item in the Linux keyring (4.0.0)
tasks.withType<Test>().configureEach {
    // D7 — the DesktopCardTest and any card code path need java.smartcardio in the test JVM's
    // root module set (see the compilerOptions note above).
    jvmArgs("--add-modules=java.smartcardio")
    // 4.0.0: the tests never open a window, so AWT runs headless, as it already does on the Linux
    // CI runner (no display). On a Mac the first drawing call otherwise starts AppKit and registers
    // the test process as an application, and when that registration is refused the process aborts
    // (SIGABRT in _RegisterApplication, exit 134) and every test class after it is lost.
    systemProperty("java.awt.headless", "true")
    listOf("runInterop", "iosSecPass", "pgpony.gpg", "runNetwork", "runTpm", "runKeychain", "runSecretService").forEach { k ->
        System.getProperty(k)?.let { systemProperty(k, it) }
    }
}
