// Main.kt
// PGPony Desktop — one binary, several faces (RelayPony pattern): a bare launch (or `gui`)
// opens the graphical app; a CLI verb runs the CLI; a FILE PATH argument (from a file
// association double-click, "Open With", or the shell) opens that file in the app, routed by
// type (D9 — DesktopFileRouter). The full CLI verb set is phase D10.

package com.pgpony.desktop

import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess

// D10 — the pgpony CLI verbs (Cli.run) plus the meta verbs handled here.
private val PGPONY_VERBS = setOf(
    "encrypt", "decrypt", "sign", "verify", "import", "export", "list-keys", "gen-key",
    // 1.0.1 — card-info. This set is the GATE: a verb Cli.run() dispatches but that is missing
    // here never reaches it, and falls through to the usage text below instead. Adding a verb
    // means editing BOTH places, which is exactly what was forgotten first time round.
    "card-info",
    // 3.0.0 (5b)
    "import-gnupg",
    // 4.0.0 (plan section 2)
    "unseal-key-files"
)
private val CLI_VERBS = setOf("selftest", "version", "--version", "gui", "open", "help", "--help", "-h") + PGPONY_VERBS

fun main(argv: Array<String>) {
    // 3.1.0 (plan 3e): portable mode (a PGPony-data folder beside the app, or --data-dir). First
    // of all, before the JDK's Preferences class loads: it reads the factory property once. The
    // --data-dir option is taken out of the arguments every face of the binary sees.
    val args = PortableMode.apply(argv)
    // 3.0.0 (5c): under Flatpak, the JVM defaults the sandbox needs (preferences beside the app's
    // data, the bundled pcsc-lite). First of all: the JDK reads them once, on first use.
    Flatpak.apply()
    // 3.0.1 (#6): on Linux, javax.smartcardio is pointed at the system's libpcsclite.so.1 (PcscLibrary.kt).
    PcscLibrary.apply()

    // 3.0.0 (5d-3): the JVM gets up to half the machine's memory (build.gradle.kts), so the
    // Argon2 guard may use most of the heap: a cost of up to 2 GiB then fits when the machine
    // has the memory. Android keeps its lower share.
    com.pgpony.android.crypto.SecurityLimits.kdfHeapFraction = 0.75

    // 3.0.0 (5a): the Stateless OpenPGP face, `pgpony-sop` or `pgpony sop`. First, before the
    // settings seam is installed: it never reads or writes the user's settings or keyring.
    if (invokedAs("pgpony-sop") || args.firstOrNull() == "sop") {
        I18n.pinEnglish()
        KeyUsePolicy.forced = false
        // 3.0.0 (5d-3): SOP refuses weak keys (RSA under 2048 bits, DSA, ElGamal) outright.
        com.pgpony.android.crypto.KeyPolicy.strict = true
        val sopArgs = if (args.firstOrNull() == "sop") args.drop(1) else args.toList()
        exitProcess(Sop.run(sopArgs, System.`in`, System.out, System.err))
    }

    // 3.0.0: the settings seam (vendored data/settings/KeyValueSettings.kt). First, before any
    // face of the binary can reach a vendored store.
    DesktopPrefsSettings.install()
    // 3.0.0 (plan section 7): the armor Comment setting, read fresh by every face of the binary.
    com.pgpony.android.data.ArmorCommentPrefs.load()
    // 3.0.0: automatic key refresh is off for a new install and keeps its old default (on) for an
    // install that already has a keyring. Decided once, before any face can create the key store.
    // The keys folder is the mark of a keyring: every earlier version created it when it opened
    // the keyring, and Clear All Data deletes it (the database file itself stays behind), so a
    // reset install starts with the switch off like a new one.
    if (args.firstOrNull() !in setOf("version", "--version", "help", "--help", "-h")) runCatching {
        DesktopNetworkPrefs.settleDefault(
            existingInstall = Files.isDirectory(Config.keysDir) || Files.exists(Config.legacyKeyringFile)
        )
    }

    val first = args.firstOrNull()

    // D15 (2.0.0 §1b) — the git signing shim. Reached as `pgpony-gpg` (git invokes gpg.program
    // by that name, seen here through the launcher basename) or the explicit `gpg-shim` verb.
    // It is a scriptable, machine-readable face like the CLI verbs, so it pins English and runs
    // in-process, never touching the single-instance guard or the GUI.
    if (invokedAsGpgShim() || first == "gpg-shim") {
        I18n.pinEnglish()
        val shimArgs = if (first == "gpg-shim") args.drop(1) else args.toList()
        exitProcess(GpgShim.run(shimArgs, System.`in`, System.out, System.err))
    }

    // CLI output is scriptable, so a CLI process is pinned to English before any of it runs.
    // The repository and the crypto/backup helpers are shared with the GUI and their messages
    // are localized (D11b) — without this pin, someone's `pgpony import | grep failed` would
    // start missing lines the day they switched the app to German. Nothing is persisted; only
    // this process is affected, and the GUI's stored preference is untouched.
    if (first == "selftest" || first in PGPONY_VERBS) I18n.pinEnglish()

    // CLI verbs run in-process and never touch the single-instance guard.
    when (first) {
        "selftest" -> exitProcess(SelfTest.run())
        "version", "--version" -> { println("PGPony Desktop ${AppVersion.VERSION}"); return }
        "help", "--help", "-h" -> { usage(); return }
        in PGPONY_VERBS -> {
            // 3.1.0 (plan section 2, Q3): a wipe cut short finishes first, and with a PGPony PIN
            // set the terminal asks for it before the verb runs.
            DesktopAppLock.resumeIfPendingStandalone()
            val console = System.console()
            val readPin: (() -> String?)? = console?.let { c -> { c.readPassword("PGPony PIN: ")?.let { String(it) } } }
            if (!DesktopAppLock.cliGate(readPin, System.err)) exitProcess(ExitCode.FAILED)
            exitProcess(Cli.run(args))
        }
    }

    // D14 (2.0.0 §2a) — `open` puts files in the GUI like a bare file argument does, but can
    // FORCE the operation instead of trusting classification: `pgpony open --op encrypt <file>…`.
    // The file-manager context menus and the clipboard sentinel are built on this spelling.
    // Not one of PGPONY_VERBS on purpose: it launches (or forwards to) the GUI, so it must not
    // pin English, and it routes through the single-instance guard like any other open.
    if (first == "open") {
        val request = try {
            parseOpenArgs(args.drop(1).toList())
        } catch (e: IllegalArgumentException) {
            System.err.println("pgpony: ${e.message}")
            System.err.println(OPEN_USAGE)
            exitProcess(ExitCode.USAGE)
        }
        FreetypePreload.reexecIfNeeded(argv)
        if (!SingleInstance.acquire(request)) return
        sweepSopScratch()
        cmdGui()
        return
    }

    // File-open arguments: any arg that isn't a known verb and resolves to an existing file.
    val fileArgs = if (first != null && first !in CLI_VERBS) {
        args.mapNotNull { runCatching { Path.of(it) }.getOrNull() }
            .filter { Files.exists(it) && Files.isRegularFile(it) }
    } else emptyList()

    // A non-verb, non-file first argument is a usage error.
    if (first != null && first !in CLI_VERBS && fileArgs.isEmpty()) {
        usage(); return
    }

    // GUI launch (bare, `gui`, or with file arguments). The single-instance guard forwards the
    // files to an already-running window when there is one; otherwise this becomes the primary.
    // 3.1.0 (#12): first, on Linux, a launch that skipped the launcher wrapper starts again with
    // the system libfreetype preloaded (FreetypePreload.kt), before it can take the guard.
    FreetypePreload.reexecIfNeeded(argv)
    if (!SingleInstance.acquire(OpenRequest(fileArgs))) {
        return // forwarded to the running instance — exit quietly
    }
    sweepSopScratch()
    cmdGui()
}

/**
 * 3.0.0: remove scratch folders that a `pgpony-sop` run left in the temporary directory when it
 * was killed before it could clean up. Only folders with PGPony's SOP name prefix, owned by this
 * account and not held by a running SOP process are removed (SopKeyring.sweepStale). Runs in the
 * background so the window does not wait for it.
 */
private fun sweepSopScratch() {
    Thread({ runCatching { SopKeyring.sweepStaleNow() } }, "pgpony-sop-sweep").apply {
        isDaemon = true
        start()
    }
}

/**
 * True when this process was launched as the git signing shim rather than `pgpony`. jpackage
 * sets `jpackage.app-path` to the launcher the user (here, git) actually invoked; its basename
 * distinguishes the `pgpony-gpg` launcher from `pgpony` within the one app image. Falls back to
 * `sun.java.command` for a `java -jar` / dev run. Never throws — an unknown launcher is `pgpony`.
 */
internal fun invokedAsGpgShim(): Boolean = invokedAs("pgpony-gpg")

/** True when this process was launched under the launcher name [name] (see above). */
internal fun invokedAs(name: String): Boolean {
    fun basename(p: String?): String =
        p?.substringAfterLast('/')?.substringAfterLast('\\')?.lowercase() ?: ""
    val appPath = basename(System.getProperty("jpackage.app-path"))
    if (appPath.isNotEmpty()) return appPath.removeSuffix(".exe") == name
    return basename(System.getProperty("sun.java.command")).removeSuffix(".exe") == name
}

private const val OPEN_USAGE =
    "usage: pgpony open [--op encrypt|decrypt|verify|import|restore] <file>..."

/**
 * The `open` grammar, apart from main() so it is testable without launching a window (CliTest).
 * Reuses the D10 [Options] parser, so `--op=encrypt`, `--op encrypt` and `--` all behave like
 * every other verb. Throws [IllegalArgumentException] with a printable message on a bad op
 * name, a missing file argument, or a path that is not an existing regular file — a
 * misconfigured context-menu verb must fail loudly on stderr, not open an empty window.
 */
internal fun parseOpenArgs(rest: List<String>): OpenRequest {
    val o = Options(rest)
    val op = o.value("--op")?.let {
        ForcedOp.fromCli(it) ?: throw IllegalArgumentException(
            "unknown --op '$it' (expected ${ForcedOp.entries.joinToString(" | ") { e -> e.cliName }})"
        )
    }
    val files = o.allPositionals().map { Path.of(it) }
    if (files.isEmpty()) throw IllegalArgumentException("open needs at least one file")
    files.firstOrNull { !Files.isRegularFile(it) }?.let {
        throw IllegalArgumentException("not a file: $it")
    }
    return OpenRequest(files.map { it.toAbsolutePath() }, op)
}

private fun usage() {
    println(
        """
        pgpony — OpenPGP on the desktop

        Usage: pgpony [command | file]

          gui         Open the graphical app (also opens when run with no command)
          <file>      Open a file in the app, routed by type (key → import, message → decrypt,
                      .pgpony → restore, detached signature → verify, anything else → encrypt)
          open        Open files in the app, optionally forcing the operation instead of
                      routing by type: pgpony open [--op encrypt|decrypt|verify|import|restore] <file>...
          selftest    Verify the vendored OpenPGP engine runs on this JVM (keygen + round-trip)
          version     Print the version
          gpg-shim    Speak git's gpg.program slice (sign + verify) against the keyring; also
                      reached as the `pgpony-gpg` launcher — set git's gpg.program to it

        CLI verbs (share the app's keyring): encrypt · decrypt · sign · verify · import ·
        export · list-keys · gen-key. Run `pgpony <verb>` with no options for its usage.

          card-info   Report the PC/SC readers this build can see, and why it cannot see any
        """.trimIndent()
    )
}
