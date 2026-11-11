// BuildCommit.kt
// PGPony Desktop 4.0.0 (Android 4.8.0 item 4v, #114): the build's git commit as shown to people.
//
// build.gradle.kts writes HEAD's full hash into the resource /pgpony/build-commit, or an empty
// file when the build had no git. About shows the first seven characters next to the version,
// and the copied bug-report line carries the same, so a report says which build it came from.
// The rule is the same as PGPony Android's BuildCommit.

package com.pgpony.desktop

object BuildCommit {

    /** Characters shown: enough to tell two builds of one version apart. */
    const val SHORT_LENGTH = 7

    private const val RESOURCE = "/pgpony/build-commit"

    private val FULL = Regex("[0-9a-f]{40}|[0-9a-f]{64}")

    /** The short hash of [full], or an empty string when [full] is not a commit hash. */
    fun short(full: String): String = if (FULL.matches(full)) full.take(SHORT_LENGTH) else ""

    /** "4.0.0 (1a2b3c4)", or [versionName] alone when there is no commit. */
    fun versionLabel(versionName: String, full: String): String =
        short(full).let { if (it.isEmpty()) versionName else "$versionName ($it)" }

    /** What the build wrote: HEAD's full hash, or an empty string. */
    val full: String by lazy {
        runCatching {
            BuildCommit::class.java.getResourceAsStream(RESOURCE)?.use { String(it.readBytes(), Charsets.UTF_8).trim() }
        }.getOrNull() ?: ""
    }

    /** This build's version as About shows it. */
    val label: String get() = versionLabel(AppVersion.VERSION, full)
}
