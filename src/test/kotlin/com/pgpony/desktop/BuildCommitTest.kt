// BuildCommitTest.kt
// PGPony Desktop 4.0.0 (Android 4.8.0 item 4v, #114): the commit hash shown on About.

package com.pgpony.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class BuildCommitTest {

    private val sha1 = "c1a43d0e5b6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"

    @Test
    fun aboutShowsTheFirstSevenCharactersOfTheCommit() {
        assertEquals("c1a43d0", BuildCommit.short(sha1))
        assertEquals("4.0.0 (c1a43d0)", BuildCommit.versionLabel("4.0.0", sha1))
        assertEquals("abcdef0", BuildCommit.short("abcdef0" + "1".repeat(57)))
    }

    @Test
    fun noGitOrStrayOutputShowsTheVersionAlone() {
        for (bad in listOf("", "c1a43d0", sha1.uppercase(), "$sha1-dirty", " $sha1", "fatal: not a git repository")) {
            assertEquals("", BuildCommit.short(bad))
            assertEquals("4.0.0", BuildCommit.versionLabel("4.0.0", bad))
        }
    }

    // The build wrote the resource: a full hash in a git checkout, empty without git. Either
    // way the label starts with the version and never carries anything but a short hash.
    @Test
    fun theBuildWroteTheCommitResource() {
        assertTrue(BuildCommit.full.isEmpty() || Regex("[0-9a-f]{40}|[0-9a-f]{64}").matches(BuildCommit.full), BuildCommit.full)
        assertTrue(
            Regex("""\d+\.\d+\.\d+( \([0-9a-f]{7}\))?""").matches(BuildCommit.label),
            BuildCommit.label
        )
        assertTrue(BuildCommit::class.java.getResource("/pgpony/build-commit") != null, "the resource is on the classpath")
    }
}
