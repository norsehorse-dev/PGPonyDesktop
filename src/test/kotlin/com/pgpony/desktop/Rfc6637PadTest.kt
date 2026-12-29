// Rfc6637PadTest.kt
// 4.0.1 (#16): a hardware key could not open a Curve25519 message whose sender padded the session
// key to 40 octets, which RFC 6637 section 8 allows and go-crypto always does. The unpadding
// accepted 1 to 8 pad octets only. This covers the recorded exception in the vendored
// Rfc6637.stripPad until PGPony Android carries the same change.

package com.pgpony.desktop

import com.pgpony.android.crypto.card.Rfc6637
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Rfc6637PadTest {

    /** symAlgoID, key and checksum for a key of [keyLen] octets, then [pad] octets each equal to [pad]. */
    private fun padded(symAlgo: Int, keyLen: Int, pad: Int): Pair<ByteArray, ByteArray> {
        val key = ByteArray(keyLen) { (it * 7 + 3).toByte() }
        var sum = 0
        for (b in key) sum = (sum + (b.toInt() and 0xFF)) and 0xFFFF
        val block = byteArrayOf(symAlgo.toByte()) + key + byteArrayOf((sum shr 8).toByte(), sum.toByte())
        return block to (block + ByteArray(pad) { pad.toByte() })
    }

    @Test
    fun paddingToFortyOctetsIsAccepted() {
        // AES-128, AES-192 and AES-256 session keys padded to 40 octets: 21, 13 and 5 pad octets.
        for ((symAlgo, keyLen, pad) in listOf(Triple(7, 16, 21), Triple(8, 24, 13), Triple(9, 32, 5))) {
            val (block, whole) = padded(symAlgo, keyLen, pad)
            assertEquals(40, whole.size)
            val stripped = Rfc6637.stripPad(whole)
            assertContentEquals(block, stripped)
            val session = Rfc6637.parseSessionKey(stripped)
            assertEquals(symAlgo, session.symAlgoId)
            assertEquals(keyLen, session.key.size)
        }
    }

    @Test
    fun theShortPadsGnuPgWritesStillWork() {
        // GnuPG pads to the next multiple of 8: 5, 5 and 5 octets here, and a full block of 8.
        for ((symAlgo, keyLen, pad) in listOf(Triple(7, 16, 5), Triple(8, 24, 5), Triple(9, 32, 5), Triple(7, 16, 8), Triple(9, 32, 1))) {
            val (block, whole) = padded(symAlgo, keyLen, pad)
            assertContentEquals(block, Rfc6637.stripPad(whole))
        }
    }

    @Test
    fun aPadOctetThatDiffersIsRefused() {
        val (_, whole) = padded(7, 16, 21)
        whole[whole.size - 10] = 20
        assertFailsWith<IllegalArgumentException> { Rfc6637.stripPad(whole) }
    }

    @Test
    fun aPadLongerThanTheDataOrOfZeroIsRefused() {
        assertFailsWith<IllegalArgumentException> { Rfc6637.stripPad(byteArrayOf(1, 2, 3, 9)) }
        assertFailsWith<IllegalArgumentException> { Rfc6637.stripPad(byteArrayOf(1, 2, 3, 0)) }
        assertFailsWith<IllegalArgumentException> { Rfc6637.stripPad(ByteArray(0)) }
    }

    @Test
    fun aBlockThatIsAllPadFailsAtTheSessionKeyNotBefore() {
        val allPad = ByteArray(8) { 8 }
        assertEquals(0, Rfc6637.stripPad(allPad).size)
        assertFailsWith<IllegalArgumentException> { Rfc6637.parseSessionKey(Rfc6637.stripPad(allPad)) }
    }
}
