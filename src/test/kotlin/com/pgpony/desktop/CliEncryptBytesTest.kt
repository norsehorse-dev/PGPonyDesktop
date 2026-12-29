// CliEncryptBytesTest.kt
// 4.0.1 (4.0.0 plan 8.9, a user report): `pgpony encrypt` from standard input wrote a text literal
// (format `u`), and GnuPG drops every carriage return of one when it decrypts. The literal is
// binary now, with an empty name, and every octet comes back.

package com.pgpony.desktop

import com.pgpony.android.crypto.PGPCryptoService
import kotlinx.coroutines.runBlocking
import org.bouncycastle.openpgp.PGPCompressedData
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPPBEEncryptedData
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPBEDataDecryptorFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class CliEncryptBytesTest {

    private class Run(val code: Int, val out: ByteArray, val err: String)

    private fun cli(repo: DesktopKeyRepository, vararg args: String, stdin: ByteArray = ByteArray(0)): Run {
        val oldOut = System.out
        val oldErr = System.err
        val oldIn = System.`in`
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        Cli.repoOverride = repo
        System.setOut(PrintStream(out, true))
        System.setErr(PrintStream(err, true))
        System.setIn(ByteArrayInputStream(stdin))
        try {
            val code = Cli.run(arrayOf(*args))
            return Run(code, out.toByteArray(), err.toString(Charsets.UTF_8))
        } finally {
            System.setOut(oldOut)
            System.setErr(oldErr)
            System.setIn(oldIn)
            Cli.repoOverride = null
        }
    }

    @AfterTest fun reset() { Cli.repoOverride = null }

    private val vectors: List<ByteArray> = listOf(
        "a\r\nb\r\n".toByteArray(),
        "lone\rcr".toByteArray(),
        byteArrayOf(0x00, 0xFF.toByte(), 0x80.toByte(), 0x0D, 0x0A, 0x0D),
        "trailing spaces   \r\n\tand a tab\t\r\n".toByteArray(),
        "no final newline".toByteArray(),
        "caf\u00e9 \u00fcber \u65e5\u672c\r\n".toByteArray(Charsets.UTF_8)
    )

    @Test
    fun standardInputHasNoNameAndAFileKeepsIts() {
        assertEquals("", Cli.literalName(null))
        assertEquals("", Cli.literalName("-"))
        assertEquals("secret.txt", Cli.literalName("/tmp/some folder/secret.txt"))
    }

    /** The format octet and the content of the literal packet in a password-encrypted message. */
    private fun literalOf(message: ByteArray, passphrase: String): Pair<Int, ByteArray> {
        val list = BcPGPObjectFactory(message).nextObject() as PGPEncryptedDataList
        val pbe = list.encryptedDataObjects.asSequence().filterIsInstance<PGPPBEEncryptedData>().first()
        val clear = pbe.getDataStream(BcPBEDataDecryptorFactory(passphrase.toCharArray(), BcPGPDigestCalculatorProvider()))
        var obj = BcPGPObjectFactory(clear).nextObject()
        if (obj is PGPCompressedData) obj = BcPGPObjectFactory(obj.dataStream).nextObject()
        val literal = obj as PGPLiteralData
        return literal.format to literal.inputStream.readBytes()
    }

    @Test
    fun theLiteralFromStandardInputIsBinaryAndKeepsEveryOctet() {
        val crypto = PGPCryptoService.shared
        for (data in vectors) {
            val message = crypto.encryptSymmetric(
                data, "correct horse", filename = Cli.literalName(null), armor = false, useAead = false, useArgon2 = false
            )
            val (format, content) = literalOf(message, "correct horse")
            assertEquals(PGPLiteralData.BINARY.code, format, "a text literal lets the reader convert line endings")
            assertContentEquals(data, content)
        }
    }

    @Test
    fun encryptFromStandardInputThenDecryptGivesTheSameOctets() = runBlocking {
        val env = B1Fixtures.env()
        val me = B1Fixtures.key(env.repo, "Me")
        for ((i, data) in vectors.withIndex()) {
            val sealed = cli(env.repo, "encrypt", "-r", me.fingerprint, stdin = data)
            assertEquals(ExitCode.OK, sealed.code, sealed.err)
            val file = env.dir.resolve("m$i.gpg")
            Files.write(file, sealed.out)
            val opened = cli(env.repo, "decrypt", file.toString())
            assertEquals(ExitCode.OK, opened.code, opened.err)
            assertContentEquals(data, opened.out, "vector $i")
        }
        env.close()
    }

    @Test
    fun encryptFromAFileThenDecryptGivesTheSameOctets() = runBlocking {
        val env = B1Fixtures.env()
        val me = B1Fixtures.key(env.repo, "Me")
        for ((i, data) in vectors.withIndex()) {
            val plain = env.dir.resolve("p$i.bin")
            Files.write(plain, data)
            val sealed = cli(env.repo, "encrypt", "-r", me.fingerprint, "--input", plain.toString())
            assertEquals(ExitCode.OK, sealed.code, sealed.err)
            val file = env.dir.resolve("f$i.gpg")
            Files.write(file, sealed.out)
            val opened = cli(env.repo, "decrypt", file.toString())
            assertEquals(ExitCode.OK, opened.code, opened.err)
            assertContentEquals(data, opened.out, "vector $i")
        }
        env.close()
    }
}
