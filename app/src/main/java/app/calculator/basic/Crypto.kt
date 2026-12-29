package app.calculator.basic

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.EllipticCurve
import java.security.spec.PKCS8EncodedKeySpec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Криптографія застосунку. Чистий JVM/Android crypto, без сторонніх бібліотек:
 * - коди входу/скидання: PBKDF2-HMAC-SHA256, сіль 16 байт;
 * - майстер-ключ (32 випадкові байти) шифрує базу TDLib і секретний ключ,
 *   сам майстер-ключ загорнутий ключем, виведеним із коду входу;
 * - наскрізне шифрування 0.3: ECDH P-256, ratchet-сесії (forward secrecy),
 *   повідомлення — ChaCha20-Poly1305; AES-256-GCM лишився для локального
 *   зберігання і читання старих форматів CALC1:*.
 *   X25519 на Android 12 недоступний, тому P-256.
 * Відкритий ключ передається стиснутою точкою EC (33 байти), щоб влазив у QR.
 */
object Crypto {
    private val rnd = SecureRandom()
    private const val PBKDF2_ITER = 100_000

    // Параметри кривої P-256 (secp256r1)
    private val P = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val A = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    private val B = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val GX = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
    private val GY = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
    private val N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    private fun ecParams(): ECParameterSpec {
        val curve = EllipticCurve(java.security.spec.ECFieldFp(P), A, B)
        return ECParameterSpec(curve, ECPoint(GX, GY), N, 1)
    }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rnd.nextBytes(it) }

    fun b64(data: ByteArray): String = Base64.getEncoder().withoutPadding().encodeToString(data)

    fun unb64(s: String): ByteArray? = try {
        Base64.getDecoder().decode(s.trim())
    } catch (e: Exception) {
        null
    }

    /** Виведення ключа/хешу з коду. */
    fun pbkdf2(code: String, salt: ByteArray, keyLenBits: Int = 256): ByteArray {
        val spec = PBEKeySpec(code.toCharArray(), salt, PBKDF2_ITER, keyLenBits)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    /** AES-256-GCM шифрування; результат = IV(12) || ciphertext+tag. */
    fun aesGcmEncrypt(key: ByteArray, plain: ByteArray): ByteArray {
        val iv = randomBytes(12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return iv + cipher.doFinal(plain)
    }

    fun aesGcmDecrypt(key: ByteArray, data: ByteArray): ByteArray? = try {
        if (data.size <= 12) null else {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, data.copyOfRange(0, 12))
            )
            cipher.doFinal(data.copyOfRange(12, data.size))
        }
    } catch (e: Exception) {
        null
    }

    fun generateIdentity(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"), rnd)
        return gen.generateKeyPair()
    }

    /** Стиснута точка EC: 0x02/0x03 || X(32). */
    fun compressPublicKey(key: PublicKey): ByteArray {
        val point = (key as ECPublicKey).w
        val x = point.affineX.toByteArray()
        val out = ByteArray(33)
        out[0] = if (point.affineY.testBit(0)) 0x03 else 0x02
        val src = if (x.size > 32) x.copyOfRange(x.size - 32, x.size) else x
        System.arraycopy(src, 0, out, 33 - src.size, src.size)
        return out
    }

    fun decompressPublicKey(data: ByteArray): PublicKey? = try {
        if (data.size != 33 || (data[0] != 0x02.toByte() && data[0] != 0x03.toByte())) null
        else {
            val x = BigInteger(1, data.copyOfRange(1, 33))
            if (x >= P) null else {
                // y^2 = x^3 + a*x + b (mod p); p % 4 == 3, тож корінь — степінь (p+1)/4
                val rhs = x.modPow(BigInteger.valueOf(3), P)
                    .add(A.multiply(x)).add(B).mod(P)
                var y = rhs.modPow(P.add(BigInteger.ONE).divide(BigInteger.valueOf(4)), P)
                val wantOdd = data[0] == 0x03.toByte()
                if (y.testBit(0) != wantOdd) y = P.subtract(y)
                // Перевірка, що точка справді на кривій
                if (y.multiply(y).mod(P) != rhs) null
                else KeyFactory.getInstance("EC")
                    .generatePublic(ECPublicKeySpec(ECPoint(x, y), ecParams()))
            }
        }
    } catch (e: Exception) {
        null
    }

    fun privateKeyFromPkcs8(data: ByteArray): PrivateKey? = try {
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(data))
    } catch (e: Exception) {
        null
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, len: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (salt.isEmpty()) ByteArray(32) else salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        val out = ByteArray(len)
        var t = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < len) {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val take = minOf(t.size, len - pos)
            System.arraycopy(t, 0, out, pos, take)
            pos += take
            counter++
        }
        return out
    }

    private fun sortedPair(a: ByteArray, b: ByteArray): Pair<ByteArray, ByteArray> {
        for (i in 0 until minOf(a.size, b.size)) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d < 0) return a to b
            if (d > 0) return b to a
        }
        return a to b
    }

    /** Спільний ключ розмови з ECDH; сіль HKDF прив'язана до обох відкритих ключів. */
    fun conversationKey(
        myPrivate: PrivateKey, myPublicCompressed: ByteArray, peerPublicCompressed: ByteArray
    ): ByteArray? = try {
        val peerKey = decompressPublicKey(peerPublicCompressed)
        if (peerKey == null) null else {
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(myPrivate)
            agreement.doPhase(peerKey, true)
            val secret = agreement.generateSecret()
            val (first, second) = sortedPair(myPublicCompressed, peerPublicCompressed)
            val salt = MessageDigest.getInstance("SHA-256").digest(first + second)
            hkdfSha256(secret, salt, "CALC1".toByteArray(Charsets.UTF_8), 32)
        }
    } catch (e: Exception) {
        null
    }

    /** Відбиток для звірки: 4 групи по 4 цифри з SHA-256 обох відкритих ключів. */
    fun fingerprint(myPublicCompressed: ByteArray, peerPublicCompressed: ByteArray): String {
        val (first, second) = sortedPair(myPublicCompressed, peerPublicCompressed)
        val hash = MessageDigest.getInstance("SHA-256").digest(first + second)
        return (0 until 4).joinToString(" ") { i ->
            val v = ((hash[i * 2].toInt() and 0xFF) shl 8 or (hash[i * 2 + 1].toInt() and 0xFF)) % 10000
            String.format("%04d", v)
        }
    }

    // ================= РУЧНИЙ КОД КЛЮЧА (0.2) =================

    /** Код відкритого ключа для передачі іншим каналом: K1-XXXX-XXXX-... */
    fun formatManualKeyCode(publicCompressed: ByteArray): String =
        "K1-" + b64(publicCompressed).chunked(4).joinToString("-")

    /**
     * Розбір ручного коду: приймає K1-... з дефісами/пробілами/переносами,
     * голий base64 і вставлений CALC1:KEY:... Повертає 33 байти точки або null.
     */
    fun parseManualKeyCode(raw: String): ByteArray? {
        var t = raw.trim()
        if (t.startsWith("CALC1:KEY:")) t = t.removePrefix("CALC1:KEY:")
        t = t.replace(Regex("[\\s\\-]"), "")
        if (t.startsWith("K1", ignoreCase = true)) t = t.substring(2)
        // base64url -> base64, якщо код прийшов з іншого каналу в такому вигляді
        t = t.replace('-', '+').replace('_', '/')
        val key = unb64(t) ?: return null
        if (key.size != 33) return null
        // Точка має реально лежати на кривій P-256.
        return if (decompressPublicKey(key) != null) key else null
    }

    // ================= ВЕЛИКИЙ ТЕКСТ: GZIP + ЧАСТИНИ (0.2) =================

    const val MAX_PLAIN_CHARS = 50_000
    private const val WIRE_LIMIT = 4000
    private const val PART_CHUNK = 3400

    fun gzip(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(data) }
        return out.toByteArray()
    }

    fun gunzip(data: ByteArray): ByteArray? = try {
        GZIPInputStream(ByteArrayInputStream(data)).use { it.readBytes() }
    } catch (e: Exception) {
        null
    }

    /**
     * Пакує текст у дротові повідомлення: gzip -> AES-GCM -> base64.
     * Влазить в одне — CALC1:MSG2:<base64>; ні — CALC1:PART:<id>:<i>:<n>:<шматок base64>.
     * Старий формат CALC1:MSG (без gzip) лишається тільки для читання.
     */
    fun packMessage(text: String, convKey: ByteArray): List<String> {
        val payload = aesGcmEncrypt(convKey, gzip(text.toByteArray(Charsets.UTF_8)))
        val b64 = b64(payload)
        val single = "CALC1:MSG2:" + b64
        if (single.length <= WIRE_LIMIT) return listOf(single)
        val chunks = b64.chunked(PART_CHUNK)
        val id = randomBytes(4).joinToString("") { "%02x".format(it) }
        return chunks.mapIndexed { i, chunk ->
            "CALC1:PART:$id:${i + 1}:${chunks.size}:$chunk"
        }
    }

    data class PartInfo(val id: String, val index: Int, val total: Int, val chunk: String)

    fun parsePart(wire: String): PartInfo? {
        val t = wire.trim()
        val prefix = when {
            t.startsWith("CALC1:PART:") -> "CALC1:PART:"
            t.startsWith("CALC2:PART:") -> "CALC2:PART:"
            else -> return null
        }
        val parts = t.removePrefix(prefix).split(":", limit = 4)
        if (parts.size != 4) return null
        val index = parts[1].toIntOrNull() ?: return null
        val total = parts[2].toIntOrNull() ?: return null
        if (parts[0].isEmpty() || total < 2 || total > 200 || index < 1 || index > total) return null
        if (parts[3].isEmpty()) return null
        return PartInfo(parts[0], index, total, parts[3])
    }

    /** Збирає частини одного повідомлення; null, якщо чогось бракує. */
    fun assembleParts(parts: List<PartInfo>): String? {
        if (parts.isEmpty()) return null
        val total = parts.first().total
        if (parts.any { it.total != total }) return null
        val byIndex = parts.associateBy { it.index }
        if (byIndex.size != total) return null
        val sb = StringBuilder()
        for (i in 1..total) sb.append(byIndex[i]?.chunk ?: return null)
        return sb.toString()
    }

    /** Розшифровує payload формату MSG2/PART (gzip усередині). */
    fun decryptPacked(convKey: ByteArray, payload: ByteArray): String? {
        val gz = aesGcmDecrypt(convKey, payload) ?: return null
        val plain = gunzip(gz) ?: return null
        return String(plain, Charsets.UTF_8)
    }


    // ================= CHACHA20-POLY1305 + ПРИМІТИВИ RATCHET (0.3) =================

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** Сирий ECDH-секрет із чужим відкритим ключем (стиснута точка). */
    fun ecdhSecret(myPrivate: PrivateKey, peerPublicCompressed: ByteArray): ByteArray? = try {
        val peerKey = decompressPublicKey(peerPublicCompressed)
        if (peerKey == null) null else {
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(myPrivate)
            agreement.doPhase(peerKey, true)
            agreement.generateSecret()
        }
    } catch (e: Exception) {
        null
    }

    /**
     * ChaCha20-Poly1305 доступний на Android 9+ (API 28) і в сучасних JVM.
     * Перевіряємо чесно: якщо недоступний, застосунок показує помилку і НЕ
     * відкочується мовчки на AES для нових повідомлень.
     */
    fun chachaAvailable(): Boolean = try {
        Cipher.getInstance("ChaCha20-Poly1305")
        true
    } catch (e: Exception) {
        false
    }

    private fun chachaCipher(mode: Int, key: ByteArray, nonce: ByteArray): Cipher {
        // Назва алгоритму ключа різниться між Android і JVM; пробуємо обидві.
        var last: Exception? = null
        for (alg in listOf("ChaCha20", "ChaCha20-Poly1305")) {
            try {
                val cipher = Cipher.getInstance("ChaCha20-Poly1305")
                cipher.init(mode, SecretKeySpec(key, alg), IvParameterSpec(nonce))
                return cipher
            } catch (e: Exception) {
                last = e
            }
        }
        throw last ?: IllegalStateException("ChaCha20-Poly1305 недоступний")
    }

    /** ChaCha20-Poly1305: результат = ciphertext+tag, nonce передається окремо/виводиться. */
    fun chachaEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        val cipher = chachaCipher(Cipher.ENCRYPT_MODE, key, nonce)
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    fun chachaDecrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray? = try {
        val cipher = chachaCipher(Cipher.DECRYPT_MODE, key, nonce)
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        cipher.doFinal(data)
    } catch (e: Exception) {
        null
    }

    /**
     * Пакує вже зашифрований ratchet-payload у дротові повідомлення 0.3:
     * CALC2:MSG:<base64> або CALC2:PART:<id>:<i>:<n>:<шматок>.
     */
    fun packWireV2(payload: ByteArray): List<String> {
        val b64 = b64(payload)
        val single = "CALC2:MSG:" + b64
        if (single.length <= WIRE_LIMIT) return listOf(single)
        val chunks = b64.chunked(PART_CHUNK)
        val id = randomBytes(4).joinToString("") { "%02x".format(it) }
        return chunks.mapIndexed { i, chunk ->
            "CALC2:PART:$id:${i + 1}:${chunks.size}:$chunk"
        }
    }

    // ================= ТЕРМІН ДІЇ КОДУ ЧАТУ (0.2) =================

    /**
     * Прострочено, якщо термін увімкнено і з останньої активності минуло
     * більше терміну. Точка відліку — не раніше моменту ввімкнення терміну,
     * щоб увімкнення не стирало чати заднім числом.
     */
    fun isChatKeyExpired(
        lastActivitySec: Long, enabledAtSec: Long, expiryDays: Int, nowSec: Long
    ): Boolean {
        if (expiryDays <= 0) return false
        val from = maxOf(lastActivitySec, enabledAtSec)
        if (from <= 0) return false
        return nowSec - from > expiryDays.toLong() * 24 * 3600
    }
}
