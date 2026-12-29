package app.calculator.basic

import java.security.PrivateKey

/**
 * Forward secrecy 0.3: спрощений Double Ratchet (як у Signal).
 *
 * Основна пара ключів пристрою повідомлення напряму НЕ розшифровує: вона
 * тільки встановлює сесію чату. При встановленні обидві сторони обмінюються
 * ефемерними відкритими ключами (CALC2:INIT), кореневий ключ сесії виводиться
 * з ECDH(identity,identity) + ECDH(ephemeral,ephemeral). Далі:
 * - DH-ratchet: нова ефемерна пара при зміні напрямку розмови;
 * - симетричні ланцюжки: окремий ключ на кожне повідомлення;
 * - використані ключі ланцюжків і повідомлень видаляються, тож компрометація
 *   поточного стану сесії не відкриває вже прочитані повідомлення;
 * - пропущені ключі повідомлень зберігаються обмежено (out-of-order доставка)
 *   і видаляються після використання.
 *
 * Повідомлення шифруються ChaCha20-Poly1305; ключ і nonce виводяться з
 * ключа повідомлення, заголовок (ratchet-ключ + лічильники) — у AAD.
 * Стан сесії серіалізується в текст і зберігається зашифрованим майстер-ключем.
 */
class ChatSession(
    var peerIdentityPublic: ByteArray
) {
    var myEphemeralPrivatePkcs8: ByteArray? = null
    var myEphemeralPublic: ByteArray? = null
    var peerEphemeralPublic: ByteArray? = null
    var initSent: Boolean = false
    var lastInitDate: Long = 0
    /** Id останнього обробленого вхідного INIT (0 = ще не було / невідомо). */
    var lastInitMessageId: Long = 0
    /** Коли ми востаннє надсилали свій INIT (мс); захист від пінг-понгу INIT↔INIT. */
    var lastInitSentAtMs: Long = 0

    // Стан ratchet-а; null, доки сесію не встановлено.
    var sessionId: String? = null
    var rootKey: ByteArray? = null
    var sendingChainKey: ByteArray? = null
    var receivingChainKey: ByteArray? = null
    var dhSelfPrivatePkcs8: ByteArray? = null
    var dhSelfPublic: ByteArray? = null
    var dhRemotePublic: ByteArray? = null
    var ns: Int = 0   // надіслано в поточному ланцюжку
    var nr: Int = 0   // отримано в поточному ланцюжку
    var pn: Int = 0   // довжина попереднього ланцюжка відправки
    /** Пропущені ключі: "b64(ratchetPub):n" -> ключ повідомлення. */
    val skippedKeys = LinkedHashMap<String, ByteArray>()

    val established: Boolean get() = rootKey != null && sessionId != null

    fun ensureMyEphemeral() {
        if (myEphemeralPrivatePkcs8 == null || myEphemeralPublic == null) {
            val pair = Crypto.generateIdentity()
            myEphemeralPrivatePkcs8 = pair.private.encoded
            myEphemeralPublic = Crypto.compressPublicKey(pair.public)
        }
    }

    private fun sorted(a: ByteArray, b: ByteArray): Pair<ByteArray, ByteArray> {
        for (i in 0 until minOf(a.size, b.size)) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d < 0) return a to b
            if (d > 0) return b to a
        }
        return a to b
    }

    private fun isInitiator(myIdentityPublic: ByteArray): Boolean =
        sorted(myIdentityPublic, peerIdentityPublic).first.contentEquals(myIdentityPublic)

    /**
     * Встановлює сесію, коли відомі обидва ефемерні ключі. Ролі детерміновані
     * порівнянням відкритих ключів пристроїв, тому обидві сторони будують
     * одну й ту саму сесію, навіть якщо обмінялися ключами одночасно.
     */
    fun tryEstablish(myIdentityPrivate: PrivateKey, myIdentityPublic: ByteArray): Boolean {
        if (established) return true
        ensureMyEphemeral()
        val peerEph = peerEphemeralPublic ?: return false
        val myEphPriv = Crypto.privateKeyFromPkcs8(myEphemeralPrivatePkcs8!!) ?: return false
        val identitySecret = Crypto.ecdhSecret(myIdentityPrivate, peerIdentityPublic) ?: return false
        val ephemeralSecret = Crypto.ecdhSecret(myEphPriv, peerEph) ?: return false
        val (idFirst, idSecond) = sorted(myIdentityPublic, peerIdentityPublic)
        val (ephFirst, ephSecond) = sorted(myEphemeralPublic!!, peerEph)
        val salt = Crypto.sha256(idFirst + idSecond)
        val rk0 = Crypto.hkdfSha256(
            identitySecret + ephemeralSecret, salt,
            "CALC2 root v1".toByteArray(Charsets.UTF_8), 32
        )
        sessionId = Crypto.sha256(idFirst + idSecond + ephFirst + ephSecond)
            .take(8).joinToString("") { "%02x".format(it) }
        dhSelfPrivatePkcs8 = myEphemeralPrivatePkcs8
        dhSelfPublic = myEphemeralPublic
        dhRemotePublic = peerEph
        ns = 0; nr = 0; pn = 0
        skippedKeys.clear()
        val (rk, ck) = kdfRoot(rk0, ephemeralSecret)
        rootKey = rk
        if (isInitiator(myIdentityPublic)) {
            sendingChainKey = ck
            receivingChainKey = null
        } else {
            receivingChainKey = ck
            sendingChainKey = null
        }
        identitySecret.fill(0); ephemeralSecret.fill(0); rk0.fill(0)
        return true
    }

    /** Результат обробки вхідного INIT: що сталося і чи треба відповідати своїм. */
    class InitOutcome(
        val action: String,
        val shouldSendInit: Boolean,
        val establishedNow: Boolean
    )

    /** Чи можна/треба надсилати свій INIT зараз (без ручного force). */
    fun shouldSendInit(nowMs: Long, force: Boolean = false): Boolean =
        force || !initSent || nowMs - lastInitSentAtMs >= INIT_REPLY_WINDOW_MS

    fun markInitSent(nowMs: Long) {
        initSent = true
        lastInitSentAtMs = nowMs
    }

    /** Скидає ratchet-стан для нової сесії зі свіжим нашим ефемерним ключем. */
    private fun resetRatchetState() {
        wipeSecrets()
        dhSelfPrivatePkcs8 = null; dhSelfPublic = null; dhRemotePublic = null
        ns = 0; nr = 0; pn = 0
        myEphemeralPrivatePkcs8 = null; myEphemeralPublic = null
        ensureMyEphemeral()
        initSent = false
        lastInitSentAtMs = 0
    }

    /**
     * Обробляє вхідний CALC2:INIT співрозмовника і вирішує, чи відповідати своїм.
     *
     * Сценарії глухого кута 0.3, які це лікує:
     * - у нас сесія established, співрозмовник свого INIT не отримав/втратив і
     *   просить повторно тим самим ефемерним ключем: відповідаємо своїм INIT
     *   (той самий наш ефемерний ключ, сесію НЕ скидаємо), але не частіше разу
     *   на INIT_REPLY_WINDOW_MS, щоб не було пінг-понгу INIT↔INIT;
     * - співрозмовник почав сесію заново (новий ефемерний ключ): чесно
     *   перевстановлюємо сесію обом і відповідаємо, навіть якщо дата INIT та
     *   сама секунда, що й попереднього (розрізняємо за id повідомлення);
     * - старий INIT з історії (id менший за вже оброблений, ефемерний ключ
     *   інший): ігноруємо, робочу сесію не ламаємо.
     */
    fun processPeerInit(
        ephemeral: ByteArray,
        messageId: Long,
        dateSec: Long,
        myIdentityPrivate: PrivateKey,
        myIdentityPublic: ByteArray,
        nowMs: Long
    ): InitOutcome {
        val sameEphemeral = peerEphemeralPublic?.contentEquals(ephemeral) == true
        // Старий INIT з історії: уже обробляли новіший, а цей з іншим ключем.
        if (!sameEphemeral && messageId > 0 && lastInitMessageId > 0 &&
            messageId < lastInitMessageId
        ) return InitOutcome("ignored-old", false, false)
        if (!sameEphemeral && messageId == 0L && dateSec > 0 &&
            lastInitDate > 0 && dateSec < lastInitDate
        ) return InitOutcome("ignored-old", false, false)

        if (messageId > lastInitMessageId) lastInitMessageId = messageId
        if (dateSec > lastInitDate) lastInitDate = dateSec

        if (sameEphemeral) {
            if (established) {
                // Повторний запит: співрозмовник не отримав наш INIT.
                // Відповідаємо тим самим ефемерним ключем, сесію не чіпаємо.
                val reply = nowMs - lastInitSentAtMs >= INIT_REPLY_WINDOW_MS
                return InitOutcome("reply-only", reply, false)
            }
            val wasEstablished = established
            val ok = tryEstablish(myIdentityPrivate, myIdentityPublic)
            return InitOutcome(
                if (ok) "established" else "pending",
                // Свій INIT уже надсилали — повторно не відповідаємо: якщо
                // співрозмовник його не отримав, його повторний запит отримає
                // відповідь за правилом reply-only вище.
                !initSent,
                ok && !wasEstablished
            )
        }

        // Інший ефемерний ключ: співрозмовник почав сесію заново або це його
        // перший INIT, який ми бачимо (peerEphemeralPublic ще не було).
        val wasEstablished = established
        val hadPeerEphemeral = peerEphemeralPublic != null
        if (wasEstablished) resetRatchetState()
        peerEphemeralPublic = ephemeral
        ensureMyEphemeral()
        val ok = tryEstablish(myIdentityPrivate, myIdentityPublic)
        return InitOutcome(
            if (wasEstablished) "reestablished" else if (ok) "established" else "pending",
            // Відповідаємо, якщо свій INIT ще не надсилали або співрозмовник
            // скинув стан (був відомий інший ефемерний ключ): наш INIT йому
            // потрібен наново. Перший INIT співрозмовника при вже надісланому
            // нашому відповіді не потребує — інакше зайвий INIT туди-назад.
            // Пінг-понгу тут немає: наша відповідь іде тим самим нашим
            // ефемерним ключем, і співрозмовник на неї відповість щонайбільше
            // за правилом reply-only з вікном.
            !initSent || wasEstablished || hadPeerEphemeral,
            ok && !wasEstablished
        )
    }

    private fun kdfRoot(rk: ByteArray, dhOut: ByteArray): Pair<ByteArray, ByteArray> {
        val out = Crypto.hkdfSha256(
            dhOut, rk, "CALC2 ratchet".toByteArray(Charsets.UTF_8), 64
        )
        return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
    }

    /** Крок симетричного ланцюжка: (наступний ключ ланцюжка, ключ повідомлення). */
    private fun kdfChain(ck: ByteArray): Pair<ByteArray, ByteArray> {
        val mk = Crypto.hmacSha256(ck, byteArrayOf(0x01))
        val next = Crypto.hmacSha256(ck, byteArrayOf(0x02))
        return next to mk
    }

    private fun headerBytes(): ByteArray {
        val out = ByteArray(33 + 4 + 4)
        System.arraycopy(dhSelfPublic!!, 0, out, 0, 33)
        putInt(out, 33, pn)
        putInt(out, 37, ns)
        return out
    }

    private fun putInt(out: ByteArray, offset: Int, v: Int) {
        out[offset] = (v ushr 24).toByte()
        out[offset + 1] = (v ushr 16).toByte()
        out[offset + 2] = (v ushr 8).toByte()
        out[offset + 3] = v.toByte()
    }

    private fun getInt(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 24) or
            ((data[offset + 1].toInt() and 0xFF) shl 16) or
            ((data[offset + 2].toInt() and 0xFF) shl 8) or
            (data[offset + 3].toInt() and 0xFF)

    private fun encryptWithMessageKey(mk: ByteArray, header: ByteArray, plain: ByteArray): ByteArray {
        val keyNonce = Crypto.hkdfSha256(
            mk, ByteArray(0), "CALC2 chacha".toByteArray(Charsets.UTF_8), 44
        )
        val aad = (sessionId ?: "").toByteArray(Charsets.UTF_8) + header
        val ct = Crypto.chachaEncrypt(
            keyNonce.copyOfRange(0, 32), keyNonce.copyOfRange(32, 44), aad, plain
        )
        keyNonce.fill(0)
        return header + ct
    }

    private fun decryptWithMessageKey(mk: ByteArray, header: ByteArray, payload: ByteArray): ByteArray? {
        val keyNonce = Crypto.hkdfSha256(
            mk, ByteArray(0), "CALC2 chacha".toByteArray(Charsets.UTF_8), 44
        )
        val aad = (sessionId ?: "").toByteArray(Charsets.UTF_8) + header
        val plain = Crypto.chachaDecrypt(
            keyNonce.copyOfRange(0, 32), keyNonce.copyOfRange(32, 44), aad,
            payload.copyOfRange(header.size, payload.size)
        )
        keyNonce.fill(0)
        return plain
    }

    /**
     * Шифрує payload (у застосунку це gzip тексту). Повертає заголовок+шифротекст.
     * Кидає IllegalStateException, якщо сесію не встановлено або ChaCha недоступний.
     */
    fun encrypt(plain: ByteArray): ByteArray {
        check(established) { "сесію не встановлено" }
        if (sendingChainKey == null) {
            // Перша відповідь відповідача: DH-крок новою ефемерною парою.
            val pair = Crypto.generateIdentity()
            pn = ns; ns = 0
            dhSelfPrivatePkcs8 = pair.private.encoded
            dhSelfPublic = Crypto.compressPublicKey(pair.public)
            val dhOut = Crypto.ecdhSecret(pair.private, dhRemotePublic!!)
                ?: throw IllegalStateException("ECDH не вдався")
            val (rk, ck) = kdfRoot(rootKey!!, dhOut)
            rootKey!!.fill(0); rootKey = rk; sendingChainKey = ck
            dhOut.fill(0)
        }
        val header = headerBytes()
        val (nextCk, mk) = kdfChain(sendingChainKey!!)
        sendingChainKey!!.fill(0)
        sendingChainKey = nextCk
        ns++
        val out = encryptWithMessageKey(mk, header, plain)
        mk.fill(0)
        return out
    }

    class DuplicateMessage : Exception("повідомлення вже розшифровувалось")
    class TooManySkipped : Exception("забагато пропущених повідомлень")

    private fun skipMessageKeys(until: Int) {
        val ck = receivingChainKey ?: return
        if (until - nr > MAX_SKIP) throw TooManySkipped()
        var cur = ck
        while (nr < until) {
            val (next, mk) = kdfChain(cur)
            cur.fill(0); cur = next
            skippedKeys[Crypto.b64(dhRemotePublic!!) + ":" + nr] = mk
            nr++
            // Обмеження сховища пропущених ключів: найстаріші викидаємо.
            while (skippedKeys.size > MAX_SKIP) {
                val eldest = skippedKeys.keys.first()
                skippedKeys.remove(eldest)?.fill(0)
            }
        }
        receivingChainKey = cur
    }

    /**
     * Розшифровує payload. Повторна доставка того самого повідомлення —
     * DuplicateMessage (ключ уже видалено, це і є forward secrecy).
     */
    fun decrypt(payload: ByteArray): ByteArray {
        check(established) { "сесію не встановлено" }
        if (payload.size <= 41) throw IllegalArgumentException("payload закороткий")
        val header = payload.copyOfRange(0, 41)
        val headerPub = header.copyOfRange(0, 33)
        val headerPn = getInt(header, 33)
        val headerN = getInt(header, 37)
        if (headerPn < 0 || headerN < 0 || headerPn > 1_000_000 || headerN > 1_000_000) {
            throw IllegalArgumentException("поганий заголовок")
        }
        val skippedId = Crypto.b64(headerPub) + ":" + headerN
        skippedKeys.remove(skippedId)?.let { mk ->
            val plain = decryptWithMessageKey(mk, header, payload)
            mk.fill(0)
            return plain ?: throw IllegalArgumentException("не розшифрувалось")
        }
        if (dhRemotePublic == null || !headerPub.contentEquals(dhRemotePublic!!)) {
            // DH-ratchet крок: добираємо пропущені зі старого ланцюжка,
            // новий ланцюжок прийому, нова власна пара для відправки.
            skipMessageKeys(headerPn)
            pn = ns; ns = 0; nr = 0
            dhRemotePublic = headerPub
            val selfPriv = Crypto.privateKeyFromPkcs8(dhSelfPrivatePkcs8!!)
                ?: throw IllegalStateException("немає ratchet-ключа")
            val dhOut1 = Crypto.ecdhSecret(selfPriv, dhRemotePublic!!)
                ?: throw IllegalStateException("ECDH не вдався")
            val (rk1, ckr) = kdfRoot(rootKey!!, dhOut1)
            rootKey!!.fill(0); rootKey = rk1
            receivingChainKey?.fill(0); receivingChainKey = ckr
            dhOut1.fill(0)
            val pair = Crypto.generateIdentity()
            dhSelfPrivatePkcs8 = pair.private.encoded
            dhSelfPublic = Crypto.compressPublicKey(pair.public)
            val dhOut2 = Crypto.ecdhSecret(pair.private, dhRemotePublic!!)
                ?: throw IllegalStateException("ECDH не вдався")
            val (rk2, cks) = kdfRoot(rootKey!!, dhOut2)
            rootKey!!.fill(0); rootKey = rk2
            sendingChainKey?.fill(0); sendingChainKey = cks
            dhOut2.fill(0)
        }
        if (headerN < nr) throw DuplicateMessage()
        skipMessageKeys(headerN)
        val ck = receivingChainKey ?: throw IllegalStateException("немає ланцюжка прийому")
        val (nextCk, mk) = kdfChain(ck)
        ck.fill(0)
        receivingChainKey = nextCk
        nr++
        val plain = decryptWithMessageKey(mk, header, payload)
        mk.fill(0)
        return plain ?: throw IllegalArgumentException("не розшифрувалось")
    }

    /** Стирає всі секрети сесії з пам'яті. */
    fun wipeSecrets() {
        rootKey?.fill(0); sendingChainKey?.fill(0); receivingChainKey?.fill(0)
        skippedKeys.values.forEach { it.fill(0) }
        skippedKeys.clear()
        rootKey = null; sendingChainKey = null; receivingChainKey = null
        sessionId = null
    }

    // ================= СЕРІАЛІЗАЦІЯ СТАНУ =================
    // Текст key=value; у застосунку зберігається зашифрованим майстер-ключем.

    fun serialize(): String {
        val sb = StringBuilder()
        fun put(k: String, v: ByteArray?) {
            if (v != null) sb.append(k).append('=').append(Crypto.b64(v)).append('\n')
        }
        put("peerId", peerIdentityPublic)
        put("myEphPriv", myEphemeralPrivatePkcs8)
        put("myEphPub", myEphemeralPublic)
        put("peerEphPub", peerEphemeralPublic)
        sb.append("initSent=").append(if (initSent) "1" else "0").append('\n')
        sb.append("lastInitDate=").append(lastInitDate).append('\n')
        sb.append("lastInitMessageId=").append(lastInitMessageId).append('\n')
        sb.append("lastInitSentAtMs=").append(lastInitSentAtMs).append('\n')
        if (sessionId != null) sb.append("sessionId=").append(sessionId).append('\n')
        put("rootKey", rootKey)
        put("cks", sendingChainKey)
        put("ckr", receivingChainKey)
        put("dhSelfPriv", dhSelfPrivatePkcs8)
        put("dhSelfPub", dhSelfPublic)
        put("dhRemotePub", dhRemotePublic)
        sb.append("ns=").append(ns).append('\n')
        sb.append("nr=").append(nr).append('\n')
        sb.append("pn=").append(pn).append('\n')
        for ((id, mk) in skippedKeys) {
            sb.append("skip=").append(id).append('=').append(Crypto.b64(mk)).append('\n')
        }
        return sb.toString()
    }

    companion object {
        const val MAX_SKIP = 100
        /** Мінімальний інтервал між відповідями INIT на повторні запити. */
        const val INIT_REPLY_WINDOW_MS = 30_000L

        fun deserialize(text: String): ChatSession? {
            val map = HashMap<String, String>()
            val skips = ArrayList<Pair<String, String>>()
            for (line in text.lineSequence()) {
                if (line.isBlank()) continue
                if (line.startsWith("skip=")) {
                    val rest = line.removePrefix("skip=")
                    val eq = rest.lastIndexOf('=')
                    if (eq > 0) skips.add(rest.substring(0, eq) to rest.substring(eq + 1))
                } else {
                    val eq = line.indexOf('=')
                    if (eq > 0) map[line.substring(0, eq)] = line.substring(eq + 1)
                }
            }
            val peerId = map["peerId"]?.let { Crypto.unb64(it) } ?: return null
            val s = ChatSession(peerId)
            s.myEphemeralPrivatePkcs8 = map["myEphPriv"]?.let { Crypto.unb64(it) }
            s.myEphemeralPublic = map["myEphPub"]?.let { Crypto.unb64(it) }
            s.peerEphemeralPublic = map["peerEphPub"]?.let { Crypto.unb64(it) }
            s.initSent = map["initSent"] == "1"
            s.lastInitDate = map["lastInitDate"]?.toLongOrNull() ?: 0
            s.lastInitMessageId = map["lastInitMessageId"]?.toLongOrNull() ?: 0
            s.lastInitSentAtMs = map["lastInitSentAtMs"]?.toLongOrNull() ?: 0
            s.sessionId = map["sessionId"]
            s.rootKey = map["rootKey"]?.let { Crypto.unb64(it) }
            s.sendingChainKey = map["cks"]?.let { Crypto.unb64(it) }
            s.receivingChainKey = map["ckr"]?.let { Crypto.unb64(it) }
            s.dhSelfPrivatePkcs8 = map["dhSelfPriv"]?.let { Crypto.unb64(it) }
            s.dhSelfPublic = map["dhSelfPub"]?.let { Crypto.unb64(it) }
            s.dhRemotePublic = map["dhRemotePub"]?.let { Crypto.unb64(it) }
            s.ns = map["ns"]?.toIntOrNull() ?: 0
            s.nr = map["nr"]?.toIntOrNull() ?: 0
            s.pn = map["pn"]?.toIntOrNull() ?: 0
            for ((id, mkB64) in skips) {
                Crypto.unb64(mkB64)?.let { s.skippedKeys[id] = it }
            }
            return s
        }
    }
}
