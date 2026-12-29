package app.calculator.basic

fun check(cond: Boolean, name: String) {
    if (!cond) throw AssertionError("FAIL: $name")
    println("ok: $name")
}

class Party(val name: String) {
    val identity = Crypto.generateIdentity()
    val pub: ByteArray = Crypto.compressPublicKey(identity.public)
    var session: ChatSession? = null
    fun startSession(peer: Party) {
        val s = ChatSession(peer.pub)
        s.ensureMyEphemeral()
        session = s
    }
    fun receiveInit(peer: Party) {
        val s = session!!
        s.peerEphemeralPublic = peer.session!!.myEphemeralPublic
        check(s.tryEstablish(identity.private, pub), "$name сесію встановлено")
    }
    fun send(text: String): ByteArray =
        session!!.encrypt(Crypto.gzip(text.toByteArray(Charsets.UTF_8)))
    fun receive(payload: ByteArray): String {
        val gz = session!!.decrypt(payload)
        return String(Crypto.gunzip(gz)!!, Charsets.UTF_8)
    }
}

fun main() {
    // ChaCha roundtrip українського тексту
    val key = Crypto.randomBytes(32); val nonce = Crypto.randomBytes(12)
    val text = "Привіт, друже! Це тест ChaCha20-Poly1305, їжак єнот ґанок."
    val ct = Crypto.chachaEncrypt(key, nonce, "aad".toByteArray(), text.toByteArray(Charsets.UTF_8))
    check(String(Crypto.chachaDecrypt(key, nonce, "aad".toByteArray(), ct)!!, Charsets.UTF_8) == text,
        "ChaCha20-Poly1305 roundtrip")
    check(Crypto.chachaDecrypt(key, nonce, "інший".toByteArray(), ct) == null,
        "ChaCha відхиляє підмінений AAD")
    check(Crypto.chachaAvailable(), "ChaCha доступний")

    // Legacy AES формати 0.1/0.2
    val a = Party("A"); val b = Party("B")
    val convA = Crypto.conversationKey(a.identity.private, a.pub, b.pub)!!
    val convB = Crypto.conversationKey(b.identity.private, b.pub, a.pub)!!
    val legacy = Crypto.packMessage("старе повідомлення 0.2", convA)
    check(legacy.size == 1 && legacy[0].startsWith("CALC1:MSG2:"), "legacy pack MSG2")
    val legacyPayload = Crypto.unb64(legacy[0].removePrefix("CALC1:MSG2:"))!!
    check(Crypto.decryptPacked(convB, legacyPayload) == "старе повідомлення 0.2",
        "legacy AES MSG2 розшифровується")
    val legacy01 = Crypto.aesGcmEncrypt(convA, "формат 0.1".toByteArray(Charsets.UTF_8))
    check(String(Crypto.aesGcmDecrypt(convB, legacy01)!!, Charsets.UTF_8) == "формат 0.1",
        "legacy AES MSG розшифровується")

    // Ручний код K1
    val code = Crypto.formatManualKeyCode(a.pub)
    check(Crypto.parseManualKeyCode(code)!!.contentEquals(a.pub), "ручний код K1 roundtrip")
    check(Crypto.parseManualKeyCode("сміття") == null, "ручний код сміття відхилено")

    // Встановлення сесії: обидва одночасно (INIT назустріч)
    a.startSession(b); b.startSession(a)
    a.receiveInit(b); b.receiveInit(a)
    check(a.session!!.sessionId == b.session!!.sessionId, "sessionId однаковий в обох")

    // Листування туди-назад кілька раундів
    val early = a.send("перше повідомлення")
    check(b.receive(early) == "перше повідомлення", "A->B 1")
    check(a.receive(b.send("відповідь B")) == "відповідь B", "B->A 1")
    check(b.receive(a.send("ще від A")) == "ще від A", "A->B 2")
    check(b.receive(a.send("і ще одне")) == "і ще одне", "A->B 3")
    check(a.receive(b.send("B знову")) == "B знову", "B->A 2")
    for (i in 1..5) {
        check(b.receive(a.send("раунд $i від A")) == "раунд $i від A", "раунд $i A->B")
        check(a.receive(b.send("раунд $i від B")) == "раунд $i від B", "раунд $i B->A")
    }

    // Out-of-order у межах ланцюжка
    val m1 = a.send("порядок 1"); val m2 = a.send("порядок 2"); val m3 = a.send("порядок 3")
    check(b.receive(m3) == "порядок 3", "out-of-order: третє першим")
    check(b.receive(m1) == "порядок 1", "out-of-order: перше з пропущених")
    check(b.receive(m2) == "порядок 2", "out-of-order: друге з пропущених")

    // Повторна доставка того самого повідомлення
    var duplicate = false
    try { b.receive(m2) } catch (e: ChatSession.DuplicateMessage) { duplicate = true }
    check(duplicate, "повторна доставка = DuplicateMessage, сесія ціла")
    check(a.receive(b.send("після дубля все працює")) == "після дубля все працює",
        "сесія працює після дубля")

    // FORWARD SECRECY: поточний стан B не розшифровує ранні повідомлення
    val snapshot = ChatSession.deserialize(b.session!!.serialize())!!
    var earlyReadable = true
    try {
        val gz = snapshot.decrypt(early)
        earlyReadable = String(Crypto.gunzip(gz)!!, Charsets.UTF_8) == "перше повідомлення"
    } catch (e: Exception) { earlyReadable = false }
    check(!earlyReadable, "forward secrecy: поточний стан не читає ранні повідомлення")
    // І сам основний ключ теж не читає ratchet-повідомлення напряму
    val later = a.send("пізнє повідомлення")
    check(b.receive(later) == "пізнє повідомлення", "пізнє повідомлення читається сесією")
    val convKeyOnly = Crypto.conversationKey(b.identity.private, b.pub, a.pub)!!
    check(Crypto.decryptPacked(convKeyOnly, later) == null,
        "основний ключ напряму ratchet-повідомлення не розшифровує")

    // Серіалізація стану посеред розмови
    val bRestored = ChatSession.deserialize(b.session!!.serialize())!!
    b.session = bRestored
    check(b.receive(a.send("після відновлення стану")) == "після відновлення стану",
        "стан сесії переживає серіалізацію")
    check(a.receive(b.send("і відповідь після відновлення")) == "і відповідь після відновлення",
        "відповідь після відновлення стану")

    // Великий текст частинами поверх CALC2
    val big = (1..900).joinToString(" ") { "рядок$it слово${it*37%997} текст${it*91%613}" }
    val payload = a.session!!.encrypt(Crypto.gzip(big.toByteArray(Charsets.UTF_8)))
    val wires = Crypto.packWireV2(payload)
    check(wires.size > 1 && wires.all { it.length <= 4096 && it.startsWith("CALC2:PART:") },
        "великий текст: ${wires.size} частин CALC2, кожна <=4096")
    val parts = wires.map { Crypto.parsePart(it)!! }.shuffled()
    val assembled = Crypto.assembleParts(parts)!!
    val receivedPayload = Crypto.unb64(assembled)!!
    check(String(Crypto.gunzip(b.session!!.decrypt(receivedPayload))!!, Charsets.UTF_8) == big,
        "великий текст частинами roundtrip")
    val missing = Crypto.assembleParts(parts.drop(1))
    check(missing == null, "пропущена частина не збирається")

    // Коротке повідомлення — один CALC2:MSG
    val shortPayload = a.session!!.encrypt(Crypto.gzip("коротко".toByteArray(Charsets.UTF_8)))
    val shortWires = Crypto.packWireV2(shortPayload)
    check(shortWires.size == 1 && shortWires[0].startsWith("CALC2:MSG:"), "коротке = CALC2:MSG")
    check(b.receive(Crypto.unb64(shortWires[0].removePrefix("CALC2:MSG:"))!!) == "коротко",
        "CALC2:MSG roundtrip")


    // Одночасна перша відправка з обох боків свіжої сесії
    val c = Party("C"); val d = Party("D")
    c.startSession(d); d.startSession(c)
    c.receiveInit(d); d.receiveInit(c)
    val cFirst = c.send("C одночасно")
    val dFirst = d.send("D одночасно")
    check(d.receive(cFirst) == "C одночасно", "одночасно: D читає C")
    check(c.receive(dFirst) == "D одночасно", "одночасно: C читає D")
    check(d.receive(c.send("C далі")) == "C далі", "одночасно: C далі")
    check(c.receive(d.send("D далі")) == "D далі", "одночасно: D далі")
    check(d.receive(c.send("C ще")) == "C ще", "одночасно: C ще")
    check(c.receive(d.send("D ще")) == "D ще", "одночасно: D ще")

    // Відповідач пише першим, до будь-якого повідомлення ініціатора
    val e = Party("E"); val f = Party("F")
    e.startSession(f); f.startSession(e)
    e.receiveInit(f); f.receiveInit(e)
    val responder = if (e.session!!.sendingChainKey == null) e else f
    val initiator = if (responder === e) f else e
    check(initiator.receive(responder.send("відповідач першим")) == "відповідач першим",
        "відповідач пише першим")
    check(responder.receive(initiator.send("ініціатор відповідає")) == "ініціатор відповідає",
        "ініціатор відповідає після цього")
    check(initiator.receive(responder.send("відповідач знову")) == "відповідач знову",
        "відповідач знову")


    // ===== 0.3.1: сценарії глухого кута встановлення сесії =====
    val t0 = 1_700_000_000_000L

    // 1) B established, A не отримав INIT B і просить повторно тим самим
    //    ефемерним ключем: B відповідає своїм INIT, сесію не скидає.
    val g = Party("G"); val h = Party("H")
    g.startSession(h); h.startSession(g)
    // G надіслав INIT, H його отримав і встановив сесію; INIT H до G не дійшов
    // (G був у фоні/заблокований).
    h.session!!.peerEphemeralPublic = g.session!!.myEphemeralPublic
    check(h.session!!.tryEstablish(h.identity.private, h.pub), "глухий кут: H established")
    h.session!!.markInitSent(t0)
    g.session!!.markInitSent(t0)
    check(!g.session!!.established, "глухий кут: G ще без сесії")
    // G через хвилину надсилає запит повторно (той самий ефемерний ключ).
    val replyOutcome = h.session!!.processPeerInit(
        g.session!!.myEphemeralPublic!!, messageId = 500, dateSec = 2000,
        h.identity.private, h.pub, nowMs = t0 + 60_000
    )
    check(replyOutcome.action == "reply-only" && replyOutcome.shouldSendInit,
        "глухий кут: established сторона відповідає на повторний запит")
    check(h.session!!.established, "глухий кут: сесія H не скинута відповіддю")
    h.session!!.markInitSent(t0 + 60_000)
    // G отримує відповідь INIT H і встановлює ту саму сесію.
    val gOutcome = g.session!!.processPeerInit(
        h.session!!.myEphemeralPublic!!, messageId = 501, dateSec = 2001,
        g.identity.private, g.pub, nowMs = t0 + 61_000
    )
    check(gOutcome.establishedNow && g.session!!.established,
        "глухий кут: G встановив сесію з відповіді")
    check(g.session!!.sessionId == h.session!!.sessionId,
        "глухий кут: sessionId збігається після відповіді")
    // G не відповідає ще раз одразу (його INIT щойно йшов) — пінг-понгу немає.
    check(!gOutcome.shouldSendInit, "пінг-понг: G не відповідає на відповідь одразу")
    check(h.receive(g.send("після глухого кута")) == "після глухого кута",
        "глухий кут: листування запрацювало G->H")
    check(g.receive(h.send("і назад")) == "і назад",
        "глухий кут: листування запрацювало H->G")
    // Повторний той самий INIT у межах вікна — без відповіді; після вікна — одна.
    val repeatSoon = h.session!!.processPeerInit(
        g.session!!.myEphemeralPublic!!, messageId = 502, dateSec = 2002,
        h.identity.private, h.pub, nowMs = t0 + 65_000
    )
    check(!repeatSoon.shouldSendInit, "пінг-понг: повтор у межах вікна без відповіді")
    val repeatLater = h.session!!.processPeerInit(
        g.session!!.myEphemeralPublic!!, messageId = 503, dateSec = 2040,
        h.identity.private, h.pub, nowMs = t0 + 95_000
    )
    check(repeatLater.shouldSendInit, "пінг-понг: повтор після вікна — одна відповідь")

    // 2) Одна сторона скинула сесію (новий ефемерний ключ), інша established:
    //    чесне перевстановлення обом, старий INIT з історії сесію не ламає.
    val oldGEphemeral = g.session!!.myEphemeralPublic!!.copyOf()
    g.startSession(h) // скидання: свіжий ефемерний ключ, сесії немає
    g.session!!.markInitSent(t0 + 100_000)
    val reOutcome = h.session!!.processPeerInit(
        g.session!!.myEphemeralPublic!!, messageId = 600, dateSec = 2100,
        h.identity.private, h.pub, nowMs = t0 + 100_000
    )
    check(reOutcome.action == "reestablished" && reOutcome.shouldSendInit &&
        h.session!!.established,
        "скидання: established сторона перевстановила сесію і відповідає")
    h.session!!.markInitSent(t0 + 100_000)
    val gReOutcome = g.session!!.processPeerInit(
        h.session!!.myEphemeralPublic!!, messageId = 601, dateSec = 2101,
        g.identity.private, g.pub, nowMs = t0 + 101_000
    )
    check(gReOutcome.establishedNow && g.session!!.sessionId == h.session!!.sessionId,
        "скидання: обидві сторони на новій сесії")
    check(h.receive(g.send("нова сесія G->H")) == "нова сесія G->H",
        "скидання: листування на новій сесії")
    check(g.receive(h.send("нова сесія H->G")) == "нова сесія H->G",
        "скидання: відповідь на новій сесії")
    // Старий INIT з історії (менший id, старий ефемерний ключ) — ігнор.
    val oldOutcome = h.session!!.processPeerInit(
        oldGEphemeral, messageId = 500, dateSec = 2000,
        h.identity.private, h.pub, nowMs = t0 + 200_000
    )
    check(oldOutcome.action == "ignored-old" && !oldOutcome.shouldSendInit &&
        h.session!!.established,
        "старий INIT з історії не ламає робочу сесію")
    check(h.receive(g.send("сесія ціла після старого INIT")) ==
        "сесія ціла після старого INIT",
        "старий INIT: листування далі працює")

    // 3) INIT пропущено у фоні, підхоплено з історії при відкритті чату
    //    (INIT не останнє повідомлення — після нього були інші).
    val i = Party("I"); val j = Party("J")
    i.startSession(j); j.startSession(i)
    j.session!!.peerEphemeralPublic = i.session!!.myEphemeralPublic
    check(j.session!!.tryEstablish(j.identity.private, j.pub), "історія: J established")
    j.session!!.markInitSent(t0)
    i.session!!.markInitSent(t0)
    // I відкриває чат пізніше і знаходить INIT J в історії (id 700).
    val histOutcome = i.session!!.processPeerInit(
        j.session!!.myEphemeralPublic!!, messageId = 700, dateSec = 3000,
        i.identity.private, i.pub, nowMs = t0 + 600_000
    )
    check(histOutcome.establishedNow && i.session!!.sessionId == j.session!!.sessionId,
        "історія: INIT з історії встановлює сесію")
    check(j.receive(i.send("з історії запрацювало")) == "з історії запрацювало",
        "історія: листування після підхоплення INIT")

    // 4) Перезапуск сесії в ту саму секунду: розрізняємо за id повідомлення,
    //    а не за датою (у 0.3 це псувало стан).
    val k = Party("K"); val l = Party("L")
    k.startSession(l); l.startSession(k)
    k.receiveInit(l); l.receiveInit(k)
    k.session!!.lastInitDate = 4000; k.session!!.lastInitMessageId = 800
    l.startSession(k) // L скинув сесію тієї ж секунди
    val sameSecond = k.session!!.processPeerInit(
        l.session!!.myEphemeralPublic!!, messageId = 801, dateSec = 4000,
        k.identity.private, k.pub, nowMs = t0 + 700_000
    )
    check(sameSecond.action == "reestablished" && sameSecond.shouldSendInit,
        "та сама секунда: перезапуск розпізнано за id повідомлення")
    val lOutcome = l.session!!.processPeerInit(
        k.session!!.myEphemeralPublic!!, messageId = 802, dateSec = 4000,
        l.identity.private, l.pub, nowMs = t0 + 701_000
    )
    check(lOutcome.establishedNow && k.session!!.sessionId == l.session!!.sessionId,
        "та сама секунда: обидві сторони на новій сесії")
    check(l.receive(k.send("та сама секунда K->L")) == "та сама секунда K->L",
        "та сама секунда: листування працює")

    // 5) Нові поля стану переживають серіалізацію.
    val restored = ChatSession.deserialize(k.session!!.serialize())!!
    check(restored.lastInitMessageId == k.session!!.lastInitMessageId &&
        restored.lastInitSentAtMs == k.session!!.lastInitSentAtMs,
        "серіалізація: lastInitMessageId/lastInitSentAtMs зберігаються")


    // 0.4: валідація api-даних і проксі
    check(AppSettings.validApiId("12345678"), "api_id валідний")
    check(!AppSettings.validApiId("12ab"), "api_id з літерами відхилено")
    check(!AppSettings.validApiId(""), "api_id порожній відхилено")
    check(AppSettings.validApiHash("0123456789abcdef0123456789abcdef"), "api_hash валідний")
    check(!AppSettings.validApiHash("xyz"), "api_hash короткий відхилено")
    check(AppSettings.validProxyServer("127.0.0.1"), "proxy server IP валідний")
    check(AppSettings.validProxyServer("proxy.example.com"), "proxy server домен валідний")
    check(!AppSettings.validProxyServer("http://proxy.example.com"), "proxy server зі схемою відхилено")
    check(!AppSettings.validProxyServer("a b"), "proxy server з пробілом відхилено")
    check(AppSettings.validProxyPort("9050") && !AppSettings.validProxyPort("0") &&
        !AppSettings.validProxyPort("70000") && !AppSettings.validProxyPort("abc"),
        "proxy port валідація")
    check(AppSettings.validMtprotoSecret("0123456789abcdef0123456789abcdef"),
        "mtproto secret валідний")
    check(!AppSettings.validMtprotoSecret("0123"), "mtproto secret короткий відхилено")
    val proxyCfg = ProxyConfig("socks5", "127.0.0.1", 9050, "user", "pass", true, 7)
    check(ProxyConfig.deserialize(proxyCfg.serialize()) == proxyCfg,
        "proxy config серіалізація roundtrip")

    // 0.4: локалізація
    check(L10n.normalize("uk") == "uk" && L10n.normalize("pl") == "pl" &&
        L10n.normalize("de") == "en" && L10n.normalize(null) == "en",
        "l10n normalize")
    L10n.lang = "en"
    check(L10n.tr("Безпека") != "Безпека", "l10n en переклад є")
    check(L10n.trf("Помилка Telegram (%s): %s", 400, "X").contains("400"),
        "l10n trf плейсхолдери")
    L10n.lang = "uk"
    check(L10n.tr("Безпека") == "Безпека", "l10n uk базова")

    println("ALL TESTS PASSED")
}
