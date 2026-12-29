package app.calculator.basic

/** Чиста валідація полів api-даних і проксі (тестується на JVM). */
object AppSettings {
    fun validApiId(s: String): Boolean {
        val v = s.trim()
        return v.length in 4..12 && v.all { it.isDigit() } && (v.toLongOrNull() ?: 0L) > 0L
    }

    fun validApiHash(s: String): Boolean {
        val v = s.trim()
        return v.length == 32 && v.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    fun validProxyServer(s: String): Boolean {
        val v = s.trim()
        return v.isNotEmpty() && v.length <= 255 && v.none { it.isWhitespace() } &&
            !v.contains("://") && !v.contains("/") && !v.contains("@")
    }

    fun validProxyPort(s: String): Boolean {
        val p = s.trim().toIntOrNull() ?: return false
        return p in 1..65535
    }

    /** Секрет MTProto-проксі: hex, парна довжина, щонайменше 16 байтів. */
    fun validMtprotoSecret(s: String): Boolean {
        val v = s.trim()
        return v.length >= 32 && v.length % 2 == 0 &&
            v.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }
}

/** Налаштування проксі; зберігається тільки зашифрованим майстер-ключем. */
data class ProxyConfig(
    val type: String = "socks5", // socks5 | mtproto | http
    val server: String = "",
    val port: Int = 1080,
    val username: String = "",
    val password: String = "", // пароль SOCKS5/HTTP або секрет MTProto
    val enabled: Boolean = false,
    val tdProxyId: Int = 0
) {
    fun serialize(): String = listOf(
        type, server, port.toString(), username, password,
        if (enabled) "1" else "0", tdProxyId.toString()
    ).joinToString("\n") { Crypto.b64(it.toByteArray(Charsets.UTF_8)) }

    companion object {
        fun deserialize(s: String): ProxyConfig? {
            val parts = s.split("\n")
            if (parts.size != 7) return null
            val f = parts.map { p ->
                Crypto.unb64(p)?.let { String(it, Charsets.UTF_8) } ?: return null
            }
            return ProxyConfig(
                type = f[0], server = f[1], port = f[2].toIntOrNull() ?: return null,
                username = f[3], password = f[4], enabled = f[5] == "1",
                tdProxyId = f[6].toIntOrNull() ?: 0
            )
        }
    }
}
