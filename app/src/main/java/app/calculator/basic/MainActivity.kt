package app.calculator.basic

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.content.res.ColorStateList
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.*
import org.drinkless.tdlib.Client
import org.drinkless.tdlib.TdApi
import java.io.File
import java.security.PrivateKey
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.abs

/**
 * «Калькулятор» — робочий калькулятор, усередині якого (за кодом входу)
 * ховається текстовий клієнт Telegram тільки для особистих чатів
 * із власним наскрізним шифруванням поверх Telegram.
 * Неофіційний клієнт. Груп, каналів, дзвінків і медіа немає взагалі.
 */
class MainActivity : Activity(), Client.ResultHandler {

    // Палітра прихованої частини: темний графіт + бірюза (за концептом).
    private val bg = Color.parseColor("#0E1517")
    private val card = Color.parseColor("#1A2427")
    private val cardIn = Color.parseColor("#232F33")
    private val teal = Color.parseColor("#2E8B84")
    private val tealDark = Color.parseColor("#1F5F5A")
    private val fg = Color.parseColor("#EDF2F1")
    private val muted = Color.parseColor("#93A5A3")
    private val amber = Color.parseColor("#E8A33D")
    private val red = Color.parseColor("#D9534F")
    private val orange = Color.parseColor("#F2821E")

    private lateinit var root: LinearLayout
    private lateinit var prefs: SharedPreferences
    private val ui = Handler(Looper.getMainLooper())

    // Стан блокування
    private var unlocked = false
    private var masterKey: ByteArray? = null
    private var identityPrivate: PrivateKey? = null
    private var identityPublicCompressed: ByteArray? = null
    private var pausedAt = 0L
    private var wiping = false

    // TDLib
    private var client: Client? = null
    private var clientStarted = false
    private var authReady = false
    private var afterCloseWipe = false
    // 0.4: власні api-дані користувача; у коді їх немає, зберігаються
    // тільки зашифрованими майстер-ключем у prefs.
    private var apiId: Int = 0
    private var apiHash: String = ""
    private var proxyConfig: ProxyConfig? = null
    private var proxyDraft: ProxyConfig? = null
    private var proxyReturnTo: String = "security"
    private var myId: Long = 0

    // Екрани: calc, setup, phone, code, password, chats, chat, key, security, changecode
    private var screen = "calc"
    private val chats = LinkedHashMap<Long, TdApi.Chat>()
    private var chatsLoaded = false
    private var searchQuery = ""
    private var currentChat: TdApi.Chat? = null
    private var messages: MutableList<TdApi.Message> = mutableListOf()
    private var msgBox: LinearLayout? = null
    private var msgScroll: ScrollView? = null
    private var chatBannerBox: LinearLayout? = null
    private var statusView: TextView? = null
    private var chatRowsBox: LinearLayout? = null
    private var refreshScheduled = false
    private var chatsLoadStarted = false
    private var keysScanned = false
    // Кеші, щоб renderChatRows не робив важкої роботи на кожен рядок/апдейт.
    private var chatsLoadingBox: LinearLayout? = null
    private var historyLoading = false
    private var sendingKeyChatId: Long = 0
    private var sendingPartsChatId: Long = 0
    private var sendingPartsText: String? = null
    private val expiryDeleting = HashSet<Long>()
    private val previewCache = HashMap<Long, Pair<Long, String>>()
    private val peerKeyCache = HashMap<Long, ByteArray?>()
    private val convKeyCache = HashMap<Long, ByteArray>()
    // 0.3: ratchet-сесії чатів (forward secrecy) і черга текстів до встановлення сесії.
    private val sessionCache = HashMap<Long, ChatSession?>()
    private val pendingTexts = HashMap<Long, String>()
    // 0.3.1: захист від паралельних відправок INIT і повторних сканів історії.
    private val sendingInitChats = HashSet<Long>()
    private val recoveringChats = HashSet<Long>()
    private val lastRecoverAtMs = HashMap<Long, Long>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = getSharedPreferences("calc_prefs", Context.MODE_PRIVATE)
        // 0.4: мова інтерфейсу — збережена або за мовою системи.
        L10n.lang = L10n.normalize(
            prefs.getString("lang", null) ?: Locale.getDefault().language
        )
        // 0.1.2: автоблокування за замовчуванням — одразу при згортанні.
        // Наявні встановлення мігруємо один раз; далі вибір у «Безпеці» поважається.
        if (!prefs.getBoolean("autoLockImmediateMigrated", false)) {
            prefs.edit()
                .putInt("autoLockSec", 0)
                .putBoolean("autoLockImmediateMigrated", true)
                .apply()
        }
        root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        setContentView(root)
        showCalculator()
    }

    override fun onPause() {
        super.onPause()
        pausedAt = System.currentTimeMillis()
        // Скасовуємо відкладене перемальовування: екран перебудуємо в onResume.
        ui.removeCallbacks(refreshChatsRunnable)
        refreshScheduled = false
    }

    override fun onStop() {
        super.onStop()
        // Застосунок повністю у фоні (згорнули / екран вимкнено): при режимі
        // «одразу» повертаємось до калькулятора вже зараз, а не за таймаутом.
        // onStop, а не onPause: часткове перекриття діалогом сюди не потрапляє.
        if (unlocked && autoLockSec() == 0) lockNow()
    }

    override fun onResume() {
        super.onResume()
        val paused = pausedAt
        pausedAt = 0
        if (unlocked && paused > 0) {
            val limit = autoLockSec()
            if (limit > 0 && System.currentTimeMillis() - paused >= limit * 1000L) {
                lockNow()
                return
            }
        }
        // Гарантовано відновлюємо видимий екран: жодного темного порожнього стану.
        if (!unlocked) {
            if (screen != "calc" || root.childCount == 0) showCalculator()
            return
        }
        when (screen) {
            // Список чатів перебудовуємо один раз — свіжий і клікабельний.
            "chats" -> { showChats(); recoverAllSessions() }
            "chat" -> if (root.childCount == 0 || msgBox == null) {
                currentChat?.let { openChat(it) } ?: showChats()
            } else {
                root.requestLayout()
                root.invalidate()
                // INIT міг прийти, поки застосунок був у фоні/заблокований.
                currentChat?.let { recoverChatSession(it) }
            }
            "calc" -> if (authReady) { loadChats(); showChats() } else showLoading(tr("Підключаюсь…"))
            else -> if (root.childCount == 0) showChats()
        }
    }

    override fun onBackPressed() {
        when (screen) {
            "chat" -> showChats()
            "key" -> currentChat?.let { openChat(it) } ?: showChats()
            "security", "changecode" -> if (screen == "changecode") showSecurity() else showChats()
            "proxy" -> if (proxyReturnTo == "phone") showPhone() else showSecurity()
            "apisetup" -> if (authReady) showSecurity() else lockNow()
            "chats" -> lockNow()
            "phone", "code", "password", "setup" -> lockNow()
            else -> super.onBackPressed()
        }
    }

    private fun autoLockSec(): Int = prefs.getInt("autoLockSec", 0)
    private fun setupDone(): Boolean = prefs.getBoolean("setupDone", false)

    private fun tr(uk: String): String = L10n.tr(uk)
    private fun trf(template: String, vararg args: Any?): String = L10n.trf(template, *args)

    private fun setLanguage(code: String, refresh: () -> Unit) {
        L10n.lang = L10n.normalize(code)
        prefs.edit().putString("lang", L10n.lang).apply()
        previewCache.clear()
        refresh()
    }

    /** Кнопки вибору мови; назви мов не перекладаються. */
    private fun addLanguageButtons(content: LinearLayout, refresh: () -> Unit) {
        content.addView(label(tr("Мова інтерфейсу"), 15f, fg, bold = true).apply {
            setPadding(0, dp(6), 0, dp(2))
        })
        for (code in L10n.languages) {
            val name = L10n.languageNames[code] ?: code
            content.addView(button(
                (if (code == L10n.lang) "● " else "○ ") + name,
                if (code == L10n.lang) tealDark else card, fg
            ) { if (code != L10n.lang) setLanguage(code, refresh) })
        }
    }

    private fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (e: Exception) {
            toast(tr("Не вдалося відкрити браузер. Відкрийте вручну: ") + url)
        }
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun setSecure(on: Boolean) {
        if (on) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility =
            if (on) 0 else View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        window.statusBarColor = if (on) bg else Color.WHITE
    }

    private fun label(s: String, size: Float, color: Int = fg, bold: Boolean = false) =
        TextView(this).apply {
            text = s; textSize = size; setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }

    private fun rounded(color: Int, radius: Int = 16) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(radius).toFloat()
    }

    private fun oval(color: Int) = GradientDrawable().apply {
        shape = GradientDrawable.OVAL; setColor(color)
    }

    /** Видимий відгук на натискання поверх фону (або прозорого фону рядка). */
    private fun ripple(content: GradientDrawable?, radius: Int = 14) = RippleDrawable(
        ColorStateList.valueOf(Color.argb(70, 255, 255, 255)),
        content,
        rounded(Color.WHITE, radius)
    )

    private fun button(s: String, fill: Int, textColor: Int = Color.WHITE, onClick: () -> Unit) =
        Button(this).apply {
            text = s; textSize = 16f; isAllCaps = false
            setTextColor(textColor); background = ripple(rounded(fill, 14), 14)
            setPadding(dp(16), dp(12), dp(16), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
            setOnClickListener { onClick() }
        }

    private fun field(hint: String, inputType: Int): EditText = EditText(this).apply {
        this.hint = hint; this.inputType = inputType
        textSize = 17f; setTextColor(fg); setHintTextColor(muted)
        background = rounded(card, 14)
        setPadding(dp(16), dp(14), dp(16), dp(14))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(10) }
    }

    private fun status(msg: String?) {
        ui.post {
            val v = statusView ?: return@post
            if (msg == null) v.visibility = View.GONE
            else { v.text = msg; v.visibility = View.VISIBLE }
        }
    }

    private fun toast(msg: String) =
        ui.post { Toast.makeText(this, msg, Toast.LENGTH_LONG).show() }

    /** Рядок «спінер + текст» для проміжних станів завантаження. */
    private fun loadingRow(text: String): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), dp(14), dp(4), dp(14))
            addView(ProgressBar(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(dp(28), dp(28))
            })
            addView(label(text, 15f, muted).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { marginStart = dp(12) }
            })
        }

    /** Каркас темного екрана: заголовок + статус + прокручуваний вміст. */
    private fun darkScreen(title: String, subtitle: String? = null): LinearLayout {
        setSecure(true)
        root.removeAllViews()
        root.setBackgroundColor(bg)
        root.setPadding(dp(20), dp(18), dp(20), dp(16))
        root.addView(label(title, 26f, fg, bold = true))
        if (subtitle != null) root.addView(label(subtitle, 14f, muted).apply {
            setPadding(0, dp(4), 0, 0)
        })
        statusView = label("", 14f, amber).apply {
            visibility = View.GONE; setPadding(0, dp(10), 0, 0)
        }
        root.addView(statusView)
        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            )
            isFillViewport = true
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(14), 0, dp(8))
        }
        scroll.addView(content)
        root.addView(scroll)
        return content
    }

    // ================= КАЛЬКУЛЯТОР =================

    private var calcExpr = ""
    private var calcJustEvaluated = false

    private fun showCalculator() {
        screen = "calc"
        setSecure(false)
        root.removeAllViews()
        root.setBackgroundColor(Color.WHITE)
        root.setPadding(dp(18), dp(12), dp(18), dp(18))
        statusView = null

        val exprView = TextView(this).apply {
            textSize = 22f; setTextColor(Color.parseColor("#7A828C"))
            gravity = Gravity.END; maxLines = 2
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(28) }
        }
        val resultView = TextView(this).apply {
            textSize = 52f; setTextColor(Color.parseColor("#171B20"))
            gravity = Gravity.END; maxLines = 1
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        fun refresh() {
            exprView.text = calcExpr.replace("*", "×").replace("/", "÷").replace("-", "−")
            resultView.text = if (calcExpr.isEmpty()) "0" else (previewResult() ?: "0")
        }
        root.addView(exprView)
        root.addView(resultView)
        root.addView(View(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        })

        fun onKey(key: String) {
            when (key) {
                "C" -> { calcExpr = ""; calcJustEvaluated = false }
                "⌫" -> {
                    if (calcJustEvaluated) { calcExpr = ""; calcJustEvaluated = false }
                    else if (calcExpr.isNotEmpty()) calcExpr = calcExpr.dropLast(1)
                }
                "=" -> { onEquals { refresh() }; return }
                else -> {
                    if (calcJustEvaluated && (key[0].isDigit() || key == "." || key == "(")) {
                        calcExpr = ""; calcJustEvaluated = false
                    } else calcJustEvaluated = false
                    if (calcExpr.length < 60) calcExpr += key
                }
            }
            refresh()
        }

        val rows = listOf(
            listOf("%", "()", "C", "⌫"),
            listOf("7", "8", "9", "÷"),
            listOf("4", "5", "6", "×"),
            listOf("1", "2", "3", "−"),
            listOf("0", ".", "=")
        )
        for (row in rows) {
            val rowLayout = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(10) }
            }
            for (key in row) {
                val isOp = key in listOf("÷", "×", "−", "=")
                val weight = if (key == "0") 2.15f else 1f
                val btn = Button(this).apply {
                    text = key; textSize = 24f; isAllCaps = false
                    setTextColor(if (isOp) Color.WHITE else Color.parseColor("#23282E"))
                    background = if (isOp) oval(orange)
                        else oval(Color.parseColor("#EEF0F3"))
                    layoutParams = LinearLayout.LayoutParams(0, dp(72), weight).apply {
                        marginStart = dp(5); marginEnd = dp(5)
                    }
                    setOnClickListener {
                        when (key) {
                            "()" -> onKey(if (calcExpr.count { it == '(' } > calcExpr.count { it == ')' } &&
                                calcExpr.isNotEmpty() && (calcExpr.last().isDigit() || calcExpr.last() == ')')
                            ) ")" else "(")
                            "÷" -> onKey("/")
                            "×" -> onKey("*")
                            "−" -> onKey("-")
                            else -> onKey(key)
                        }
                    }
                }
                rowLayout.addView(btn)
            }
            root.addView(rowLayout)
        }
        refresh()
    }

    private fun previewResult(): String? {
        val v = CalcParser.evaluate(calcExpr) ?: return null
        return formatNumber(v)
    }

    private fun formatNumber(v: Double): String {
        if (v.isNaN() || v.isInfinite()) return tr("Помилка")
        if (abs(v) < 1e15 && v == Math.floor(v)) return v.toLong().toString()
        var s = String.format(Locale.US, "%.10f", v).trimEnd('0').trimEnd('.')
        if (s.length > 14) s = String.format(Locale.US, "%.8g", v)
        return s
    }

    /**
     * «=» на калькуляторі: спочатку перевіряємо коди (тільки чисті цифри),
     * інакше — звичайне обчислення. Невірний код виглядає як звичайний результат.
     */
    private fun onEquals(refresh: () -> Unit) {
        val expr = calcExpr
        if (!setupDone() && expr == "0000" && !wiping) {
            calcExpr = ""; showSetup(); return
        }
        if (setupDone() && expr.length in 6..8 && expr.all { it.isDigit() }) {
            // Перевірка кодів — PBKDF2, робимо не на UI-потоку.
            Thread {
                val entryOk = verifyEntryCode(expr)
                if (entryOk) {
                    ui.post {
                        calcExpr = ""
                        showLoading(tr("Розблоковую і підключаюсь до Telegram…"), tr("Вхід"))
                        unlockWithCode(expr)
                    }
                } else if (verifyWipeCode(expr)) {
                    ui.post { calcExpr = ""; wipeEverything() }
                } else {
                    ui.post { evaluateCalc(refresh) }
                }
            }.start()
            return
        }
        evaluateCalc(refresh)
    }

    private fun evaluateCalc(refresh: () -> Unit) {
        val v = CalcParser.evaluate(calcExpr)
        if (v != null) {
            calcExpr = formatNumber(v).replace(",", ".")
            calcJustEvaluated = true
        }
        refresh()
    }

    // ================= КОДИ, БЛОКУВАННЯ, СКИДАННЯ =================

    private fun verifyEntryCode(code: String): Boolean {
        val salt = Crypto.unb64(prefs.getString("entrySalt", "") ?: "") ?: return false
        val expected = Crypto.unb64(prefs.getString("entryHash", "") ?: "") ?: return false
        // entryHash = SHA-256(KEK), де KEK = PBKDF2(код, entrySalt).
        // Той самий KEK розгортає майстер-ключ, тож PBKDF2 рахується один раз.
        val kek = Crypto.pbkdf2(code, salt)
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(kek)
        return Crypto.constantTimeEquals(hash, expected)
    }

    private fun entryKek(code: String): ByteArray {
        val salt = Crypto.unb64(prefs.getString("entrySalt", "") ?: "")!!
        return Crypto.pbkdf2(code, salt)
    }

    private fun verifyWipeCode(code: String): Boolean {
        val salt = Crypto.unb64(prefs.getString("wipeSalt", "") ?: "") ?: return false
        val expected = Crypto.unb64(prefs.getString("wipeHash", "") ?: "") ?: return false
        val hash = Crypto.pbkdf2(code, salt)
        return Crypto.constantTimeEquals(hash, expected)
    }

    private fun storeEntryCode(code: String, mk: ByteArray, editor: SharedPreferences.Editor) {
        val salt = Crypto.randomBytes(16)
        val kek = Crypto.pbkdf2(code, salt)
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(kek)
        editor.putString("entrySalt", Crypto.b64(salt))
        editor.putString("entryHash", Crypto.b64(hash))
        editor.putString("wrappedMaster", Crypto.b64(Crypto.aesGcmEncrypt(kek, mk)))
    }

    private fun storeWipeCode(code: String, editor: SharedPreferences.Editor) {
        val salt = Crypto.randomBytes(16)
        editor.putString("wipeSalt", Crypto.b64(salt))
        editor.putString("wipeHash", Crypto.b64(Crypto.pbkdf2(code, salt)))
    }

    private fun validCode(code: String): Boolean = code.length in 6..8 && code.all { it.isDigit() }

    private fun showSetup() {
        screen = "setup"
        val content = darkScreen(
            tr("Перше налаштування"),
            tr("Створіть коди для входу в прихований розділ")
        )
        addLanguageButtons(content) { showSetup() }
        val entry = field(tr("Код входу (6–8 цифр)"), InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)
        val entry2 = field(tr("Повторіть код входу"), InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)
        val wipe = field(tr("Код скидання (6–8 цифр)"), InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)
        content.addView(entry); content.addView(entry2); content.addView(wipe)
        content.addView(label(tr("Власні api-дані Telegram"), 15f, fg, bold = true).apply {
            setPadding(0, dp(18), 0, 0)
        })
        content.addView(label(
            tr("Кожен користувач вводить свої api_id і api_hash: так застосунок ") +
                tr("не прив'язаний до автора. Отримати їх можна на my.telegram.org ") +
                tr("у розділі API development tools, створивши там застосунок. ") +
                tr("Дані зберігаються тільки на цьому телефоні, зашифровані вашим кодом входу."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(4)) })
        val apiIdField = field(tr("api_id (тільки цифри)"), InputType.TYPE_CLASS_NUMBER)
        val apiHashField = field(tr("api_hash (32 символи)"), InputType.TYPE_CLASS_TEXT)
        content.addView(apiIdField); content.addView(apiHashField)
        content.addView(button(tr("Відкрити my.telegram.org"), card, fg) {
            openUrl("https://my.telegram.org")
        })
        content.addView(label(
            tr("⚠ Код скидання, введений у калькуляторі, мовчки стирає всі дані застосунку: ") +
                tr("сесію Telegram на цьому телефоні, ключі й налаштування. Відновити їх не можна."),
            13f, amber
        ).apply { setPadding(0, dp(14), 0, 0) })
        content.addView(label(
            tr("Код входу відкриває прихований розділ. Запам'ятайте обидва коди: ") +
                tr("без коду входу дані не розшифрувати навіть нам."),
            13f, muted
        ).apply { setPadding(0, dp(8), 0, 0) })
        content.addView(button(tr("Далі"), teal) {
            val e = entry.text.toString(); val e2 = entry2.text.toString(); val w = wipe.text.toString()
            val newApiId = apiIdField.text.toString().trim()
            val newApiHash = apiHashField.text.toString().trim()
            when {
                !validCode(e) -> status(tr("Код входу має бути з 6–8 цифр."))
                e != e2 -> status(tr("Коди входу не збігаються."))
                !validCode(w) -> status(tr("Код скидання має бути з 6–8 цифр."))
                w == e -> status(tr("Код скидання не може збігатися з кодом входу."))
                e == "0000" || w == "0000" -> status(tr("Код 0000 використовувати не можна."))
                !AppSettings.validApiId(newApiId) ->
                    status(tr("api_id має складатися тільки з цифр. Перевірте дані з my.telegram.org."))
                !AppSettings.validApiHash(newApiHash) ->
                    status(tr("api_hash має бути з 32 шістнадцяткових символів. Перевірте дані з my.telegram.org."))
                else -> {
                    status(tr("Створюю ключі…"))
                    Thread {
                        val mk = Crypto.randomBytes(32)
                        val identity = Crypto.generateIdentity()
                        val editor = prefs.edit()
                        storeEntryCode(e, mk, editor)
                        storeWipeCode(w, editor)
                        editor.putString("identityPublic", Crypto.b64(Crypto.compressPublicKey(identity.public)))
                        editor.putString(
                            "identityPrivateWrapped",
                            Crypto.b64(Crypto.aesGcmEncrypt(mk, identity.private.encoded))
                        )
                        editor.putInt("autoLockSec", 0)
                        editor.putBoolean("setupDone", true)
                        editor.putString(
                            "apiWrapped",
                            Crypto.b64(Crypto.aesGcmEncrypt(
                                mk, (newApiId + "\n" + newApiHash).toByteArray(Charsets.UTF_8)
                            ))
                        )
                        editor.apply()
                        masterKey = mk
                        apiId = newApiId.toInt()
                        apiHash = newApiHash
                        identityPrivate = identity.private
                        identityPublicCompressed = Crypto.compressPublicKey(identity.public)
                        unlocked = true
                        ui.post { startClient() }
                    }.start()
                }
            }
        })
        content.addView(button(tr("Назад до калькулятора"), card, muted) { showCalculator() })
    }

    /** Код входу вірний: розгортаємо майстер-ключ і секретний ключ, відкриваємо розділ. */
    private fun unlockWithCode(code: String) {
        Thread {
            val kek = entryKek(code)
            val wrapped = Crypto.unb64(prefs.getString("wrappedMaster", "") ?: "")
            val mk = wrapped?.let { Crypto.aesGcmDecrypt(kek, it) }
            if (mk == null) {
                ui.post { showCalculator() }
                return@Thread
            }
            masterKey = mk
            val wrappedPriv = Crypto.unb64(prefs.getString("identityPrivateWrapped", "") ?: "")
            val privBytes = wrappedPriv?.let { Crypto.aesGcmDecrypt(mk, it) }
            identityPrivate = privBytes?.let { Crypto.privateKeyFromPkcs8(it) }
            identityPublicCompressed = Crypto.unb64(prefs.getString("identityPublic", "") ?: "")
            loadApiCredentials()
            loadProxyConfig()
            unlocked = true
            ui.post {
                if (apiId == 0 || apiHash.isEmpty()) showApiSetup(migration = true)
                else if (!clientStarted) startClient()
                else if (authReady) {
                    loadChats(); showChats(); checkExpiredChats()
                    // INIT міг прийти, поки застосунок був заблокований:
                    // перескановуємо ключі й сесії, а не тільки один раз за процес.
                    scanPeerKeys(force = true)
                    recoverAllSessions()
                }
                else showLoading(tr("Підключаюсь до Telegram…"), tr("Вхід"))
            }
        }.start()
    }

    private fun lockNow() {
        unlocked = false
        masterKey = null
        apiId = 0
        apiHash = ""
        proxyConfig = null
        proxyDraft = null
        identityPrivate = null
        messages = mutableListOf()
        currentChat = null
        chatRowsBox = null
        chatsLoadingBox = null
        sendingKeyChatId = 0
        sendingPartsChatId = 0
        sendingPartsText = null
        convKeyCache.clear()
        sessionCache.clear()
        pendingTexts.clear()
        previewCache.clear()
        calcExpr = ""
        showCalculator()
    }

    /** Код скидання: мовчки стираємо все локальне, показуємо свіжий калькулятор. */
    private fun wipeEverything() {
        wiping = true
        unlocked = false
        masterKey = null
        identityPrivate = null
        identityPublicCompressed = null
        messages = mutableListOf()
        chats.clear()
        chatsLoaded = false
        chatsLoadStarted = false
        keysScanned = false
        chatRowsBox = null
        previewCache.clear(); peerKeyCache.clear(); convKeyCache.clear()
        sessionCache.clear(); pendingTexts.clear()
        authReady = false
        currentChat = null
        calcExpr = ""
        showCalculator()
        val c = client
        if (c != null && clientStarted) {
            afterCloseWipe = true
            try { c.send(TdApi.Close(), Client.ResultHandler { }) } catch (e: Exception) { finishWipe() }
            // Страховка: якщо TDLib не закриється за 5 с — стираємо примусово.
            ui.postDelayed({ if (wiping) finishWipe() }, 5000)
        } else {
            finishWipe()
        }
    }

    private fun finishWipe() {
        if (!wiping) return
        wiping = false
        afterCloseWipe = false
        client = null
        clientStarted = false
        Thread {
            try { File(filesDir, "tdlib").deleteRecursively() } catch (e: Exception) { }
            try { cacheDir.deleteRecursively() } catch (e: Exception) { }
            prefs.edit().clear().apply()
        }.start()
    }

    // ================= TELEGRAM: ПІДКЛЮЧЕННЯ І ВХІД =================

    private fun showLoading(msg: String, title: String = tr("Зачекайте")) {
        screen = "loading"
        val content = darkScreen(title, msg)
        content.addView(ProgressBar(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(56), dp(56)).apply {
                gravity = Gravity.CENTER_HORIZONTAL; topMargin = dp(36)
            }
        })
        content.addView(label(tr("Не закривайте застосунок, це займе кілька секунд."), 13f, muted).apply {
            gravity = Gravity.CENTER; setPadding(0, dp(18), 0, 0)
        })
    }

    private fun startClient() {
        if (apiId == 0 || apiHash.isEmpty()) {
            if (unlocked) showApiSetup(migration = true)
            return
        }
        if (clientStarted) return
        clientStarted = true
        showLoading(tr("Підключаюсь до Telegram"))
        try {
            System.loadLibrary("tdjni")
            Client.execute(TdApi.SetLogVerbosityLevel(1))
        } catch (e: Throwable) {
            status(trf("Не вдалося завантажити TDLib: %s", e.message))
            return
        }
        if (client == null) client = Client.create(this, null, null)
    }

    private fun send(query: TdApi.Function<*>, handler: ((TdApi.Object) -> Unit)? = null) {
        val c = client
        if (c == null) { status(tr("Клієнт ще не готовий, зачекайте.")); return }
        c.send(query, Client.ResultHandler { result ->
            // Усі колбеки — тільки на UI-потік: стан (chats/messages) не чіпають
            // паралельно з рендером, інакше ConcurrentModification і биті екрани.
            ui.post {
                if (result is TdApi.Error) {
                    if (handler != null) handler(result) else status(ukError(result))
                } else handler?.invoke(result)
            }
        })
    }

    override fun onResult(result: TdApi.Object) {
        // TDLib кличе це зі свого потоку — переносимо обробку на UI-потік.
        ui.post { onResultUi(result) }
    }

    private fun onResultUi(result: TdApi.Object) {
        when (result) {
            is TdApi.UpdateAuthorizationState -> onAuthState(result.authorizationState)
            is TdApi.UpdateNewMessage -> onNewMessage(result.message)
            is TdApi.UpdateNewChat -> {
                if (result.chat.type is TdApi.ChatTypePrivate) {
                    chats[result.chat.id] = result.chat
                    maybeRefreshChats()
                }
            }
            is TdApi.UpdateChatLastMessage -> {
                chats[result.chatId]?.let {
                    it.lastMessage = result.lastMessage
                    it.positions = result.positions
                }
                maybeRefreshChats()
            }
            is TdApi.UpdateChatReadInbox -> {
                chats[result.chatId]?.unreadCount = result.unreadCount
                maybeRefreshChats()
            }
            is TdApi.UpdateChatPosition -> maybeRefreshChats()
            is TdApi.UpdateMessageSendSucceeded -> {
                val i = messages.indexOfFirst { it.id == result.oldMessageId }
                if (i >= 0) {
                    messages[i] = result.message
                    if (screen == "chat") ui.post { renderMessages(false) }
                }
            }
            is TdApi.UpdateMessageSendFailed -> {
                status(tr("Повідомлення не надіслано: ") + ukError(result.error))
                messages.removeAll { it.id == result.oldMessageId }
                if (screen == "chat") ui.post { renderMessages(false) }
            }
            is TdApi.UpdateDeleteMessages -> {
                if (currentChat?.id == result.chatId) {
                    messages.removeAll { it.id in result.messageIds.toSet() }
                    if (screen == "chat") ui.post { renderMessages(false) }
                }
            }
            is TdApi.Error -> status(ukError(result))
        }
    }

    private fun onAuthState(state: TdApi.AuthorizationState) {
        ui.post {
            when (state) {
                is TdApi.AuthorizationStateWaitTdlibParameters -> {
                    val dir = File(filesDir, "tdlib").absolutePath
                    send(TdApi.SetTdlibParameters(
                        false, dir, null, masterKey,
                        true, true, true, false,
                        apiId, apiHash, L10n.lang,
                        Build.MODEL ?: "Android",
                        "Android " + (Build.VERSION.RELEASE ?: ""), "0.4"
                    )) { r ->
                        if (r is TdApi.Error) status(ukError(r))
                        else applyProxyToTdlib()
                    }
                }
                is TdApi.AuthorizationStateWaitPhoneNumber -> if (unlocked) showPhone()
                is TdApi.AuthorizationStateWaitCode -> if (unlocked) showCode()
                is TdApi.AuthorizationStateWaitPassword ->
                    if (unlocked) showPassword(state.passwordHint)
                is TdApi.AuthorizationStateWaitRegistration ->
                    status(tr("Цей номер ще не зареєстрований у Telegram. Спочатку зареєструйтеся в офіційному застосунку."))
                is TdApi.AuthorizationStateReady -> {
                    authReady = true
                    send(TdApi.GetMe()) { me ->
                        if (me is TdApi.User) myId = me.id
                    }
                    if (unlocked) { loadChats(); showChats() }
                }
                is TdApi.AuthorizationStateLoggingOut -> if (unlocked) showLoading(tr("Виходжу з акаунта"))
                is TdApi.AuthorizationStateClosing -> { /* закриття при скиданні — тихо */ }
                is TdApi.AuthorizationStateClosed -> {
                    client = null
                    clientStarted = false
                    authReady = false
                    chats.clear(); chatsLoaded = false
                    chatsLoadStarted = false; keysScanned = false
                    previewCache.clear(); convKeyCache.clear()
                    if (afterCloseWipe) finishWipe()
                    else if (unlocked) startClient()
                }
                else -> if (unlocked) showLoading(tr("Авторизація…"))
            }
        }
    }

    private fun showPhone() {
        screen = "phone"
        val content = darkScreen(tr("Вхід у Telegram"), tr("Вхід через ваш обліковий запис"))
        val phone = field(tr("Номер телефону"), InputType.TYPE_CLASS_PHONE).apply {
            setText("+380"); setSelection(4)
        }
        content.addView(phone)
        content.addView(label(
            tr("Код підтвердження прийде повідомленням у Telegram (не SMS)."),
            13f, muted
        ).apply { setPadding(0, dp(10), 0, 0) })
        content.addView(button(tr("Увійти"), teal) {
            val number = phone.text.toString().replace(" ", "").replace("-", "")
            if (number.length < 10) { status(tr("Введіть номер телефону повністю.")); return@button }
            status(tr("Надсилаю запит…"))
            send(TdApi.SetAuthenticationPhoneNumber(number, null)) { r ->
                if (r is TdApi.Error) status(ukError(r))
            }
        })
        content.addView(button(tr("Проксі / Tor / VPN"), card, fg) {
            proxyReturnTo = "phone"; showProxy()
        })
        content.addView(label(tr("Неофіційний клієнт"), 12f, muted).apply {
            gravity = Gravity.CENTER; setPadding(0, dp(18), 0, 0)
        })
    }

    private fun showCode() {
        screen = "code"
        val content = darkScreen(tr("Код підтвердження"), tr("Код прийшов повідомленням у Telegram"))
        val code = field(tr("Код з Telegram"), InputType.TYPE_CLASS_NUMBER)
        content.addView(code)
        content.addView(button(tr("Підтвердити"), teal) {
            val c = code.text.toString().trim()
            if (c.isEmpty()) { status(tr("Введіть код.")); return@button }
            status(tr("Перевіряю…"))
            send(TdApi.CheckAuthenticationCode(c)) { r ->
                if (r is TdApi.Error) status(ukError(r))
            }
        })
        content.addView(label(tr("Неофіційний клієнт"), 12f, muted).apply {
            gravity = Gravity.CENTER; setPadding(0, dp(18), 0, 0)
        })
    }

    private fun showPassword(hint: String?) {
        screen = "password"
        val content = darkScreen(
            tr("Пароль двоетапної перевірки"),
            if (!hint.isNullOrBlank()) trf("Підказка: %s", hint) else tr("Введіть пароль від акаунта Telegram")
        )
        val pass = field(tr("Пароль"), InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        content.addView(pass)
        content.addView(button(tr("Підтвердити"), teal) {
            val p = pass.text.toString()
            if (p.isEmpty()) { status(tr("Введіть пароль.")); return@button }
            status(tr("Перевіряю…"))
            send(TdApi.CheckAuthenticationPassword(p)) { r ->
                if (r is TdApi.Error) status(ukError(r))
            }
        })
    }

    private fun ukError(e: TdApi.Error): String {
        val m = e.message ?: ""
        return when {
            m.contains("PHONE_CODE_INVALID") -> tr("Невірний код. Перевірте і введіть ще раз.")
            m.contains("PHONE_CODE_EXPIRED") -> tr("Код застарів. Поверніться і запросіть новий.")
            m.contains("PHONE_NUMBER_INVALID") -> tr("Невірний номер телефону.")
            m.contains("PHONE_NUMBER_BANNED") -> tr("Цей номер заблоковано в Telegram.")
            m.contains("PASSWORD_HASH_INVALID") -> tr("Невірний пароль двоетапної перевірки.")
            m.contains("API_ID_INVALID") || m.contains("API_HASH") ->
                tr("Telegram відхилив api-дані. Перевірте api_id і api_hash у налаштуваннях безпеки.")
            m.contains("PROXY") ->
                tr("Помилка проксі: Telegram не зміг з'єднатися через нього. Перевірте адресу, порт і секрет.") 
            m.startsWith("FLOOD_WAIT") -> {
                val sec = m.filter { it.isDigit() }.toIntOrNull()
                tr("Забагато спроб. Зачекайте") + (if (sec != null) trf(" %s с", sec) else tr(" трохи")) + tr(" і спробуйте ще раз.")
            }
            m.contains("USER_DEACTIVATED") -> tr("Акаунт видалено.")
            m.contains("NETWORK") || e.code == 0 ->
                tr("Немає мережі або Telegram недоступний. Перевірте інтернет.")
            else -> trf("Помилка Telegram (%s): %s", e.code, m)
        }
    }

    // ================= КЛЮЧІ СПІВРОЗМОВНИКІВ І ФОРМАТ ПОВІДОМЛЕНЬ =================

    private fun peerKey(chatId: Long): ByteArray? {
        if (peerKeyCache.containsKey(chatId)) return peerKeyCache[chatId]
        val key = Crypto.unb64(prefs.getString("peerKey_$chatId", "") ?: "")
        peerKeyCache[chatId] = key
        return key
    }

    private fun peerVerified(chatId: Long): Boolean =
        prefs.getBoolean("peerVerified_$chatId", false)

    /**
     * Зберігає ключ співрозмовника; якщо ключ змінився — звірка скидається.
     * keyMessageDate: дата повідомлення з ключем (0 = ручний ввід/нове).
     * Старий ключ з історії після прострочення не воскрешає чат.
     */
    private fun storePeerKey(chatId: Long, key: ByteArray, keyMessageDate: Long = 0): Boolean {
        val expiredAt = prefs.getLong("keyExpiredAt_$chatId", 0)
        if (expiredAt > 0 && keyMessageDate in 1..expiredAt) return false
        val old = peerKey(chatId)
        if (old != null && old.contentEquals(key)) return false
        val editor = prefs.edit()
        editor.putString("peerKey_$chatId", Crypto.b64(key))
        editor.putBoolean("peerVerified_$chatId", false)
        if (expiredAt > 0 && keyMessageDate > expiredAt) {
            editor.remove("keyExpiredAt_$chatId")
            editor.remove("keyResetManual_$chatId")
        }
        editor.apply()
        peerKeyCache[chatId] = key
        convKeyCache.remove(chatId)
        previewCache.remove(chatId)
        // Новий основний ключ співрозмовника = нова сесія з нуля.
        deleteSessionState(chatId)
        return true
    }

    private fun myKeyMessage(): String =
        "CALC1:KEY:" + Crypto.b64(identityPublicCompressed ?: ByteArray(0))

    private sealed class Parsed {
        class Key(val key: ByteArray) : Parsed()
        /** Старий формат 0.1.x: CALC1:MSG, без gzip. */
        class Encrypted(val payload: ByteArray) : Parsed()
        /** Формат 0.2: CALC1:MSG2, gzip усередині. */
        class Encrypted2(val payload: ByteArray) : Parsed()
        class Part(val info: Crypto.PartInfo) : Parsed()
        /** Формат 0.3: встановлення ratchet-сесії (identity + ephemeral). */
        class Init(val identity: ByteArray, val ephemeral: ByteArray) : Parsed()
        /** Формат 0.3: ChaCha20-Poly1305 поверх ratchet, gzip усередині. */
        class EncryptedV2(val payload: ByteArray) : Parsed()
        class PartV2(val info: Crypto.PartInfo) : Parsed()
        class Plain(val text: String) : Parsed()
        object Media : Parsed()
    }

    private fun isCalcWire(text: String): Boolean =
        text.startsWith("CALC1:KEY:") || text.startsWith("CALC1:MSG:") ||
            text.startsWith("CALC1:MSG2:") || text.startsWith("CALC1:PART:") ||
            text.startsWith("CALC2:INIT:") || text.startsWith("CALC2:MSG:") ||
            text.startsWith("CALC2:PART:")

    private fun parseMessage(m: TdApi.Message): Parsed {
        val c = m.content
        if (c !is TdApi.MessageText) return Parsed.Media
        val text = c.text.text.trim()
        return when {
            text.startsWith("CALC1:KEY:") -> {
                val key = Crypto.unb64(text.removePrefix("CALC1:KEY:"))
                if (key != null && key.size == 33) Parsed.Key(key) else Parsed.Plain(text)
            }
            text.startsWith("CALC1:MSG2:") -> {
                val payload = Crypto.unb64(text.removePrefix("CALC1:MSG2:"))
                if (payload != null) Parsed.Encrypted2(payload) else Parsed.Plain(text)
            }
            text.startsWith("CALC1:PART:") -> {
                val info = Crypto.parsePart(text)
                if (info != null) Parsed.Part(info) else Parsed.Plain(text)
            }
            text.startsWith("CALC1:MSG:") -> {
                val payload = Crypto.unb64(text.removePrefix("CALC1:MSG:"))
                if (payload != null) Parsed.Encrypted(payload) else Parsed.Plain(text)
            }
            text.startsWith("CALC2:INIT:") -> {
                val parts = text.removePrefix("CALC2:INIT:").split(":")
                val id = if (parts.size == 2) Crypto.unb64(parts[0]) else null
                val eph = if (parts.size == 2) Crypto.unb64(parts[1]) else null
                if (id != null && eph != null && id.size == 33 && eph.size == 33)
                    Parsed.Init(id, eph) else Parsed.Plain(text)
            }
            text.startsWith("CALC2:PART:") -> {
                val info = Crypto.parsePart(text)
                if (info != null) Parsed.PartV2(info) else Parsed.Plain(text)
            }
            text.startsWith("CALC2:MSG:") -> {
                val payload = Crypto.unb64(text.removePrefix("CALC2:MSG:"))
                if (payload != null) Parsed.EncryptedV2(payload) else Parsed.Plain(text)
            }
            else -> Parsed.Plain(c.text.text)
        }
    }

    private fun conversationKeyFor(chatId: Long): ByteArray? {
        convKeyCache[chatId]?.let { return it }
        val priv = identityPrivate ?: return null
        val myPub = identityPublicCompressed ?: return null
        val peer = peerKey(chatId) ?: return null
        val key = try { Crypto.conversationKey(priv, myPub, peer) } catch (e: Exception) { null }
        if (key != null) convKeyCache[chatId] = key
        return key
    }

    /** Розшифровує CALC1:MSG (0.1.x, без gzip) для цього чату; null — не вдалося. */
    private fun decryptFor(chatId: Long, payload: ByteArray): String? {
        val key = conversationKeyFor(chatId) ?: return null
        val plain = Crypto.aesGcmDecrypt(key, payload) ?: return null
        return String(plain, Charsets.UTF_8)
    }

    /** Розшифровує CALC1:MSG2 / зібраний PART (gzip усередині). */
    private fun decryptPackedFor(chatId: Long, payload: ByteArray): String? {
        val key = conversationKeyFor(chatId) ?: return null
        return Crypto.decryptPacked(key, payload)
    }


    // ================= RATCHET-СЕСІЇ І FORWARD SECRECY (0.3) =================
    // Стан сесії зберігається зашифрованим майстер-ключем у prefs.
    // Розшифрований текст кешується так само: ключ повідомлення видаляється
    // після читання (forward secrecy), а історія має лишатись читабельною.

    private fun loadSession(chatId: Long): ChatSession? {
        if (sessionCache.containsKey(chatId)) return sessionCache[chatId]
        val mk = masterKey
        val raw = prefs.getString("session_$chatId", null)
        val session = if (mk != null && raw != null) {
            Crypto.unb64(raw)?.let { Crypto.aesGcmDecrypt(mk, it) }
                ?.let { ChatSession.deserialize(String(it, Charsets.UTF_8)) }
        } else null
        sessionCache[chatId] = session
        return session
    }

    private fun saveSession(chatId: Long, session: ChatSession) {
        sessionCache[chatId] = session
        val mk = masterKey ?: return
        val wrapped = Crypto.aesGcmEncrypt(
            mk, session.serialize().toByteArray(Charsets.UTF_8)
        )
        prefs.edit().putString("session_$chatId", Crypto.b64(wrapped)).apply()
    }

    /** Видаляє стан сесії і кеш розшифрованого тексту цього чату. */
    private fun deleteSessionState(chatId: Long) {
        sessionCache[chatId]?.wipeSecrets()
        sessionCache.remove(chatId)
        pendingTexts.remove(chatId)
        val editor = prefs.edit().remove("session_$chatId")
        for (k in prefs.all.keys) {
            if (k.startsWith("plain_${chatId}_")) editor.remove(k)
        }
        editor.apply()
    }

    private fun plainCacheKey(payload: ByteArray): String =
        Crypto.sha256(payload).take(12).joinToString("") { "%02x".format(it) }

    private fun cachePlain(chatId: Long, payload: ByteArray, text: String) {
        val mk = masterKey ?: return
        val wrapped = Crypto.aesGcmEncrypt(mk, text.toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString("plain_${chatId}_${plainCacheKey(payload)}", Crypto.b64(wrapped))
            .apply()
    }

    private fun cachedPlain(chatId: Long, payload: ByteArray): String? {
        val mk = masterKey ?: return null
        val raw = prefs.getString("plain_${chatId}_${plainCacheKey(payload)}", null)
            ?: return null
        val bytes = Crypto.unb64(raw)?.let { Crypto.aesGcmDecrypt(mk, it) } ?: return null
        return String(bytes, Charsets.UTF_8)
    }

    /**
     * Розшифровує CALC2 payload через ratchet-сесію. Спочатку кеш (ключ
     * повідомлення вже видалено після першого читання), інакше — сесія,
     * після чого стан зберігається, а текст кешується.
     */
    private fun decryptV2For(chatId: Long, payload: ByteArray): String? {
        cachedPlain(chatId, payload)?.let { return it }
        val session = loadSession(chatId) ?: return null
        if (!session.established) return null
        return try {
            val gz = session.decrypt(payload)
            saveSession(chatId, session)
            val text = Crypto.gunzip(gz)?.let { String(it, Charsets.UTF_8) }
            if (text != null) cachePlain(chatId, payload, text)
            text
        } catch (e: Exception) {
            // Дубль, чужа/скинута сесія або підміна: ключів для цього вже немає.
            saveSession(chatId, session)
            null
        }
    }

    private fun sessionEstablished(chatId: Long): Boolean =
        loadSession(chatId)?.established == true

    /**
     * Встановлює захищену сесію чату: генерує наш ефемерний ключ і надсилає
     * CALC2:INIT співрозмовнику. Коли прийде його INIT, сесія запрацює.
     * forceResend — ручна кнопка «Надіслати запит повторно»: працює завжди,
     * навіть якщо сесія у нас уже established (співрозмовник міг свій стан
     * втратити і чекає саме наш INIT).
     */
    private fun ensureSessionInit(chat: TdApi.Chat, forceResend: Boolean = false) {
        val peer = peerKey(chat.id) ?: return
        val myPub = identityPublicCompressed ?: return
        val priv = identityPrivate ?: return
        var session = loadSession(chat.id)
        if (session == null || !session.peerIdentityPublic.contentEquals(peer)) {
            session = ChatSession(peer)
        }
        session.ensureMyEphemeral()
        if (session.peerEphemeralPublic != null) session.tryEstablish(priv, myPub)
        saveSession(chat.id, session)
        if (session.established && !forceResend) {
            flushPendingText(chat)
            if (screen == "chat" && currentChat?.id == chat.id) renderChatBanner(chat)
            return
        }
        if (!session.shouldSendInit(System.currentTimeMillis(), forceResend)) return
        sendInitMessage(chat.id, session)
    }

    /** Надсилає наш CALC2:INIT у чат (за id, без потреби в об'єкті Chat). */
    private fun sendInitMessage(chatId: Long, session: ChatSession) {
        val myPub = identityPublicCompressed ?: return
        session.ensureMyEphemeral()
        if (!sendingInitChats.add(chatId)) return
        val wire = "CALC2:INIT:" + Crypto.b64(myPub) + ":" +
            Crypto.b64(session.myEphemeralPublic!!)
        val content = TdApi.InputMessageText(
            TdApi.FormattedText(wire, emptyArray()), null, true
        )
        send(TdApi.SendMessage(chatId, null, null, null, null, content)) { r ->
            sendingInitChats.remove(chatId)
            when (r) {
                is TdApi.Message -> {
                    // Стан міг змінитись, поки INIT летів: пишемо в актуальний.
                    val current = loadSession(chatId) ?: session
                    current.markInitSent(System.currentTimeMillis())
                    saveSession(chatId, current)
                    touchActivity(chatId, r.date.toLong())
                    if (messages.none { it.id == r.id } &&
                        screen == "chat" && currentChat?.id == chatId
                    ) {
                        messages.add(r)
                        ui.post { renderMessages(true) }
                    }
                    if (screen == "chat" && currentChat?.id == chatId) {
                        currentChat?.let { renderChatBanner(it) }
                    }
                }
                is TdApi.Error -> toast(tr("Не вдалося встановити сесію: ") + ukError(r))
            }
        }
    }

    /**
     * Вхідний CALC2:INIT. Рішення (відповідати / перевстановити / ігнорувати
     * старий) приймає ChatSession.processPeerInit; тут — зберігання ключа,
     * відповідь своїм INIT і UI. Відповідаємо навіть якщо сесія у нас уже
     * established і initSent=true: співрозмовник міг не отримати наш INIT
     * (був у фоні/заблокований) — у 0.3 це був глухий кут.
     */
    private fun handleInit(chatId: Long, init: Parsed.Init, dateSec: Long, messageId: Long = 0) {
        val myPub = identityPublicCompressed ?: return
        val priv = identityPrivate ?: return
        if (init.identity.contentEquals(myPub)) return
        val expiredAt = prefs.getLong("keyExpiredAt_$chatId", 0)
        if (expiredAt > 0 && dateSec in 1..expiredAt) return
        val oldPeer = peerKey(chatId)
        if (oldPeer == null || !oldPeer.contentEquals(init.identity)) {
            // Новий основний ключ: storePeerKey скине сесію і звірку.
            if (!storePeerKey(chatId, init.identity, dateSec)) return
        }
        var session = loadSession(chatId)
        if (session == null || !session.peerIdentityPublic.contentEquals(init.identity)) {
            session = ChatSession(init.identity)
        }
        val outcome = session.processPeerInit(
            init.ephemeral, messageId, dateSec, priv, myPub,
            System.currentTimeMillis()
        )
        if (outcome.action == "ignored-old") return
        saveSession(chatId, session)
        previewCache.remove(chatId)
        if (outcome.shouldSendInit) sendInitMessage(chatId, session)
        val chat = chats[chatId] ?: currentChat?.takeIf { it.id == chatId }
        if (outcome.establishedNow) {
            toast(tr("Захищену сесію встановлено."))
            if (chat != null) flushPendingText(chat)
        }
        if (screen == "chat" && currentChat?.id == chatId) {
            currentChat?.let { renderChatBanner(it) }
        } else maybeRefreshChats()
    }

    /**
     * Відновлення сесії чату без глухого кута: ключ звірений, а сесії немає —
     * шукаємо INIT співрозмовника в недавній історії (не тільки останнє
     * повідомлення) і обробляємо; якщо INIT немає — надсилаємо свій.
     * Викликається при розблокуванні, поверненні з фону й відкритті чату.
     */
    private fun recoverChatSession(chat: TdApi.Chat) {
        if (!unlocked || !authReady) return
        if (peerKey(chat.id) == null || !peerVerified(chat.id)) return
        if (sessionEstablished(chat.id)) return
        val now = System.currentTimeMillis()
        if (now - (lastRecoverAtMs[chat.id] ?: 0) < 10_000) return
        if (!recoveringChats.add(chat.id)) return
        lastRecoverAtMs[chat.id] = now
        send(TdApi.GetChatHistory(chat.id, 0, 0, 50, false)) { r ->
            recoveringChats.remove(chat.id)
            if (r is TdApi.Messages) {
                // Найновіший вхідний INIT і найновіший ключ — окремо:
                // INIT міг бути не останнім повідомленням у чаті.
                var newestInit: Pair<TdApi.Message, Parsed.Init>? = null
                var newestKey: Pair<TdApi.Message, Parsed.Key>? = null
                for (m in r.messages) {
                    if (m.isOutgoing) continue
                    when (val parsed = parseMessage(m)) {
                        is Parsed.Init ->
                            if (newestInit == null || m.id > newestInit!!.first.id)
                                newestInit = m to parsed
                        is Parsed.Key ->
                            if (newestKey == null || m.id > newestKey!!.first.id)
                                newestKey = m to parsed
                        else -> { }
                    }
                }
                newestKey?.let { (m, parsed) ->
                    if (peerKey(chat.id)?.contentEquals(parsed.key) != true)
                        storePeerKey(chat.id, parsed.key, m.date.toLong())
                }
                newestInit?.let { (m, parsed) ->
                    handleInit(chat.id, parsed, m.date.toLong(), m.id)
                }
            }
            // INIT не знайшовся або не допоміг — надсилаємо свій запит.
            if (!sessionEstablished(chat.id)) ensureSessionInit(chat)
            if (screen == "chat" && currentChat?.id == chat.id) renderChatBanner(chat)
        }
    }

    /** Відновлення сесій усіх звірених особистих чатів без сесії. */
    private fun recoverAllSessions() {
        if (!unlocked || !authReady) return
        for (chat in chats.values.toList()) {
            if (chat.type is TdApi.ChatTypePrivate) recoverChatSession(chat)
        }
    }

    /** Надсилає текст, який чекав встановлення сесії. */
    private fun flushPendingText(chat: TdApi.Chat) {
        val text = pendingTexts[chat.id] ?: return
        if (!peerVerified(chat.id) || !sessionEstablished(chat.id)) return
        pendingTexts.remove(chat.id)
        sendEncrypted(chat, text)
    }

    private fun previewText(chat: TdApi.Chat): String {
        val m = chat.lastMessage ?: return ""
        previewCache[chat.id]?.let { if (it.first == m.id) return it.second }
        val text = try {
            when (val p = parseMessage(m)) {
                is Parsed.Key -> if (m.isOutgoing) tr("🔑 Ваш ключ надіслано") else tr("🔑 Ключ отримано")
                is Parsed.Encrypted -> decryptFor(chat.id, p.payload) ?: tr("🔒 Зашифроване повідомлення")
                is Parsed.Encrypted2 -> decryptPackedFor(chat.id, p.payload) ?: tr("🔒 Зашифроване повідомлення")
                is Parsed.Part -> tr("🔒 Зашифроване повідомлення (частинами)")
                is Parsed.Init -> tr("🔑 Встановлення захищеної сесії")
                is Parsed.EncryptedV2 -> decryptV2For(chat.id, p.payload)
                    ?: tr("🔒 Зашифроване повідомлення")
                is Parsed.PartV2 -> tr("🔒 Зашифроване повідомлення (частинами)")
                is Parsed.Plain -> p.text
                is Parsed.Media -> tr("[медіа]")
            }
        } catch (e: Exception) {
            ""
        }
        previewCache[chat.id] = m.id to text
        return text
    }

    private fun fmtTime(unixSec: Int): String {
        if (unixSec <= 0) return ""
        val date = Date(unixSec * 1000L)
        val today = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
        val day = SimpleDateFormat("yyyyMMdd", Locale.US).format(date)
        return if (today == day) SimpleDateFormat("HH:mm", Locale.US).format(date)
        else SimpleDateFormat("dd.MM", Locale.US).format(date)
    }

    private fun avatarColor(id: Long): Int {
        val palette = intArrayOf(
            Color.parseColor("#2E8B84"), Color.parseColor("#3E6AE1"),
            Color.parseColor("#B5533C"), Color.parseColor("#6B7F3E"),
            Color.parseColor("#7A4E9E"), Color.parseColor("#A63D63")
        )
        return palette[((id % palette.size) + palette.size).toInt() % palette.size]
    }


    // ================= БУФЕР ОБМІНУ (0.2) =================

    private fun copyToClipboard(label: String, text: String, what: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast(trf("%s скопійовано. Буфер очиститься за хвилину.", what))
        // Автоочищення: тільки якщо в буфері досі саме наш код.
        ui.postDelayed({
            try {
                val cur = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
                if (cur == text) cm.setPrimaryClip(ClipData.newPlainText("", ""))
            } catch (e: Exception) { }
        }, 60_000)
    }

    private fun clipboardText(): String {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return try {
            cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() ?: ""
        } catch (e: Exception) { "" }
    }

    // ================= ТЕРМІН ДІЇ КОДУ ЧАТУ (0.2) =================

    private fun keyExpiryDays(): Int = prefs.getInt("keyExpiryDays", 0)

    private fun lastActivitySec(chat: TdApi.Chat): Long {
        val stored = prefs.getLong("lastActivity_${chat.id}", 0)
        val lastMsg = (chat.lastMessage?.date ?: 0).toLong()
        return maxOf(stored, lastMsg)
    }

    private fun touchActivity(chatId: Long, dateSec: Long) {
        if (dateSec <= 0) return
        if (dateSec > prefs.getLong("lastActivity_$chatId", 0)) {
            prefs.edit().putLong("lastActivity_$chatId", dateSec).apply()
        }
    }

    private fun chatKeyExpired(chat: TdApi.Chat): Boolean {
        if (peerKey(chat.id) == null) return false
        return Crypto.isChatKeyExpired(
            lastActivitySec(chat),
            prefs.getLong("keyExpiryEnabledAt", 0),
            keyExpiryDays(),
            System.currentTimeMillis() / 1000
        )
    }

    /** Перевірка всіх чатів після розблокування/завантаження списку. */
    private fun checkExpiredChats() {
        if (keyExpiryDays() <= 0 || !authReady) return
        for (chat in chats.values.toList()) {
            if (chat.type is TdApi.ChatTypePrivate && chatKeyExpired(chat)) {
                expireChatKey(chat, fromOpen = false)
            }
        }
    }

    /**
     * Код чату прострочено: скидаємо ключ і звірку, видаляємо зашифровані
     * повідомлення (CALC1:*) цього чату з revoke, наскільки дозволяє Telegram.
     * Звичайні відкриті повідомлення й інші чати не чіпаємо.
     */
    private fun expireChatKey(chat: TdApi.Chat, fromOpen: Boolean, manual: Boolean = false) {
        if (!expiryDeleting.add(chat.id)) return
        val nowSec = System.currentTimeMillis() / 1000
        prefs.edit()
            .remove("peerKey_${chat.id}")
            .remove("peerVerified_${chat.id}")
            .putLong("keyExpiredAt_${chat.id}", nowSec)
            .putBoolean("keyResetManual_${chat.id}", manual)
            .apply()
        peerKeyCache[chat.id] = null
        convKeyCache.remove(chat.id)
        previewCache.remove(chat.id)
        deleteSessionState(chat.id)
        if (fromOpen) {
            showLoading(
                if (manual) tr("Видаляю зашифровані повідомлення і код чату…")
                else tr("Код цього чату прострочено. Видаляю зашифровані повідомлення…"),
                if (manual) tr("Завершення розмови") else tr("Термін дії коду")
            )
        }
        collectAndDeleteCalcMessages(chat.id, 0, 0) { deleted, failed ->
            expiryDeleting.remove(chat.id)
            if (fromOpen && screen == "loading") {
                openChat(chat)
            } else if (screen == "chats") {
                maybeRefreshChats()
            }
            toast(
                (if (manual) trf("Розмову завершено: видалено зашифрованих повідомлень: %s", deleted)
                else trf("Код чату «%s» прострочено: видалено зашифрованих ", chat.title) +
                    trf("повідомлень: %s", deleted)) +
                    if (failed > 0) trf(", не вдалося видалити: %s", failed) else ""
            )
        }
    }

    /** Ручне завершення розмови: видалити зашифровані повідомлення і код. */
    private fun confirmDeleteChatKey(chat: TdApi.Chat) {
        AlertDialog.Builder(this)
            .setTitle(tr("Видалити повідомлення і код?"))
            .setMessage(
                tr("Будуть видалені тільки зашифровані повідомлення цього чату ") +
                    tr("(для обох, наскільки дозволяє Telegram) і скинуто ключ ") +
                    tr("співрозмовника. Звичайні відкриті повідомлення не чіпаються.\n\n") +
                    tr("Після цього відправка буде заблокована, доки ви знову ") +
                    tr("не обміняєтесь ключами. Дію не можна скасувати.")
            )
            .setPositiveButton(tr("Видалити")) { _, _ ->
                currentChat = chat
                expireChatKey(chat, fromOpen = true, manual = true)
            }
            .setNegativeButton(tr("Скасувати"), null)
            .show()
    }

    /** Сканує історію порціями і видаляє тільки CALC1:* повідомлення. */
    private fun collectAndDeleteCalcMessages(
        chatId: Long, fromMessageId: Long, scanned: Int,
        done: (deleted: Int, failed: Int) -> Unit
    ) {
        // Верхня межа скану, щоб не вішати застосунок на величезній історії.
        if (scanned >= 1000) { done(0, 0); return }
        send(TdApi.GetChatHistory(chatId, fromMessageId, 0, 100, false)) { r ->
            if (r !is TdApi.Messages || r.messages.isEmpty()) { done(0, 0); return@send }
            val batch = r.messages.toList()
            val calcIds = batch.filter { m ->
                val c = m.content
                c is TdApi.MessageText && isCalcWire(c.text.text.trim())
            }.map { it.id }
            val oldest = batch.minByOrNull { it.id }?.id ?: 0
            val next: (Int, Int) -> Unit = { d, f ->
                if (batch.size < 100 || oldest == 0L) done(d, f)
                else collectAndDeleteCalcMessages(chatId, oldest, scanned + batch.size) { d2, f2 ->
                    done(d + d2, f + f2)
                }
            }
            if (calcIds.isEmpty()) {
                next(0, 0)
            } else {
                send(TdApi.DeleteMessages(chatId, calcIds.toLongArray(), true)) { dr ->
                    if (dr is TdApi.Error) {
                        // Revoke міг не пройти (чужі повідомлення): пробуємо тільки для себе.
                        send(TdApi.DeleteMessages(chatId, calcIds.toLongArray(), false)) { dr2 ->
                            if (dr2 is TdApi.Error) next(0, calcIds.size)
                            else next(calcIds.size, 0)
                        }
                    } else next(calcIds.size, 0)
                }
            }
        }
    }

    // ================= СПИСОК ОСОБИСТИХ ЧАТІВ =================

    private fun loadChats() {
        // Тільки один раз за сесію: далі список тримають у актуальності апдейти TDLib.
        // Повторні повні завантаження під час синхронізації забивали UI-потік.
        if (chatsLoadStarted) return
        chatsLoadStarted = true
        send(TdApi.GetChats(TdApi.ChatListMain(), 100)) { result ->
            if (result is TdApi.Chats) {
                val ids = result.chatIds.toList()
                if (ids.isEmpty()) { chatsLoaded = true; maybeRefreshChats(); return@send }
                var pending = ids.size
                for (id in ids) {
                    send(TdApi.GetChat(id)) { r ->
                        if (r is TdApi.Chat && r.type is TdApi.ChatTypePrivate) {
                            chats[r.id] = r
                            // Ключ співрозмовника міг прийти останнім повідомленням.
                            val lm = r.lastMessage
                            if (lm != null && !lm.isOutgoing) {
                                when (val p = parseMessage(lm)) {
                                    is Parsed.Key -> storePeerKey(r.id, p.key, lm.date.toLong())
                                    is Parsed.Init -> handleInit(r.id, p, lm.date.toLong(), lm.id)
                                    else -> { }
                                }
                            }
                        }
                        pending--
                        if (pending == 0) {
                            chatsLoaded = true
                            maybeRefreshChats()
                            checkExpiredChats()
                            scanPeerKeys()
                            recoverAllSessions()
                        }
                    }
                }
            } else if (result is TdApi.Error) {
                chatsLoadStarted = false
                status(ukError(result))
            }
        }
    }

    /**
     * Для чатів без збереженого ключа шукаємо CALC1:KEY / CALC2:INIT в останніх
     * повідомленнях. Найновіший ключ і найновіший INIT — окремо: INIT міг бути
     * не останнім службовим повідомленням. force — перескан при розблокуванні.
     */
    private fun scanPeerKeys(force: Boolean = false) {
        if (keysScanned && !force) return
        keysScanned = true
        val targets = chats.values.filter { peerKey(it.id) == null }.take(50)
        for (chat in targets) {
            send(TdApi.GetChatHistory(chat.id, 0, 0, 30, false)) { r ->
                if (r is TdApi.Messages) {
                    var newestInit: Pair<TdApi.Message, Parsed.Init>? = null
                    var newestKey: Pair<TdApi.Message, Parsed.Key>? = null
                    for (m in r.messages) {
                        if (m.isOutgoing) continue
                        when (val parsed = parseMessage(m)) {
                            is Parsed.Init ->
                                if (newestInit == null || m.id > newestInit!!.first.id)
                                    newestInit = m to parsed
                            is Parsed.Key ->
                                if (newestKey == null || m.id > newestKey!!.first.id)
                                    newestKey = m to parsed
                            else -> { }
                        }
                    }
                    newestKey?.let { (m, parsed) ->
                        if (storePeerKey(chat.id, parsed.key, m.date.toLong()))
                            maybeRefreshChats()
                    }
                    newestInit?.let { (m, parsed) ->
                        handleInit(chat.id, parsed, m.date.toLong(), m.id)
                    }
                }
            }
        }
    }

    private val refreshChatsRunnable = Runnable {
        refreshScheduled = false
        if (screen == "chats" && unlocked) renderChatRows()
    }

    /**
     * Коалесценція: сотні апдейтів синхронізації зливаються в одне
     * перемальовування ТІЛЬКИ рядків через 500 мс. Заголовок і пошук
     * не перебудовуються, дотики не губляться.
     */
    private fun maybeRefreshChats() {
        if (screen != "chats" || !unlocked || refreshScheduled) return
        refreshScheduled = true
        ui.postDelayed(refreshChatsRunnable, 500)
    }

    private fun chatOrder(chat: TdApi.Chat): Long {
        val pos = chat.positions.firstOrNull { it.list is TdApi.ChatListMain }
        return pos?.order ?: ((chat.lastMessage?.date ?: 0).toLong())
    }

    private fun showChats() {
        if (!unlocked) return
        screen = "chats"
        setSecure(true)
        root.removeAllViews()
        root.setBackgroundColor(bg)
        root.setPadding(dp(16), dp(16), dp(16), dp(10))
        statusView = null

        val header = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        header.addView(label(tr("Особисті чати"), 24f, fg, bold = true).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        header.addView(iconButton("⚙", tr("Безпека")) { showSecurity() })
        header.addView(iconButton("🔒", tr("Заблокувати зараз")) { lockNow() })
        root.addView(header)

        val search = field(tr("Пошук"), InputType.TYPE_CLASS_TEXT).apply {
            setText(searchQuery)
            setSelection(searchQuery.length)
            addTextChangedListener(object : TextWatcher {
                override fun afterTextChanged(s: Editable?) {
                    val q = s?.toString() ?: ""
                    if (q != searchQuery) { searchQuery = q; renderChatRows() }
                }
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            })
        }
        root.addView(search)

        chatsLoadingBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(chatsLoadingBox)
        if (!chatsLoaded) chatsLoadingBox!!.addView(loadingRow(tr("Завантажую чати…")))

        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            ).apply { topMargin = dp(8) }
        }
        val rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        rows.tag = "chatRows"
        chatRowsBox = rows
        scroll.addView(rows)
        root.addView(scroll)
        renderChatRows()
    }

    private fun iconButton(txt: String, desc: String, onClick: () -> Unit) =
        Button(this).apply {
            text = txt; textSize = 18f; isAllCaps = false
            contentDescription = desc
            setTextColor(fg); background = ripple(rounded(card, 14), 14)
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(48)).apply {
                marginStart = dp(8)
            }
            setOnClickListener { onClick() }
        }

    private fun renderChatRows() {
        val rows = chatRowsBox ?: root.findViewWithTag<LinearLayout>("chatRows") ?: return
        if (rows.parent == null) return
        chatsLoadingBox?.let { box ->
            if (box.parent != null) {
                box.removeAllViews()
                if (!chatsLoaded) box.addView(loadingRow(tr("Завантажую чати…")))
            }
        }
        rows.removeAllViews()
        val list = chats.values.toList()
            .filter { it.type is TdApi.ChatTypePrivate }
            .filter { searchQuery.isBlank() || it.title.contains(searchQuery, ignoreCase = true) }
            .sortedByDescending { chatOrder(it) }
        if (list.isEmpty()) {
            rows.addView(label(
                if (!chatsLoaded) tr("Список ще завантажується, зачекайте кілька секунд.")
                else tr("Особистих чатів немає. Групи й канали тут не показуються."),
                14f, muted
            ).apply { setPadding(dp(4), dp(16), dp(4), 0) })
            return
        }
        for (chat in list) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(6), dp(10), dp(6), dp(10))
                isClickable = true
                isFocusable = true
                background = ripple(null, 12)
                setOnClickListener { openChat(chat) }
            }
            val initial = chat.title.trim().firstOrNull()?.uppercase() ?: "?"
            row.addView(TextView(this).apply {
                text = initial; textSize = 20f; setTextColor(Color.WHITE)
                gravity = Gravity.CENTER; background = oval(avatarColor(chat.id))
                layoutParams = LinearLayout.LayoutParams(dp(52), dp(52))
            })
            val mid = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    .apply { marginStart = dp(12) }
            }
            val titleRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            titleRow.addView(label(chat.title.ifBlank { tr("Без назви") }, 17f, fg, bold = true).apply {
                maxLines = 1
            })
            val verified = peerKey(chat.id) != null && peerVerified(chat.id)
            titleRow.addView(label(if (verified) "  🔒" else "  ⚠", 13f,
                if (verified) teal else amber))
            mid.addView(titleRow)
            mid.addView(label(previewText(chat), 14f, muted).apply {
                maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END
            })
            row.addView(mid)
            val right = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL; gravity = Gravity.END
            }
            right.addView(label(fmtTime(chat.lastMessage?.date ?: 0), 12f, muted))
            if (chat.unreadCount > 0) {
                right.addView(TextView(this).apply {
                    text = chat.unreadCount.toString(); textSize = 12f
                    setTextColor(Color.WHITE); gravity = Gravity.CENTER
                    background = rounded(teal, 12)
                    setPadding(dp(8), dp(1), dp(8), dp(1))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(4) }
                })
            }
            row.addView(right)
            rows.addView(row)
        }
    }

    // ================= ЧАТ =================

    private fun openChat(chat: TdApi.Chat) {
        if (chatKeyExpired(chat)) {
            currentChat = chat
            expireChatKey(chat, fromOpen = true)
            return
        }
        currentChat = chat
        screen = "chat"
        setSecure(true)
        root.removeAllViews()
        root.setBackgroundColor(bg)
        root.setPadding(dp(12), dp(12), dp(12), dp(10))
        statusView = null

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(iconButton("‹", tr("Назад")) { showChats() })
        val titleBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                .apply { marginStart = dp(10) }
        }
        titleBox.addView(label(chat.title.ifBlank { tr("Без назви") }, 18f, fg, bold = true).apply {
            maxLines = 1
        })
        val verified = peerKey(chat.id) != null && peerVerified(chat.id)
        titleBox.addView(label(
            when {
                verified -> tr("🔒 ключ звірено")
                peerKey(chat.id) != null -> tr("⚠ ключ не звірено")
                else -> tr("⚠ немає ключа співрозмовника")
            },
            12f, if (verified) teal else amber
        ))
        header.addView(titleBox)
        header.addView(iconButton("🔑", tr("Ключ і перевірка")) { showKeyScreen(chat) })
        header.addView(iconButton("🗑", tr("Видалити повідомлення і код")) {
            confirmDeleteChatKey(chat)
        })
        root.addView(header)

        chatBannerBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(chatBannerBox)
        renderChatBanner(chat)

        msgScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            ).apply { topMargin = dp(6) }
        }
        msgBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(2), dp(6), dp(2), dp(6))
        }
        msgScroll!!.addView(msgBox)
        root.addView(msgScroll)

        val inputRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        }
        val input = field(tr("Повідомлення"), InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                .apply { topMargin = 0 }
            maxLines = 4
        }
        inputRow.addView(input)
        inputRow.addView(Button(this).apply {
            text = "➤"; textSize = 18f; isAllCaps = false
            setTextColor(Color.WHITE); background = oval(teal)
            layoutParams = LinearLayout.LayoutParams(dp(52), dp(52)).apply { marginStart = dp(8) }
            setOnClickListener {
                val text = input.text.toString().trim()
                if (text.isNotEmpty() && sendEncrypted(chat, text)) input.setText("")
            }
        })
        root.addView(inputRow)

        messages = mutableListOf()
        historyLoading = true
        renderMessages(false)
        loadHistory(chat.id, 0)
    }

    private fun renderChatBanner(chat: TdApi.Chat) {
        val box = chatBannerBox ?: return
        box.removeAllViews()
        val hasKey = peerKey(chat.id) != null
        val verified = hasKey && peerVerified(chat.id)
        if (sendingPartsChatId == chat.id && sendingPartsText != null) {
            box.addView(loadingRow(sendingPartsText!!))
        }
        if (verified && sessionEstablished(chat.id)) return
        if (verified) {
            val banner = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = rounded(Color.parseColor("#2A2113"), 14)
                setPadding(dp(14), dp(12), dp(14), dp(12))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(10) }
            }
            val initSent = loadSession(chat.id)?.initSent == true
            banner.addView(label(
                if (initSent)
                    // Стан ЧЕКАЮ_ВІДПОВІДЬ (docs/PROTOCOL-uk.md).
                    tr("Запит надіслано. Відкрийте цей чат у застосунку ") +
                        tr("співрозмовника — сесія встановиться сама. Якщо ") +
                        tr("відповіді немає, надішліть запит повторно. ") +
                        tr("Співрозмовнику потрібна версія 0.3 або новіша. ") +
                        tr("Повідомлення, написане зараз, стоїть у черзі і піде ") +
                        tr("саме, щойно застосунок співрозмовника відповість.")
                else
                    // Стан ЗВІРЕНО_НЕМАЄ_СЕСІЇ (docs/PROTOCOL-uk.md).
                    tr("Встановіть захищену сесію: натисніть кнопку нижче або ") +
                        tr("просто напишіть повідомлення — сесія встановиться ") +
                        tr("сама. Співрозмовнику потрібна версія 0.3 або новіша."),
                13f, amber
            ))
            banner.addView(button(
                if (initSent) tr("Надіслати запит повторно")
                else tr("Встановити захищену сесію"),
                teal
            ) {
                ensureSessionInit(chat, forceResend = true)
                toast(tr("Надсилаю запит на захищену сесію…"))
                renderChatBanner(chat)
            })
            box.addView(banner)
            return
        }
        val banner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(Color.parseColor("#2A2113"), 14)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        if (!hasKey) {
            val expired = prefs.getLong("keyExpiredAt_${chat.id}", 0) > 0
            val manualReset = prefs.getBoolean("keyResetManual_${chat.id}", false)
            banner.addView(label(
                if (expired && manualReset)
                    tr("Розмову завершено: зашифровані повідомлення і код видалено. ") +
                        tr("Щоб писати знову, обміняйтесь ключами — вручну іншим каналом ") +
                        tr("або кнопкою нижче.")
                else if (expired)
                    tr("Код цього чату прострочено, зашифровані повідомлення видалено. ") +
                        tr("Обміняйтесь ключами знову — вручну іншим каналом або кнопкою нижче. ") +
                        tr("Відправка заблокована до нового обміну.")
                else
                    // Стан НЕМАЄ_КЛЮЧА (docs/PROTOCOL-uk.md).
                    tr("Немає ключа співрозмовника. Обміняйтесь кодом ключа: ") +
                        tr("QR при зустрічі, вручну іншим каналом (кнопки нижче) ") +
                        tr("або службовим повідомленням у чат. Відкритим текстом ") +
                        tr("програма не надсилає ніколи."),
                13f, amber
            ))
            banner.addView(button(tr("Ввести код ключа вручну"), teal) { showKeyScreen(chat) })
            banner.addView(button(tr("Скопіювати мій код ключа"), card, fg) { copyMyKeyCode() })
            banner.addView(button(
                if (sendingKeyChatId == chat.id) tr("Надсилаю ключ…") else tr("Надіслати мій ключ у чат"),
                card, fg
            ) { sendMyKey(chat) })
        } else {
            banner.addView(label(
                // Стан КЛЮЧ_НЕ_ЗВІРЕНО (docs/PROTOCOL-uk.md).
                tr("Звірте відбиток цифрами особисто або іншим каналом ") +
                    tr("(не в цьому чаті) і підтвердіть. Доки ключ не звірений, ") +
                    tr("відправка заблокована."),
                13f, amber
            ))
            banner.addView(button(tr("Перевірити ключ"), teal) { showKeyScreen(chat) })
            banner.addView(button(tr("Надіслати мій ключ ще раз"), card, fg) { sendMyKey(chat) })
        }
        box.addView(banner)
    }

    private fun copyMyKeyCode() {
        val pub = identityPublicCompressed
        if (pub == null) { toast(tr("Ваш ключ ще не готовий.")); return }
        copyToClipboard(tr("код ключа"), Crypto.formatManualKeyCode(pub), tr("Код ключа"))
    }

    private fun sendMyKey(chat: TdApi.Chat) {
        if (identityPublicCompressed == null) { toast(tr("Ключ ще не готовий.")); return }
        if (sendingKeyChatId == chat.id) return
        sendingKeyChatId = chat.id
        if (screen == "chat") renderChatBanner(chat)
        toast(tr("Надсилаю ваш ключ у чат…"))
        val content = TdApi.InputMessageText(
            TdApi.FormattedText(myKeyMessage(), emptyArray()), null, true
        )
        send(TdApi.SendMessage(chat.id, null, null, null, null, content)) { r ->
            sendingKeyChatId = 0
            if (screen == "chat" && currentChat?.id == chat.id) renderChatBanner(chat)
            when (r) {
                is TdApi.Message -> {
                    touchActivity(chat.id, r.date.toLong())
                    if (messages.none { it.id == r.id }) {
                        messages.add(r)
                        if (screen == "chat") ui.post { renderMessages(true) }
                    }
                    toast(tr("Ваш ключ надіслано. Тепер потрібен ключ співрозмовника."))
                }
                is TdApi.Error -> toast(tr("Не надіслано: ") + ukError(r))
            }
        }
    }

    /** Повертає true, якщо повідомлення пішло в TDLib. */
    private fun sendEncrypted(chat: TdApi.Chat, text: String): Boolean {
        if (peerKey(chat.id) == null) {
            toast(tr("Немає ключа співрозмовника — відправка заблокована."))
            return false
        }
        if (!peerVerified(chat.id)) {
            toast(tr("Ключ не звірено — відправка заблокована. Відкрийте перевірку ключа (🔑)."))
            return false
        }
        if (text.length > Crypto.MAX_PLAIN_CHARS) {
            toast(trf("Текст завеликий: максимум %s символів ", Crypto.MAX_PLAIN_CHARS) +
                tr("в одному зашифрованому повідомленні. Розбийте його вручну."))
            return false
        }
        if (sendingPartsChatId == chat.id) {
            toast(tr("Зачекайте, попереднє повідомлення ще надсилається частинами."))
            return false
        }
        if (!Crypto.chachaAvailable()) {
            // Чесна видима помилка, без мовчазного відкату на AES.
            toast(tr("ChaCha20-Poly1305 недоступний на цьому пристрої — ") +
                tr("відправка заблокована, щоб не знижувати захист."))
            return false
        }
        val session = loadSession(chat.id)
        if (session == null || !session.established) {
            // Сесії ще немає: ставимо текст у чергу і встановлюємо сесію.
            // Щойно прийде INIT співрозмовника, повідомлення піде саме.
            pendingTexts[chat.id] = text
            ensureSessionInit(chat)
            toast(tr("Запит надіслано. Повідомлення стоїть у черзі і піде саме, ") +
                tr("щойно застосунок співрозмовника відповість. Відкрийте цей ") +
                tr("чат у його застосунку (версія 0.3 або новіша)."))
            return true
        }
        // gzip -> ratchet (ключ саме цього повідомлення) -> ChaCha20-Poly1305;
        // великий текст іде кількома CALC2:PART повідомленнями.
        val payload = try {
            session.encrypt(Crypto.gzip(text.toByteArray(Charsets.UTF_8)))
        } catch (e: Exception) {
            toast(tr("Не вдалося зашифрувати повідомлення."))
            return false
        }
        saveSession(chat.id, session)
        cachePlain(chat.id, payload, text)
        val wires = Crypto.packWireV2(payload)
        if (wires.size > 1) {
            sendingPartsChatId = chat.id
            sendingPartsText = trf("Надсилаю повідомлення частинами: 1 з %s…", wires.size)
            if (screen == "chat") renderChatBanner(chat)
        }
        sendWireSequential(chat, wires, 0)
        return true
    }

    private fun sendWireSequential(chat: TdApi.Chat, wires: List<String>, index: Int) {
        if (index >= wires.size) {
            sendingPartsChatId = 0
            sendingPartsText = null
            if (screen == "chat" && currentChat?.id == chat.id) renderChatBanner(chat)
            if (wires.size > 1) toast(trf("Повідомлення надіслано частинами (%s).", wires.size))
            return
        }
        if (wires.size > 1) {
            sendingPartsText = trf("Надсилаю повідомлення частинами: %s з %s…", index + 1, wires.size)
            if (screen == "chat" && currentChat?.id == chat.id) renderChatBanner(chat)
        }
        val content = TdApi.InputMessageText(
            TdApi.FormattedText(wires[index], emptyArray()), null, true
        )
        send(TdApi.SendMessage(chat.id, null, null, null, null, content)) { r ->
            when (r) {
                is TdApi.Message -> {
                    touchActivity(chat.id, r.date.toLong())
                    if (messages.none { it.id == r.id }) {
                        messages.add(r)
                        if (screen == "chat" && currentChat?.id == chat.id) {
                            ui.post { renderMessages(true) }
                        }
                    }
                    sendWireSequential(chat, wires, index + 1)
                }
                is TdApi.Error -> {
                    sendingPartsChatId = 0
                    sendingPartsText = null
                    if (screen == "chat" && currentChat?.id == chat.id) renderChatBanner(chat)
                    toast(
                        if (wires.size > 1)
                            trf("Не надіслано частину %s з %s: ", index + 1, wires.size) + ukError(r)
                        else tr("Не надіслано: ") + ukError(r)
                    )
                }
            }
        }
    }

    private fun loadHistory(chatId: Long, fromMessageId: Long) {
        if (fromMessageId == 0L) {
            historyLoading = true
            if (screen == "chat" && currentChat?.id == chatId) renderMessages(false)
        }
        send(TdApi.GetChatHistory(chatId, fromMessageId, 0, 50, false)) { result ->
            when (result) {
                is TdApi.Messages -> {
                    val fresh = result.messages.toList().reversed()
                    // Підхоплюємо ключ і INIT співрозмовника з історії: найновіші
                    // окремо, INIT міг бути не останнім службовим повідомленням.
                    var keyChanged = false
                    var newestInit: Pair<TdApi.Message, Parsed.Init>? = null
                    var newestKey: Pair<TdApi.Message, Parsed.Key>? = null
                    for (m in fresh) {
                        if (m.isOutgoing) continue
                        when (val parsed = parseMessage(m)) {
                            is Parsed.Init ->
                                if (newestInit == null || m.id > newestInit!!.first.id)
                                    newestInit = m to parsed
                            is Parsed.Key ->
                                if (newestKey == null || m.id > newestKey!!.first.id)
                                    newestKey = m to parsed
                            else -> { }
                        }
                    }
                    newestKey?.let { (m, parsed) ->
                        if (storePeerKey(chatId, parsed.key, m.date.toLong()))
                            keyChanged = true
                    }
                    newestInit?.let { (m, parsed) ->
                        handleInit(chatId, parsed, m.date.toLong(), m.id)
                    }
                    // Ключ звірений, а сесії досі немає і INIT в історії не
                    // допоміг — надсилаємо свій запит (з вікном від пінг-понгу).
                    if (fromMessageId == 0L && peerVerified(chatId) &&
                        !sessionEstablished(chatId)
                    ) {
                        (chats[chatId] ?: currentChat?.takeIf { it.id == chatId })
                            ?.let { ensureSessionInit(it) }
                    }
                    if (fromMessageId == 0L) messages = fresh.toMutableList()
                    else messages = (fresh.filter { f -> messages.none { it.id == f.id } } + messages)
                        .toMutableList()
                    historyLoading = false
                    if (screen == "chat" && currentChat?.id == chatId) {
                        ui.post {
                            if (keyChanged) currentChat?.let { openChat(it) }
                            else renderMessages(fromMessageId == 0L)
                        }
                    }
                    messages.lastOrNull()?.let {
                        send(TdApi.ViewMessages(chatId, longArrayOf(it.id), null, true))
                    }
                }
                is TdApi.Error -> {
                    historyLoading = false
                    if (screen == "chat" && currentChat?.id == chatId) renderMessages(false)
                    toast(tr("Не вдалося завантажити історію: ") + ukError(result))
                }
            }
        }
    }

    private fun onNewMessage(message: TdApi.Message) {
        touchActivity(message.chatId, message.date.toLong())
        val chat = chats[message.chatId]
        // Ключ/INIT співрозмовника обробляємо, навіть якщо чат не відкритий
        // і ще не підвантажився у список (особисті чати мають додатний id).
        if (!message.isOutgoing && message.chatId > 0 &&
            (chat == null || chat.type is TdApi.ChatTypePrivate)
        ) {
            when (val p = parseMessage(message)) {
                is Parsed.Key -> {
                    if (storePeerKey(message.chatId, p.key, message.date.toLong())) {
                        if (screen == "chat" && currentChat?.id == message.chatId) {
                            ui.post { currentChat?.let { openChat(it) } }
                        } else maybeRefreshChats()
                    }
                }
                is Parsed.Init -> handleInit(message.chatId, p, message.date.toLong(), message.id)
                else -> { }
            }
        }
        if (screen == "chat" && currentChat?.id == message.chatId && unlocked) {
            if (messages.none { it.id == message.id }) {
                messages.add(message)
                ui.post { renderMessages(true) }
                send(TdApi.ViewMessages(message.chatId, longArrayOf(message.id), null, true))
            }
        }
        maybeRefreshChats()
    }

    private fun renderMessages(scrollToBottom: Boolean) {
        val box = msgBox ?: return
        if (screen != "chat") return
        val chat = currentChat ?: return
        box.removeAllViews()
        if (historyLoading && messages.isEmpty()) {
            box.addView(loadingRow(tr("Завантажую історію чату…")))
        }
        if (messages.isNotEmpty()) {
            box.addView(Button(this).apply {
                text = tr("↑ Раніші повідомлення"); textSize = 13f; isAllCaps = false
                setTextColor(muted); background = rounded(card, 12)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { gravity = Gravity.CENTER_HORIZONTAL }
                setOnClickListener { loadHistory(chat.id, messages.first().id) }
            })
        }
        // Частини великого повідомлення групуємо за id: повний набір —
        // одна бульбашка з розшифрованим текстом, неповний — заглушка.
        val partGroups = HashMap<String, MutableList<Crypto.PartInfo>>()
        val partFirstMsg = HashMap<String, TdApi.Message>()
        for (m in messages) {
            val p = parseMessage(m)
            val info = when (p) {
                is Parsed.Part -> p.info
                is Parsed.PartV2 -> p.info
                else -> null
            }
            if (info != null) {
                val groupKey = (if (p is Parsed.PartV2) "v2:" else "v1:") + info.id
                partGroups.getOrPut(groupKey) { mutableListOf() }.add(info)
                if (!partFirstMsg.containsKey(groupKey)) partFirstMsg[groupKey] = m
            }
        }
        val renderedPartIds = HashSet<String>()
        for (m in messages) {
            when (val p = parseMessage(m)) {
                is Parsed.Key -> {
                    box.addView(label(
                        if (m.isOutgoing) tr("🔑 Ваш ключ надіслано") else tr("🔑 Ключ співрозмовника отримано"),
                        12f, muted
                    ).apply {
                        gravity = Gravity.CENTER
                        setPadding(0, dp(6), 0, dp(6))
                    })
                }
                is Parsed.Encrypted -> {
                    val text = decryptFor(chat.id, p.payload)
                    if (text != null) addBubble(box, text, m.isOutgoing, "🔒 " + fmtTime(m.date))
                    else addBubble(box, tr("🔒 Не вдалося розшифрувати"), m.isOutgoing, fmtTime(m.date))
                }
                is Parsed.Encrypted2 -> {
                    val text = decryptPackedFor(chat.id, p.payload)
                    if (text != null) addBubble(box, text, m.isOutgoing, "🔒 " + fmtTime(m.date))
                    else addBubble(box, tr("🔒 Не вдалося розшифрувати"), m.isOutgoing, fmtTime(m.date))
                }
                is Parsed.Part -> {
                    val groupKey = "v1:" + p.info.id
                    if (!renderedPartIds.add(groupKey)) continue
                    val group = partGroups[groupKey] ?: listOf(p.info)
                    val assembled = Crypto.assembleParts(group)
                    val first = partFirstMsg[groupKey] ?: m
                    val text = assembled?.let { b64 ->
                        Crypto.unb64(b64)?.let { decryptPackedFor(chat.id, it) }
                    }
                    when {
                        text != null ->
                            addBubble(box, text, first.isOutgoing, "🔒 " + fmtTime(first.date))
                        assembled != null ->
                            addBubble(box, tr("🔒 Не вдалося розшифрувати"), first.isOutgoing, fmtTime(first.date))
                        else -> addBubble(
                            box,
                            tr("🔒 Частина зашифрованого повідомлення ") +
                                trf("(%s з %s)…", group.map { it.index }.distinct().size, p.info.total),
                            first.isOutgoing, fmtTime(first.date)
                        )
                    }
                }
                is Parsed.Init -> {
                    box.addView(label(
                        tr("🔑 Захищена сесія (forward secrecy)"),
                        12f, muted
                    ).apply {
                        gravity = Gravity.CENTER
                        setPadding(0, dp(6), 0, dp(6))
                    })
                }
                is Parsed.EncryptedV2 -> {
                    val text = decryptV2For(chat.id, p.payload)
                    if (text != null) addBubble(box, text, m.isOutgoing, "🔒 " + fmtTime(m.date))
                    else addBubble(
                        box,
                        tr("🔒 Не вдалося розшифрувати (ключ цього повідомлення ") +
                            tr("вже видалено або сесію скинуто)"),
                        m.isOutgoing, fmtTime(m.date)
                    )
                }
                is Parsed.PartV2 -> {
                    val groupKey = "v2:" + p.info.id
                    if (!renderedPartIds.add(groupKey)) continue
                    val group = partGroups[groupKey] ?: listOf(p.info)
                    val assembled = Crypto.assembleParts(group)
                    val first = partFirstMsg[groupKey] ?: m
                    val text = assembled?.let { b64 ->
                        Crypto.unb64(b64)?.let { decryptV2For(chat.id, it) }
                    }
                    when {
                        text != null ->
                            addBubble(box, text, first.isOutgoing, "🔒 " + fmtTime(first.date))
                        assembled != null ->
                            addBubble(box, tr("🔒 Не вдалося розшифрувати"), first.isOutgoing, fmtTime(first.date))
                        else -> addBubble(
                            box,
                            tr("🔒 Частина зашифрованого повідомлення ") +
                                trf("(%s з %s)…", group.map { it.index }.distinct().size, p.info.total),
                            first.isOutgoing, fmtTime(first.date)
                        )
                    }
                }
                is Parsed.Plain -> {
                    addBubble(box, p.text, m.isOutgoing, tr("⚠ не зашифровано · ") + fmtTime(m.date), warn = true)
                }
                is Parsed.Media -> {
                    addBubble(box, tr("[медіа не підтримується]"), m.isOutgoing, fmtTime(m.date))
                }
            }
        }
        if (scrollToBottom) {
            msgScroll?.post { msgScroll?.fullScroll(View.FOCUS_DOWN) }
        }
    }

    private fun addBubble(
        box: LinearLayout, text: String, mine: Boolean, meta: String, warn: Boolean = false
    ) {
        val bubble = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(if (mine) tealDark else cardIn, 16)
            setPadding(dp(12), dp(8), dp(12), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = if (mine) Gravity.END else Gravity.START
                topMargin = dp(4); bottomMargin = dp(4)
                marginStart = if (mine) dp(48) else 0
                marginEnd = if (mine) 0 else dp(48)
            }
        }
        bubble.addView(label(text, 16f, fg))
        bubble.addView(label(meta, 11f, if (warn) amber else muted).apply {
            gravity = Gravity.END
        })
        box.addView(bubble)
    }

    // ================= ПЕРЕВІРКА КЛЮЧА =================

    private fun qrBitmap(text: String, sizePx: Int): Bitmap? {
        val matrix = QrCode.encode(text) ?: return null
        val n = matrix.size
        val quiet = 2
        val cell = sizePx / (n + quiet * 2)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        canvas.drawColor(Color.WHITE)
        val paint = Paint().apply { color = Color.BLACK }
        for (y in 0 until n) for (x in 0 until n) {
            if (matrix[y][x]) {
                canvas.drawRect(
                    ((x + quiet) * cell).toFloat(), ((y + quiet) * cell).toFloat(),
                    ((x + quiet + 1) * cell).toFloat(), ((y + quiet + 1) * cell).toFloat(), paint
                )
            }
        }
        return bmp
    }

    private fun showKeyScreen(chat: TdApi.Chat) {
        screen = "key"
        val content = darkScreen(tr("Ключ чату"), chat.title)
        val myPub = identityPublicCompressed
        val peer = peerKey(chat.id)
        if (myPub == null) {
            content.addView(label(tr("Ваш ключ ще не готовий."), 14f, amber))
            content.addView(button(tr("Назад до чату"), card, fg) { openChat(chat) })
            return
        }
        val myCode = Crypto.formatManualKeyCode(myPub)

        content.addView(label(tr("Ваш код ключа (для передачі іншим каналом):"), 14f, muted))
        content.addView(label(myCode, 15f, fg, bold = true).apply {
            setTextIsSelectable(true)
            background = rounded(card, 14)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        })
        content.addView(button(tr("Скопіювати мій код ключа"), teal) { copyMyKeyCode() })
        content.addView(label(
            tr("⚠ Код у буфері обміну можуть бачити інші застосунки. ") +
                tr("Передайте його співрозмовнику іншим каналом і вставте у нього вручну — ") +
                tr("тоді в Telegram нічого зайвого не з'явиться. Код чутливий до великих/малих літер. ") +
                tr("Буфер очиститься за хвилину."),
            13f, amber
        ).apply { setPadding(0, dp(8), 0, 0) })

        content.addView(label(tr("Код ключа співрозмовника:"), 14f, muted).apply {
            setPadding(0, dp(18), 0, 0)
        })
        val peerField = field(
            tr("Введіть код ключа співрозмовника"),
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        ).apply { maxLines = 3 }
        content.addView(peerField)
        content.addView(button(tr("Вставити з буфера"), card, fg) {
            val t = clipboardText()
            if (t.isBlank()) status(tr("Буфер обміну порожній."))
            else { peerField.setText(t); status(null) }
        })
        content.addView(button(tr("Зберегти код співрозмовника"), teal) {
            val raw = peerField.text.toString()
            val key = Crypto.parseManualKeyCode(raw)
            when {
                raw.isBlank() -> status(tr("Введіть або вставте код ключа співрозмовника."))
                key == null -> status(
                    tr("Код не розпізнано: перевірте, що скопіювали весь код ") +
                        tr("(починається з K1-) і нічого не загубили по дорозі.")
                )
                key.contentEquals(myPub) -> status(tr("Це ваш власний код, а не співрозмовника."))
                else -> {
                    storePeerKey(chat.id, key)
                    // Ручний обмін іншим каналом = ключ звірено.
                    prefs.edit()
                        .putBoolean("peerVerified_${chat.id}", true)
                        .remove("keyExpiredAt_${chat.id}")
                        .remove("keyResetManual_${chat.id}")
                        .apply()
                    previewCache.remove(chat.id)
                    toast(tr("Код збережено і позначено звіреним. Встановлюю захищену сесію…"))
                    ensureSessionInit(chat, forceResend = true)
                    showKeyScreen(chat)
                }
            }
        })

        if (peer == null) {
            content.addView(label(
                tr("Ключа співрозмовника ще немає. Попросіть його скопіювати свій код ") +
                    tr("і передати вам іншим каналом, або надішліть ключ у чат кнопкою нижче ") +
                    tr("(запасний варіант: у чаті з'явиться впізнаваний блок CALC1:KEY)."),
                14f, amber
            ).apply { setPadding(0, dp(14), 0, 0) })
        } else {
            val fp = Crypto.fingerprint(myPub, peer)
            content.addView(label(tr("Відбиток ключа розмови:"), 14f, muted).apply {
                setPadding(0, dp(16), 0, 0)
            })
            content.addView(label(fp, 28f, fg, bold = true).apply {
                gravity = Gravity.CENTER; setPadding(0, dp(8), 0, dp(8))
                setTextIsSelectable(true)
            })
            content.addView(button(tr("Скопіювати відбиток"), card, fg) {
                copyToClipboard(tr("відбиток ключа"), fp, tr("Відбиток"))
            })
            content.addView(label(
                tr("Звірте ці цифри зі співрозмовником особисто або іншим каналом ") +
                    tr("(не в цьому чаті). У нього на екрані ключа мають бути ті самі цифри."),
                13f, muted
            ).apply { setPadding(0, dp(8), 0, 0) })
            if (peerVerified(chat.id)) {
                if (!sessionEstablished(chat.id)) {
                    content.addView(button(tr("Надіслати запит повторно"), teal) {
                        ensureSessionInit(chat, forceResend = true)
                        toast(tr("Надсилаю запит на захищену сесію…"))
                    })
                }
                content.addView(label(
                    if (sessionEstablished(chat.id))
                        tr("🔒 Ключ звірено, захищену сесію встановлено ") +
                            tr("(кожне повідомлення має власний ключ). Відправка дозволена.")
                    else
                        tr("🔒 Ключ звірено. Запит надіслано. Відкрийте цей чат у ") +
                            tr("застосунку співрозмовника (версія 0.3 або новіша) ") +
                            tr("або надішліть запит повторно."),
                    15f, teal
                ).apply { setPadding(0, dp(14), 0, 0) })
            } else {
                content.addView(button(tr("Ключ збігається"), teal) {
                    prefs.edit().putBoolean("peerVerified_${chat.id}", true).apply()
                    toast(tr("Ключ позначено звіреним. Встановлюю захищену сесію…"))
                    ensureSessionInit(chat, forceResend = true)
                    openChat(chat)
                })
            }
        }

        content.addView(label(tr("Ваш відкритий ключ (QR):"), 14f, muted).apply {
            setPadding(0, dp(18), 0, 0)
        })
        val bmp = qrBitmap(myKeyMessage(), dp(220))
        if (bmp != null) {
            content.addView(ImageView(this).apply {
                setImageBitmap(bmp)
                background = rounded(Color.WHITE, 16)
                setPadding(dp(10), dp(10), dp(10), dp(10))
                layoutParams = LinearLayout.LayoutParams(dp(240), dp(240)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL; topMargin = dp(10)
                }
            })
        }
        content.addView(button(
            if (sendingKeyChatId == chat.id) tr("Надсилаю ключ…") else tr("Надіслати мій ключ у чат (запасний варіант)"),
            card, fg
        ) { sendMyKey(chat) })
        content.addView(Button(this).apply {
            text = tr("🗑 Видалити повідомлення і код"); textSize = 16f; isAllCaps = false
            setTextColor(red)
            background = GradientDrawable().apply {
                setColor(Color.TRANSPARENT); cornerRadius = dp(14).toFloat()
                setStroke(dp(1), red)
            }
            setPadding(dp(16), dp(12), dp(16), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(16) }
            setOnClickListener { confirmDeleteChatKey(chat) }
        })
        content.addView(button(tr("Назад до чату"), card, fg) { openChat(chat) })
    }

    // ================= 0.4: ВЛАСНІ API-ДАНІ І ПРОКСІ =================

    private fun loadApiCredentials() {
        val mk = masterKey ?: return
        val raw = Crypto.unb64(prefs.getString("apiWrapped", "") ?: "") ?: return
        val plain = Crypto.aesGcmDecrypt(mk, raw) ?: return
        val parts = String(plain, Charsets.UTF_8).split("\n")
        if (parts.size == 2) {
            apiId = parts[0].toIntOrNull() ?: 0
            apiHash = parts[1]
        }
    }

    private fun storeApiCredentials(id: String, hash: String): Boolean {
        val mk = masterKey ?: return false
        prefs.edit().putString(
            "apiWrapped",
            Crypto.b64(Crypto.aesGcmEncrypt(mk, (id + "\n" + hash).toByteArray(Charsets.UTF_8)))
        ).apply()
        apiId = id.toInt()
        apiHash = hash
        return true
    }

    private fun loadProxyConfig() {
        val mk = masterKey ?: return
        val raw = Crypto.unb64(prefs.getString("proxyWrapped", "") ?: "") ?: return
        val plain = Crypto.aesGcmDecrypt(mk, raw) ?: return
        proxyConfig = ProxyConfig.deserialize(String(plain, Charsets.UTF_8))
    }

    private fun storeProxyConfig(cfg: ProxyConfig) {
        proxyConfig = cfg
        val mk = masterKey ?: return
        prefs.edit().putString(
            "proxyWrapped",
            Crypto.b64(Crypto.aesGcmEncrypt(mk, cfg.serialize().toByteArray(Charsets.UTF_8)))
        ).apply()
    }

    private fun tdProxy(cfg: ProxyConfig): TdApi.Proxy {
        val type: TdApi.ProxyType = when (cfg.type) {
            "mtproto" -> TdApi.ProxyTypeMtproto(cfg.password)
            "http" -> TdApi.ProxyTypeHttp(cfg.username, cfg.password, false)
            else -> TdApi.ProxyTypeSocks5(cfg.username, cfg.password)
        }
        return TdApi.Proxy(cfg.server, cfg.port, type)
    }

    /** Застосувати збережений проксі до TDLib; можна до входу в Telegram. */
    private fun applyProxyToTdlib(announce: Boolean = false) {
        if (client == null) return
        val cfg = proxyConfig
        if (cfg == null || !cfg.enabled || cfg.server.isEmpty()) {
            send(TdApi.DisableProxy()) { r ->
                if (announce) {
                    if (r is TdApi.Error) status(ukError(r))
                    else status(tr("Проксі вимкнено, з'єднання напряму."))
                }
            }
            return
        }
        val handler: (TdApi.Object) -> Unit = { r ->
            when (r) {
                is TdApi.AddedProxy -> {
                    if (r.id != cfg.tdProxyId) storeProxyConfig(cfg.copy(tdProxyId = r.id))
                    if (announce) status(tr("Проксі увімкнено."))
                }
                is TdApi.Error -> if (announce) status(ukError(r))
            }
        }
        if (cfg.tdProxyId > 0) send(TdApi.EditProxy(cfg.tdProxyId, tdProxy(cfg), true), handler)
        else send(TdApi.AddProxy(tdProxy(cfg), true), handler)
    }

    private fun restartClient() {
        authReady = false
        chats.clear(); chatsLoaded = false
        chatsLoadStarted = false; keysScanned = false
        showLoading(tr("Перезапускаю з'єднання з Telegram…"), tr("Вхід"))
        val c = client
        if (c != null && clientStarted) {
            try {
                c.send(TdApi.Close(), Client.ResultHandler { })
            } catch (e: Exception) {
                client = null; clientStarted = false; startClient()
            }
            // AuthorizationStateClosed сам викличе startClient, поки розблоковано.
        } else {
            client = null; clientStarted = false; startClient()
        }
    }

    /**
     * Введення власних api-даних. migration=true — наявне встановлення після
     * оновлення з 0.3.1: сесія і ключі зберігаються, вхід за номером заново
     * зазвичай не потрібен, але Telegram може попросити його при зміні api.
     */
    private fun showApiSetup(migration: Boolean) {
        screen = "apisetup"
        val content = darkScreen(
            tr("Власні api-дані Telegram"),
            if (migration) tr("Один раз після оновлення: тепер кожен вводить свої api-дані")
            else tr("Заміна api-даних застосунку")
        )
        content.addView(label(
            tr("Кожен користувач вводить свої api_id і api_hash: так застосунок ") +
                tr("не прив'язаний до автора. Отримати їх можна на my.telegram.org ") +
                tr("у розділі API development tools, створивши там застосунок. ") +
                tr("Дані зберігаються тільки на цьому телефоні, зашифровані вашим кодом входу."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(4)) })
        if (migration) {
            content.addView(label(
                tr("Ваша сесія, коди, ключі й чати зберігаються. Зазвичай вхід за ") +
                    tr("номером заново не потрібен, але Telegram може попросити його ") +
                    tr("при зміні api-даних — тоді просто увійдіть ще раз."),
                13f, amber
            ).apply { setPadding(0, dp(4), 0, dp(4)) })
        }
        val idField = field(tr("api_id (тільки цифри)"), InputType.TYPE_CLASS_NUMBER).apply {
            if (apiId > 0) setText(apiId.toString())
        }
        val hashField = field(tr("api_hash (32 символи)"), InputType.TYPE_CLASS_TEXT)
        content.addView(idField); content.addView(hashField)
        content.addView(button(tr("Відкрити my.telegram.org"), card, fg) {
            openUrl("https://my.telegram.org")
        })
        content.addView(button(tr("Проксі / Tor / VPN"), card, fg) {
            proxyReturnTo = "apisetup"; showProxy()
        })
        content.addView(button(tr("Зберегти і продовжити"), teal) {
            val id = idField.text.toString().trim()
            val hash = hashField.text.toString().trim()
            when {
                !AppSettings.validApiId(id) ->
                    status(tr("api_id має складатися тільки з цифр. Перевірте дані з my.telegram.org."))
                !AppSettings.validApiHash(hash) ->
                    status(tr("api_hash має бути з 32 шістнадцяткових символів. Перевірте дані з my.telegram.org."))
                else -> {
                    val changed = id.toInt() != apiId || hash != apiHash
                    if (!storeApiCredentials(id, hash)) {
                        status(tr("Спочатку розблокуйте застосунок."))
                    } else if (clientStarted && changed) {
                        restartClient()
                    } else if (!clientStarted) {
                        startClient()
                    } else {
                        showSecurity()
                    }
                }
            }
        })
        if (!migration) {
            content.addView(button(tr("Назад"), card, muted) { showSecurity() })
        }
    }

    private fun showProxy() {
        screen = "proxy"
        val cfg = proxyDraft ?: proxyConfig ?: ProxyConfig()
        proxyDraft = cfg
        val content = darkScreen(
            tr("Проксі / Tor / VPN"),
            tr("З'єднання з Telegram через проксі-сервер")
        )
        content.addView(label(tr("Тип проксі"), 15f, fg, bold = true))
        for ((type, name) in listOf(
            "socks5" to "SOCKS5", "mtproto" to "MTProto", "http" to "HTTP"
        )) {
            content.addView(button(
                (if (type == cfg.type) "● " else "○ ") + name,
                if (type == cfg.type) tealDark else card, fg
            ) {
                proxyDraft = readProxyDraft(cfg, type)
                showProxy()
            })
        }
        val serverField = field(tr("Адреса сервера"), InputType.TYPE_CLASS_TEXT).apply {
            setText(cfg.server)
        }
        val portField = field(tr("Порт"), InputType.TYPE_CLASS_NUMBER).apply {
            setText(cfg.port.toString())
        }
        content.addView(serverField); content.addView(portField)
        val userField: EditText?
        val passField: EditText
        if (cfg.type == "mtproto") {
            userField = null
            passField = field(tr("Секрет MTProto (hex)"), InputType.TYPE_CLASS_TEXT).apply {
                setText(cfg.password)
            }
            content.addView(passField)
        } else {
            userField = field(tr("Логін (необов'язково)"), InputType.TYPE_CLASS_TEXT).apply {
                setText(cfg.username)
            }
            passField = field(
                tr("Пароль (необов'язково)"),
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            ).apply { setText(cfg.password) }
            content.addView(userField); content.addView(passField)
        }
        fun draftFromFields(enabled: Boolean = cfg.enabled): ProxyConfig = ProxyConfig(
            type = cfg.type,
            server = serverField.text.toString().trim(),
            port = portField.text.toString().trim().toIntOrNull() ?: 0,
            username = userField?.text?.toString()?.trim() ?: "",
            password = passField.text.toString().trim(),
            enabled = enabled,
            tdProxyId = cfg.tdProxyId
        )
        content.addView(button(
            (if (cfg.enabled) "● " else "○ ") + tr("Проксі увімкнено"),
            if (cfg.enabled) tealDark else card, fg
        ) {
            proxyDraft = draftFromFields(!cfg.enabled)
            showProxy()
        })
        content.addView(button(tr("Tor через Orbot (127.0.0.1:9050)"), card, fg) {
            proxyDraft = ProxyConfig(
                type = "socks5", server = "127.0.0.1", port = 9050,
                enabled = true, tdProxyId = cfg.tdProxyId
            )
            showProxy()
            status(tr("Пресет Tor готовий. Orbot треба поставити окремо і запустити, потім збережіть."))
        })
        content.addView(label(
            tr("Tor працює через окремий застосунок Orbot: він дає SOCKS5 на ") +
                tr("127.0.0.1:9050. Власний VPN (WireGuard) теж ставиться окремим ") +
                tr("застосунком: калькулятор VPN-дозвіл не просить, щоб не палитись, ") +
                tr("а трафік Telegram піде через VPN системи сам."),
            13f, muted
        ).apply { setPadding(0, dp(12), 0, 0) })
        content.addView(label(
            tr("Оператор проксі бачить вашу IP-адресу і факт з'єднання з Telegram, ") +
                tr("але не зміст повідомлень: транспорт і наше шифрування поверх нього ") +
                tr("лишаються закритими. Вхід через Tor або чужу IP-адресу може ") +
                tr("провокувати додаткові перевірки Telegram."),
            13f, amber
        ).apply { setPadding(0, dp(8), 0, 0) })
        content.addView(button(tr("Перевірити з'єднання"), card, fg) {
            val d = draftFromFields()
            val err = proxyValidationError(d)
            if (err != null) { status(err); return@button }
            if (client == null) {
                status(tr("Клієнт ще не готовий, зачекайте."))
                return@button
            }
            status(tr("Перевіряю проксі…"))
            send(TdApi.PingProxy(tdProxy(d))) { r ->
                when (r) {
                    is TdApi.Seconds -> status(
                        trf("Проксі працює: відповідь Telegram за %s мс.",
                            (r.seconds * 1000).toInt().toString())
                    )
                    is TdApi.Error -> status(
                        tr("Проксі не відповів. Перевірте адресу, порт, секрет і чи запущений Orbot, якщо це Tor.")
                    )
                }
            }
        })
        content.addView(button(tr("Зберегти і застосувати"), teal) {
            val d = draftFromFields()
            if (d.enabled) {
                val err = proxyValidationError(d)
                if (err != null) { status(err); return@button }
            }
            proxyDraft = d
            storeProxyConfig(d)
            if (client != null) applyProxyToTdlib(announce = true)
            else status(tr("Проксі збережено, застосується при підключенні."))
        })
        content.addView(button(tr("Назад"), card, muted) {
            proxyDraft = null
            when (proxyReturnTo) {
                "phone" -> showPhone()
                "apisetup" -> showApiSetup(migration = apiId == 0)
                else -> showSecurity()
            }
        })
    }

    private fun readProxyDraft(old: ProxyConfig, newType: String): ProxyConfig =
        old.copy(type = newType, port = when {
            newType == "mtproto" && old.port == 1080 -> 443
            newType != "mtproto" && old.port == 443 -> 1080
            else -> old.port
        })

    private fun proxyValidationError(cfg: ProxyConfig): String? = when {
        !AppSettings.validProxyServer(cfg.server) ->
            tr("Введіть адресу проксі-сервера без пробілів, наприклад proxy.example.com або 127.0.0.1.")
        cfg.port !in 1..65535 ->
            tr("Порт має бути числом від 1 до 65535.")
        cfg.type == "mtproto" && !AppSettings.validMtprotoSecret(cfg.password) ->
            tr("Секрет MTProto має бути hex-рядком щонайменше з 32 символів.")
        else -> null
    }

    // ================= БЕЗПЕКА =================

    private fun showSecurity() {
        screen = "security"
        val content = darkScreen(tr("Безпека"))
        addLanguageButtons(content) { showSecurity() }
        val current = autoLockSec()
        content.addView(label(tr("Автоблокування"), 15f, fg, bold = true))
        content.addView(label(
            tr("Коли застосунок згортають, він сам повертається до калькулятора. ") +
                tr("«Одразу» — щойно застосунок опиниться у фоні."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(6)) })
        for ((sec, name) in listOf(0 to tr("Одразу при згортанні"), 60 to tr("Через 1 хвилину"), 300 to tr("Через 5 хвилин"))) {
            content.addView(button(
                (if (sec == current) "● " else "○ ") + name,
                if (sec == current) tealDark else card, fg
            ) {
                prefs.edit().putInt("autoLockSec", sec).apply()
                showSecurity()
            })
        }
        content.addView(label(tr("Термін дії коду чату"), 15f, fg, bold = true).apply {
            setPadding(0, dp(18), 0, 0)
        })
        content.addView(label(
            tr("Якщо в чаті не було повідомлень довше терміну, код чату прострочується: ") +
                tr("ключ співрозмовника скидається, а зашифровані повідомлення цього чату ") +
                tr("видаляються. Перевірка — при розблокуванні й відкритті чату ") +
                tr("(у фоні застосунок не працює). Звичайні відкриті повідомлення не чіпаються."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(6)) })
        val expiryCurrent = keyExpiryDays()
        for ((days, name) in listOf(
            0 to tr("Ніколи"), 1 to tr("1 день без повідомлень"),
            7 to tr("7 днів без повідомлень"), 30 to tr("30 днів без повідомлень")
        )) {
            content.addView(button(
                (if (days == expiryCurrent) "● " else "○ ") + name,
                if (days == expiryCurrent) tealDark else card, fg
            ) {
                if (days == expiryCurrent) return@button
                if (days == 0) {
                    prefs.edit().putInt("keyExpiryDays", 0).apply()
                    toast(tr("Термін дії коду вимкнено."))
                    showSecurity()
                } else {
                    AlertDialog.Builder(this)
                        .setTitle(tr("Увімкнути термін дії коду?"))
                        .setMessage(
                            tr("Якщо в особистому чаті не буде повідомлень довше ніж ") +
                                trf("%s, при наступному розблокуванні або відкритті чату ", name) +
                                tr("код цього чату прострочиться: ключ співрозмовника ") +
                                tr("скинеться, зашифровані повідомлення чату будуть видалені ") +
                                tr("(для обох, наскільки дозволяє Telegram), і треба буде ") +
                                tr("обмінятися ключами знову.\n\n") +
                                tr("Відлік починається від сьогодні: наявні чати заднім ") +
                                tr("числом не стираються.")
                        )
                        .setPositiveButton(tr("Увімкнути")) { _, _ ->
                            prefs.edit()
                                .putInt("keyExpiryDays", days)
                                .putLong(
                                    "keyExpiryEnabledAt",
                                    System.currentTimeMillis() / 1000
                                )
                                .apply()
                            toast(trf("Термін дії коду увімкнено: %s.", name))
                            showSecurity()
                        }
                        .setNegativeButton(tr("Скасувати"), null)
                        .show()
                }
            })
        }
        content.addView(label(tr("Основний код ключа"), 15f, fg, bold = true).apply {
            setPadding(0, dp(18), 0, 0)
        })
        content.addView(label(
            tr("Основний код тільки встановлює захищені сесії чатів і сам по собі ") +
                tr("повідомлення не розшифровує: кожне повідомлення має власний ключ, ") +
                tr("який видаляється після читання. Якщо підозрюєте, що код ") +
                tr("скомпрометовано, створіть новий: усі сесії і звірки скинуться, ") +
                tr("зі співрозмовниками треба буде обмінятися кодами наново, а старі ") +
                tr("повідомлення новим кодом не розшифруються."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(6)) })
        content.addView(button(tr("Створити новий код ключа"), card, amber) {
            confirmRotateIdentity()
        })
        content.addView(label(tr("Коди"), 15f, fg, bold = true).apply {
            setPadding(0, dp(18), 0, 0)
        })
        content.addView(button(tr("Змінити код входу"), card, fg) { showChangeCode(entry = true) })
        content.addView(button(tr("Змінити код скидання"), card, fg) { showChangeCode(entry = false) })
        content.addView(label(tr("Проксі / Tor / VPN"), 15f, fg, bold = true).apply {
            setPadding(0, dp(18), 0, 0)
        })
        content.addView(label(
            if (proxyConfig?.enabled == true)
                tr("Проксі увімкнено: ") + (proxyConfig?.type?.uppercase() ?: "") +
                    " " + (proxyConfig?.server ?: "") + ":" + (proxyConfig?.port ?: 0)
            else tr("Проксі вимкнено, з'єднання з Telegram напряму."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(6)) })
        content.addView(button(tr("Налаштувати проксі"), card, fg) {
            proxyReturnTo = "security"; proxyDraft = null; showProxy()
        })
        content.addView(label(tr("Власні api-дані Telegram"), 15f, fg, bold = true).apply {
            setPadding(0, dp(18), 0, 0)
        })
        content.addView(label(
            if (apiId > 0) trf("api_id: %s (api_hash приховано)", apiId)
            else tr("api-дані ще не введено."),
            13f, muted
        ).apply { setPadding(0, dp(4), 0, dp(6)) })
        content.addView(button(tr("Змінити api-дані"), card, fg) {
            AlertDialog.Builder(this)
                .setTitle(tr("Змінити api-дані?"))
                .setMessage(
                    tr("З'єднання з Telegram перезапуститься з новими даними. ") +
                        tr("Сесія, коди і ключі зберігаються, але Telegram може ") +
                        tr("попросити увійти за номером ще раз.")
                )
                .setPositiveButton(tr("Продовжити")) { _, _ -> showApiSetup(migration = false) }
                .setNegativeButton(tr("Скасувати"), null)
                .show()
        })
        content.addView(label(
            tr("Сповіщення про нові повідомлення ця версія не надсилає: ") +
                tr("нові повідомлення видно тільки всередині застосунку."),
            13f, muted
        ).apply { setPadding(0, dp(16), 0, 0) })
        content.addView(button(tr("Вийти з Telegram"), card, amber) {
            send(TdApi.LogOut()) { r ->
                if (r is TdApi.Error) toast(ukError(r))
            }
        })
        content.addView(Button(this).apply {
            text = tr("🔒 Заблокувати зараз"); textSize = 16f; isAllCaps = false
            setTextColor(red)
            background = GradientDrawable().apply {
                setColor(Color.TRANSPARENT); cornerRadius = dp(14).toFloat()
                setStroke(dp(1), red)
            }
            setPadding(dp(16), dp(12), dp(16), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(16) }
            setOnClickListener { lockNow() }
        })
        content.addView(button(tr("Назад до чатів"), card, muted) { showChats() })
    }

    /** Ротація основної пари ключів пристрою. */
    private fun confirmRotateIdentity() {
        AlertDialog.Builder(this)
            .setTitle(tr("Створити новий код ключа?"))
            .setMessage(
                tr("Буде створено нову пару ключів цього пристрою. Усі захищені ") +
                    tr("сесії чатів і звірки ключів скинуться, кеш розшифрованих ") +
                    tr("повідомлень буде видалено. Зі співрозмовниками треба буде ") +
                    tr("обмінятися новими кодами і звірити їх наново.\n\n") +
                    tr("Старі зашифровані повідомлення новим кодом не розшифруються — ") +
                    tr("це і є сенс ротації. Вхід у Telegram і коди калькулятора ") +
                    tr("не змінюються. Дію не можна скасувати.")
            )
            .setPositiveButton(tr("Створити новий")) { _, _ -> rotateIdentity() }
            .setNegativeButton(tr("Скасувати"), null)
            .show()
    }

    private fun rotateIdentity() {
        val mk = masterKey
        if (mk == null) { toast(tr("Спочатку розблокуйте застосунок.")); return }
        Thread {
            val identity = Crypto.generateIdentity()
            val editor = prefs.edit()
            editor.putString(
                "identityPublic",
                Crypto.b64(Crypto.compressPublicKey(identity.public))
            )
            editor.putString(
                "identityPrivateWrapped",
                Crypto.b64(Crypto.aesGcmEncrypt(mk, identity.private.encoded))
            )
            for (k in prefs.all.keys) {
                if (k.startsWith("peerKey_") || k.startsWith("peerVerified_") ||
                    k.startsWith("session_") || k.startsWith("plain_")
                ) editor.remove(k)
            }
            editor.apply()
            identityPrivate = identity.private
            identityPublicCompressed = Crypto.compressPublicKey(identity.public)
            ui.post {
                sessionCache.clear()
                pendingTexts.clear()
                peerKeyCache.clear()
                convKeyCache.clear()
                previewCache.clear()
                toast(tr("Новий код ключа створено. Обміняйтесь кодами зі співрозмовниками наново."))
                showSecurity()
            }
        }.start()
    }

    private fun showChangeCode(entry: Boolean) {
        screen = "changecode"
        val content = darkScreen(
            if (entry) tr("Змінити код входу") else tr("Змінити код скидання")
        )
        val currentField = field(
            tr("Поточний код входу"),
            InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        )
        val newField = field(
            if (entry) tr("Новий код входу (6–8 цифр)") else tr("Новий код скидання (6–8 цифр)"),
            InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        )
        val repeatField = field(
            tr("Повторіть новий код"),
            InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        )
        content.addView(currentField); content.addView(newField); content.addView(repeatField)
        content.addView(button(tr("Зберегти"), teal) {
            val cur = currentField.text.toString()
            val new = newField.text.toString()
            val rep = repeatField.text.toString()
            when {
                !validCode(new) -> status(tr("Новий код має бути з 6–8 цифр."))
                new != rep -> status(tr("Нові коди не збігаються."))
                new == "0000" -> status(tr("Код 0000 використовувати не можна."))
                else -> {
                    status(tr("Перевіряю…"))
                    Thread {
                        if (!verifyEntryCode(cur)) {
                            status(tr("Поточний код входу невірний."))
                            return@Thread
                        }
                        if (entry && verifyWipeCode(new)) {
                            status(tr("Код входу не може збігатися з кодом скидання."))
                            return@Thread
                        }
                        if (!entry && new == cur) {
                            status(tr("Код скидання не може збігатися з кодом входу."))
                            return@Thread
                        }
                        val editor = prefs.edit()
                        if (entry) {
                            val mk = masterKey
                            if (mk == null) { status(tr("Спочатку розблокуйте застосунок.")); return@Thread }
                            storeEntryCode(new, mk, editor)
                        } else {
                            storeWipeCode(new, editor)
                        }
                        editor.apply()
                        ui.post {
                            toast(tr("Код змінено."))
                            showSecurity()
                        }
                    }.start()
                }
            }
        })
        content.addView(button(tr("Назад"), card, muted) { showSecurity() })
    }
}

/** Простий парсер виразів калькулятора: + − × ÷, дужки, % як відсоток, унарний мінус. */
object CalcParser {
    fun evaluate(expr: String): Double? {
        val s = expr.replace(",", ".").replace(" ", "")
        if (s.isEmpty()) return null
        return try {
            val parser = Parser(s)
            val v = parser.parseExpr()
            if (parser.atEnd()) v else null
        } catch (e: Exception) {
            null
        }
    }

    private class Parser(private val s: String) {
        private var pos = 0
        fun atEnd() = pos >= s.length
        private fun peek(): Char? = if (pos < s.length) s[pos] else null

        fun parseExpr(): Double {
            var v = parseTerm()
            while (true) {
                when (peek()) {
                    '+' -> { pos++; v += parseTerm() }
                    '-' -> { pos++; v -= parseTerm() }
                    else -> return v
                }
            }
        }

        private fun parseTerm(): Double {
            var v = parseFactor()
            while (true) {
                when (peek()) {
                    '*' -> { pos++; v *= parseFactor() }
                    '/' -> { pos++; v /= parseFactor() }
                    else -> return v
                }
            }
        }

        private fun parseFactor(): Double {
            var v = parseUnary()
            while (peek() == '%') { pos++; v /= 100.0 }
            return v
        }

        private fun parseUnary(): Double {
            return when (peek()) {
                '-' -> { pos++; -parseUnary() }
                '+' -> { pos++; parseUnary() }
                else -> parseAtom()
            }
        }

        private fun parseAtom(): Double {
            return when (val c = peek()) {
                '(' -> {
                    pos++
                    val v = parseExpr()
                    if (peek() != ')') throw IllegalArgumentException(tr("дужка"))
                    pos++
                    v
                }
                null -> throw IllegalArgumentException(tr("кінець"))
                else -> {
                    if (!c.isDigit() && c != '.') throw IllegalArgumentException(trf("символ %s", c))
                    val start = pos
                    var dots = 0
                    while (pos < s.length && (s[pos].isDigit() || s[pos] == '.')) {
                        if (s[pos] == '.') dots++
                        pos++
                    }
                    if (dots > 1) throw IllegalArgumentException(tr("крапки"))
                    s.substring(start, pos).toDouble()
                }
            }
        }
    }
}
