package app.calculator.basic

/** Мінімальний власний QR-енкодер: byte mode, рівень корекції M, версії 1-6, маска 2.
 *  Звірено модуль-в-модуль з еталонною реалізацією для версій 1-6. */
object QrCode {
    private val ECC_PER_BLOCK = intArrayOf(-1, 10, 16, 26, 18, 24, 16)
    private val NUM_BLOCKS = intArrayOf(-1, 1, 1, 1, 2, 2, 4)
    private val EXP = IntArray(512)
    private val LOG = IntArray(256)
    init {
        var x = 1
        for (i in 0 until 255) {
            EXP[i] = x; LOG[x] = i
            x = x shl 1
            if (x and 0x100 != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }
    private fun gfMul(a: Int, b: Int) = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]
    private fun rawModules(v: Int): Int {
        var result = (16 * v + 128) * v + 64
        if (v >= 2) {
            val numAlign = v / 7 + 2
            result -= (25 * numAlign - 10) * numAlign - 55
            if (v >= 7) result -= 36
        }
        return result
    }
    private fun dataCodewords(v: Int) = rawModules(v) / 8 - ECC_PER_BLOCK[v] * NUM_BLOCKS[v]
    private fun rsDivisor(deg: Int): IntArray {
        val result = IntArray(deg)
        result[deg - 1] = 1
        var root = 1
        for (i in 0 until deg) {
            for (j in result.indices) {
                result[j] = gfMul(result[j], root)
                if (j + 1 < result.size) result[j] = result[j] xor result[j + 1]
            }
            root = gfMul(root, 0x02)
        }
        return result
    }
    private fun rsRemainder(data: IntArray, div: IntArray): IntArray {
        val result = IntArray(div.size)
        for (b in data) {
            val factor = b xor result[0]
            System.arraycopy(result, 1, result, 0, result.size - 1)
            result[result.size - 1] = 0
            for (i in div.indices) result[i] = result[i] xor gfMul(div[i], factor)
        }
        return result
    }

    /** Повертає матрицю модулів або null, якщо текст задовгий для версії 6. */
    fun encode(text: String): Array<BooleanArray>? {
        val data = text.toByteArray(Charsets.UTF_8)
        var v = 1
        while (v <= 6) {
            if (4 + 8 + data.size * 8 <= dataCodewords(v) * 8) break
            v++
        }
        if (v > 6) return null
        val bits = ArrayList<Int>()
        fun put(value: Int, n: Int) { for (i in n - 1 downTo 0) bits.add((value shr i) and 1) }
        put(0b0100, 4); put(data.size, 8)
        for (b in data) put(b.toInt() and 0xFF, 8)
        val cap = dataCodewords(v) * 8
        put(0, minOf(4, cap - bits.size))
        while (bits.size % 8 != 0) bits.add(0)
        var pad = 0xEC
        while (bits.size < cap) { put(pad, 8); pad = pad xor 0xEC xor 0x11 }
        val dataBytes = IntArray(bits.size / 8)
        for (i in dataBytes.indices) {
            var byte = 0
            for (j in 0 until 8) byte = (byte shl 1) or bits[i * 8 + j]
            dataBytes[i] = byte
        }
        val numBlocks = NUM_BLOCKS[v]; val ecc = ECC_PER_BLOCK[v]
        val raw = rawModules(v) / 8
        val shortLen = raw / numBlocks
        val longBlocks = raw % numBlocks
        val div = rsDivisor(ecc)
        val blocks = ArrayList<IntArray>()
        var k = 0
        for (i in 0 until numBlocks) {
            val dataLen = shortLen - ecc + if (i >= numBlocks - longBlocks) 1 else 0
            val block = dataBytes.copyOfRange(k, k + dataLen); k += dataLen
            blocks.add(block + rsRemainder(block, div))
        }
        val codewords = ArrayList<Int>()
        val maxLen = blocks.maxOf { it.size }
        for (i in 0 until maxLen) for (b in blocks) if (i < b.size) codewords.add(b[i])
        return draw(v, codewords)
    }

    private fun draw(v: Int, codewords: List<Int>): Array<BooleanArray> {
        val size = v * 4 + 17
        val mod = Array(size) { arrayOfNulls<Boolean>(size) }
        fun setf(x: Int, y: Int, value: Boolean) {
            if (x in 0 until size && y in 0 until size) mod[y][x] = value
        }
        for (i in 0 until size) { setf(i, 6, i % 2 == 0); setf(6, i, i % 2 == 0) }
        for ((dx, dy) in listOf(0 to 0, size - 7 to 0, 0 to size - 7)) {
            for (dy2 in -1..7) for (dx2 in -1..7) {
                val xx = dx + dx2; val yy = dy + dy2
                if (xx in 0 until size && yy in 0 until size) {
                    val dist = maxOf(kotlin.math.abs(dx2 - 3), kotlin.math.abs(dy2 - 3))
                    mod[yy][xx] = dist != 2 && dist != 4
                }
            }
        }
        if (v >= 2) {
            val num = v / 7 + 2
            val step = ((v * 4 + num * 2 + 1) / (num * 2 - 2)) * 2
            val pos = ArrayList<Int>(); pos.add(6)
            var p = size - 7
            while (pos.size < num) { pos.add(1, p); p -= step }
            for (a in pos) for (b in pos) {
                if (mod[b][a] == null) {
                    for (dy2 in -2..2) for (dx2 in -2..2)
                        mod[b + dy2][a + dx2] = maxOf(kotlin.math.abs(dx2), kotlin.math.abs(dy2)) != 1
                }
            }
        }
        for (i in 0 until 6) setf(8, i, true)
        setf(8, 7, true); setf(8, 8, true); setf(7, 8, true)
        for (i in 9 until 15) setf(14 - i, 8, true)
        for (i in 0 until 8) setf(size - 1 - i, 8, true)
        for (i in 8 until 15) setf(8, size - 15 + i, true)
        setf(8, size - 8, true)
        val dataBits = ArrayList<Int>()
        for (b in codewords) for (i in 7 downTo 0) dataBits.add((b shr i) and 1)
        var idx = 0
        var right = size - 1
        var upward = true
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                for (j in 0 until 2) {
                    val x = right - j
                    val y = if (upward) size - 1 - vert else vert
                    if (mod[y][x] == null) {
                        var bit = if (idx < dataBits.size) dataBits[idx] else 0
                        idx++
                        if (x % 3 == 0) bit = bit xor 1
                        mod[y][x] = bit != 0
                    }
                }
            }
            right -= 2; upward = !upward
        }
        var rem = 2
        for (i in 0 until 10) rem = (rem shl 1) xor ((rem shr 9) * 0x537)
        val fmt = (2 shl 10 or rem) xor 0x5412
        fun getBit(x: Int, i: Int) = ((x shr i) and 1) != 0
        for (i in 0 until 6) setf(8, i, getBit(fmt, i))
        setf(8, 7, getBit(fmt, 6)); setf(8, 8, getBit(fmt, 7)); setf(7, 8, getBit(fmt, 8))
        for (i in 9 until 15) setf(14 - i, 8, getBit(fmt, i))
        for (i in 0 until 8) setf(size - 1 - i, 8, getBit(fmt, i))
        for (i in 8 until 15) setf(8, size - 15 + i, getBit(fmt, i))
        setf(8, size - 8, true)
        return Array(size) { y -> BooleanArray(size) { x -> mod[y][x] == true } }
    }
}
