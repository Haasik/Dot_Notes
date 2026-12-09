package com.example.dotnotes

import android.app.Application
import android.content.Context
import android.content.Intent
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import java.security.SecureRandom
import java.text.DateFormat
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

val Red = Color(0xFFD71921)
fun now() = System.currentTimeMillis()

data class Note(
    val id: Long, val title: String, val body: String, val pinned: Boolean,
    val updated: Long, val locked: Boolean, val enc: String?
)

/* ---------------- Encryption ----------------
 * A random master key encrypts locked notes. The master key is stored twice:
 * wrapped by your PIN, and (optionally) wrapped by a key inside Android's secure
 * hardware that only opens after a fingerprint check. */
fun b64(x: ByteArray): String = Base64.encodeToString(x, Base64.NO_WRAP)
fun unb64(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)

object Crypto {
    private const val ALIAS = "dotnotes_bio"

    fun pinKey(pin: String, salt: ByteArray): SecretKey {
        val spec = PBEKeySpec(pin.toCharArray(), salt, 200_000, 256)
        val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return SecretKeySpec(raw, "AES")
    }

    fun enc(key: SecretKey, data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key)
        return c.iv + c.doFinal(data)
    }

    fun dec(key: SecretKey, blob: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob.copyOfRange(0, 12)))
        return c.doFinal(blob, 12, blob.size - 12)
    }

    fun bioKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val b = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(b.build())
        return g.generateKey()
    }

    fun hwKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey("dotnotes_hw", null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(KeyGenParameterSpec.Builder("dotnotes_hw", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return g.generateKey()
    }

    fun deleteBioKey() {
        try { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS) } catch (e: Exception) {}
    }
}

/* ---------------- Data + state ---------------- */
class Store(app: Application) : AndroidViewModel(app) {
    val sp = app.getSharedPreferences("dotnotes", Context.MODE_PRIVATE)
    val notes = mutableStateListOf<Note>()
    var editing by mutableStateOf<Note?>(null)   // the open note, in readable form
    @Volatile var master: SecretKey? = null                 // only in memory while unlocked

    val hasPin get() = sp.contains("pinWrap")
    val hasBio get() = sp.contains("bioWrap")
    var bioDeclined: Boolean
        get() = sp.getBoolean("bioNo", false)
        set(v) { sp.edit().putBoolean("bioNo", v).apply() }

    init {
        val a = JSONArray(sp.getString("notes", "[]"))
        for (i in 0 until a.length()) {
            val o = a.getJSONObject(i)
            notes.add(Note(o.getLong("id"), o.getString("t"), o.getString("b"), o.getBoolean("p"),
                o.getLong("u"), o.getBoolean("l"), o.getString("e").ifEmpty { null }))
        }
    }

    private fun persist() {
        val a = JSONArray()
        notes.forEach {
            a.put(JSONObject().put("id", it.id).put("t", it.title).put("b", it.body).put("p", it.pinned)
                .put("u", it.updated).put("l", it.locked).put("e", it.enc ?: ""))
        }
        sp.edit().putString("notes", a.toString()).apply()
    }

    fun newNote() {
        val n = Note(now(), "", "", false, now(), false, null)
        notes.add(n); editing = n; persist()
    }

    fun open(id: Long) {
        val n = notes.firstOrNull { it.id == id } ?: return
        if (!n.locked) { editing = n; return }
        val m = master ?: return
        try {
            val o = JSONObject(String(Crypto.dec(m, unb64(n.enc!!))))
            editing = n.copy(title = o.getString("t"), body = o.getString("b"))
        } catch (e: Exception) {}
    }

    fun update(n: Note) {
        editing = n
        val i = notes.indexOfFirst { it.id == n.id }
        if (i < 0) return
        notes[i] = if (n.locked) {
            val json = JSONObject().put("t", n.title).put("b", n.body).toString().toByteArray()
            n.copy(title = "", body = "", enc = b64(Crypto.enc(master!!, json)))
        } else n.copy(enc = null)
        persist()
    }

    fun close() {
        val e = editing
        if (e != null && !e.locked && e.title.isBlank() && e.body.isBlank()) {
            notes.removeAll { it.id == e.id }; persist()
        }
        if (e?.locked == true) master = null   // leaving a locked note locks everything again
        editing = null
    }

    fun setPinned(id: Long, v: Boolean) {
        val i = notes.indexOfFirst { it.id == id }; if (i < 0) return
        notes[i] = notes[i].copy(pinned = v, updated = now()); persist()
    }

    fun lockNote(id: Long) {
        val i = notes.indexOfFirst { it.id == id }; if (i < 0) return
        val m = master ?: return
        val n = notes[i]
        val json = JSONObject().put("t", n.title).put("b", n.body).toString().toByteArray()
        notes[i] = n.copy(title = "", body = "", locked = true, enc = b64(Crypto.enc(m, json)), updated = now()); persist()
    }

    fun unlockNote(id: Long) {
        val i = notes.indexOfFirst { it.id == id }; if (i < 0) return
        val m = master ?: return
        val n = notes[i]
        try {
            val o = JSONObject(String(Crypto.dec(m, unb64(n.enc!!))))
            notes[i] = n.copy(title = o.getString("t"), body = o.getString("b"), locked = false, enc = null); persist()
        } catch (e: Exception) {}
    }

    fun delete(id: Long) {
        if (editing?.locked == true) master = null
        notes.removeAll { it.id == id }; editing = null; persist()
    }

    /** Called when the app goes to the background. */
    fun relock() {
        if (editing?.locked == true) editing = null
        master = null
    }

    var fails: Int
        get() = sp.getInt("fails", 0)
        set(v) { sp.edit().putInt("fails", v).apply() }
    var lockUntil: Long
        get() = sp.getLong("lockUntil", 0)
        set(v) { sp.edit().putLong("lockUntil", v).apply() }

    /** Seconds left in the timeout after too many wrong PINs, or 0. */
    fun lockLeft(): Long = ((lockUntil - now() + 999) / 1000).coerceAtLeast(0)
    fun resetFails() { fails = 0; lockUntil = 0 }

    fun createPin(pin: String) {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val m = ByteArray(32).also { SecureRandom().nextBytes(it) }
        sp.edit().putString("salt", b64(salt))
            .putString("pinWrap", b64(Crypto.enc(Crypto.hwKey(), Crypto.enc(Crypto.pinKey(pin, salt), m)))).apply()
        master = SecretKeySpec(m, "AES")
    }

    fun unlockPin(pin: String): Boolean {
        if (lockLeft() > 0) return false
        val ok = try {
            val salt = unb64(sp.getString("salt", "")!!)
            val inner = Crypto.dec(Crypto.hwKey(), unb64(sp.getString("pinWrap", "")!!))
            master = SecretKeySpec(Crypto.dec(Crypto.pinKey(pin, salt), inner), "AES"); true
        } catch (e: Exception) { false }
        if (ok) resetFails()
        else {
            fails += 1
            // every 4th wrong try starts a timeout: 30 s, 1 min, 2 min ... up to 1 hour
            if (fails % 4 == 0) lockUntil = now() + minOf(30L shl minOf(fails / 4 - 1, 7), 3600L) * 1000
        }
        return ok
    }

    fun saveBio(blob: ByteArray) { sp.edit().putString("bioWrap", b64(blob)).apply() }
    fun clearBio() { sp.edit().remove("bioWrap").apply(); Crypto.deleteBioKey() }
}

/* ---------------- Fingerprint ---------------- */
fun bioAvailable(c: Context) =
    BiometricManager.from(c).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

fun bioPrompt(act: FragmentActivity, cipher: Cipher, title: String, onOk: (Cipher) -> Unit, onFail: () -> Unit) {
    val p = BiometricPrompt(act, ContextCompat.getMainExecutor(act), object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            onOk(result.cryptoObject!!.cipher!!)
        }
        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) { onFail() }
    })
    val info = BiometricPrompt.PromptInfo.Builder().setTitle(title).setNegativeButtonText("Use PIN")
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build()
    p.authenticate(info, BiometricPrompt.CryptoObject(cipher))
}

fun enableBio(act: FragmentActivity, s: Store, key: SecretKey? = s.master) {
    val m = key ?: return
    try {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, Crypto.bioKey())
        bioPrompt(act, c, "Enable fingerprint unlock", { ci ->
            s.saveBio(ci.iv + ci.doFinal(m.encoded))
        }, {})
    } catch (e: Exception) {}
}

fun bioUnlock(act: FragmentActivity, s: Store, onOk: () -> Unit, onFail: () -> Unit) {
    try {
        val blob = unb64(s.sp.getString("bioWrap", "")!!)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, Crypto.bioKey(), GCMParameterSpec(128, blob.copyOfRange(0, 12)))
        bioPrompt(act, c, "Unlock notes", { ci ->
            try { s.master = SecretKeySpec(ci.doFinal(blob, 12, blob.size - 12), "AES"); onOk() }
            catch (e: Exception) { onFail() }
        }, onFail)
    } catch (e: Exception) { s.clearBio(); onFail() }  // e.g. a new fingerprint was added
}

/* ---------------- Unlock flow ---------------- */
class Gate {
    var mode by mutableStateOf<String?>(null)   // "create" or "enter"
    var error by mutableStateOf("")
    var offer by mutableStateOf(false)
    var busy = false
    var offerKey: SecretKey? = null
    var then: (() -> Unit)? = null
}

fun done(s: Store, act: FragmentActivity, g: Gate) {
    s.resetFails()
    g.mode = null
    val offer = !s.bioDeclined && !s.hasBio && bioAvailable(act)
    g.offerKey = if (offer) s.master else null
    g.then?.invoke(); g.then = null
    if (offer) g.offer = true
}

fun toast(c: Context, m: String) = android.widget.Toast.makeText(c, m, android.widget.Toast.LENGTH_LONG).show()
fun waitText(sec: Long) = if (sec < 60) "$sec seconds" else "${(sec + 59) / 60} minutes"

fun showPin(s: Store, act: FragmentActivity, g: Gate) {
    val left = s.lockLeft()
    if (left > 0) { g.mode = null; g.then = null; toast(act, "Too many wrong tries. Try again in ${waitText(left)}.") }
    else g.mode = "enter"
}

fun requireKey(s: Store, act: FragmentActivity, g: Gate, then: () -> Unit) {
    if (s.master != null) { then(); return }
    g.then = then; g.error = ""
    when {
        !s.hasPin -> g.mode = "create"
        s.hasBio && bioAvailable(act) -> bioUnlock(act, s, { done(s, act, g) }, { showPin(s, act, g) })
        else -> showPin(s, act, g)
    }
}

/* ---------------- Screens ---------------- */
class MainActivity : FragmentActivity() {
    private val store by viewModels<Store>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { App(store, this) }
    }

    override fun onStop() { super.onStop(); store.relock() }
}

@Composable
fun DotTheme(content: @Composable () -> Unit) {
    val cs = if (isSystemInDarkTheme())
        darkColorScheme(primary = Color.White, onPrimary = Color.Black, background = Color.Black, onBackground = Color.White, surface = Color(0xFF1A1A1A),
            onSurface = Color.White, outline = Color(0xFF444444), onSurfaceVariant = Color(0xFF9A9A9A))
    else
        lightColorScheme(primary = Color.Black, onPrimary = Color.White, background = Color.White, onBackground = Color.Black, surface = Color(0xFFF0F0F0),
            onSurface = Color.Black, outline = Color(0xFFBDBDBD), onSurfaceVariant = Color(0xFF6B6B6B))
    MaterialTheme(colorScheme = cs, content = content)
}

@Composable
fun App(s: Store, act: FragmentActivity) {
    val g = remember { Gate() }
    val scope = rememberCoroutineScope()
    val secure = s.editing?.locked == true
    LaunchedEffect(secure) {   // hide a open locked note from screenshots and the recent-apps preview
        if (secure) act.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else act.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
    DotTheme {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Box(Modifier.systemBarsPadding().imePadding()) {
                val ed = s.editing
                if (ed == null) ListScreen(s, act, g) else EditorScreen(s, act, g, ed)
            }
            if (g.mode != null) PinDialog(
                create = g.mode == "create", error = g.error,
                bio = g.mode == "enter" && s.hasBio && bioAvailable(act),
                onSubmit = { pin ->
                    scope.launch {
                        if (g.busy) return@launch
                        g.busy = true
                        try {
                            if (g.mode == "create") { withContext(Dispatchers.Default) { s.createPin(pin) }; done(s, act, g) }
                            else if (withContext(Dispatchers.Default) { s.unlockPin(pin) }) done(s, act, g)
                            else {
                                val wait = s.lockLeft()
                                if (wait > 0) { g.mode = null; g.then = null; toast(act, "Too many wrong tries. Try again in ${waitText(wait)}.") }
                                else g.error = "Wrong PIN. ${4 - s.fails % 4} tries left."
                            }
                        } finally { g.busy = false }
                    }
                },
                onBio = { g.mode = null; bioUnlock(act, s, { done(s, act, g) }, { showPin(s, act, g) }) },
                onCancel = { g.mode = null; g.then = null }
            )
            if (g.offer) AlertDialog(
                onDismissRequest = { g.offer = false },
                title = { Text("Use your fingerprint?") },
                text = { Text("Unlock your locked notes with a fingerprint next time. Your PIN still works as a backup.") },
                confirmButton = { TextButton({ g.offer = false; enableBio(act, s, g.offerKey) }) { Text("Yes") } },
                dismissButton = { TextButton({ g.offer = false; s.bioDeclined = true }) { Text("Not now") } }
            )
        }
    }
}

fun Modifier.dotted(c: Color) = drawBehind {
    drawLine(c, Offset(0f, size.height), Offset(size.width, size.height), strokeWidth = 3.dp.toPx(),
        cap = StrokeCap.Round, pathEffect = PathEffect.dashPathEffect(floatArrayOf(0.1f, 8.dp.toPx())))
}

@Composable
fun Field(value: String, onChange: (String) -> Unit, hint: String, modifier: Modifier, style: TextStyle, single: Boolean = true) {
    val cs = MaterialTheme.colorScheme
    BasicTextField(value, onChange, modifier, textStyle = style.copy(color = cs.onBackground), singleLine = single,
        cursorBrush = SolidColor(Red),
        decorationBox = { inner ->
            Box { if (value.isEmpty()) Text(hint, style = style, color = cs.onSurfaceVariant); inner() }
        })
}

@Composable
fun Pill(text: String, color: Color, onClick: () -> Unit) {
    val line = if (color == Red) Red else MaterialTheme.colorScheme.outline
    Box(Modifier.defaultMinSize(minHeight = 44.dp).clip(RoundedCornerShape(50))
        .border(1.5.dp, line, RoundedCornerShape(50)).clickable(onClick = onClick).padding(horizontal = 14.dp),
        contentAlignment = Alignment.Center) { Text(text, color = color, fontSize = 15.sp) }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ListScreen(s: Store, act: FragmentActivity, g: Gate) {
    val cs = MaterialTheme.colorScheme
    val haptic = LocalHapticFeedback.current
    var menu by remember { mutableStateOf<Note?>(null) }
    var q by remember { mutableStateOf("") }
    val rows = s.notes
        .filter { q.isBlank() || (!it.locked && (it.title + " " + it.body).contains(q.trim(), true)) }
        .sortedWith(compareByDescending<Note> { it.pinned }.thenByDescending { it.updated })
    val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT) }
    Box(Modifier.fillMaxSize().padding(horizontal = 20.dp)) {
        Column {
            Text(buildAnnotatedString { append("Notes"); withStyle(SpanStyle(color = Red)) { append(".") } },
                fontSize = 56.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.ExtraBold,
                modifier = Modifier.padding(top = 20.dp, bottom = 8.dp))
            Field(q, { q = it }, "Search notes",
                Modifier.fillMaxWidth().clip(RoundedCornerShape(50)).background(cs.surface)
                    .border(1.5.dp, cs.outline, RoundedCornerShape(50)).padding(horizontal = 18.dp, vertical = 12.dp),
                TextStyle(fontSize = 16.sp))
            LazyColumn(contentPadding = PaddingValues(bottom = 110.dp)) {
                if (rows.isEmpty()) item {
                    Text(if (q.isBlank()) "No notes yet. Tap New note to write one." else "No notes match your search.",
                        color = cs.onSurfaceVariant, modifier = Modifier.padding(40.dp))
                }
                items(rows, key = { it.id }) { n ->
                    Column(Modifier.fillMaxWidth().dotted(cs.outline)
                        .combinedClickable(
                            onClick = { if (n.locked) requireKey(s, act, g) { s.open(n.id) } else s.open(n.id) },
                            onLongClick = { haptic.performHapticFeedback(HapticFeedbackType.LongPress); menu = n })
                        .padding(vertical = 16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (n.pinned) {
                                Box(Modifier.size(9.dp).clip(CircleShape).background(Red)); Spacer(Modifier.width(8.dp))
                            }
                            Text(if (n.locked) "Locked note" else n.title.ifBlank { "Untitled" },
                                fontSize = 18.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Text(if (n.locked) "Unlock to read this note." else n.body.ifBlank { "No text" },
                            color = cs.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(vertical = 4.dp))
                        Text(fmt.format(Date(n.updated)), color = cs.onSurfaceVariant, fontSize = 13.sp)
                    }
                }
            }
        }
        Row(Modifier.align(Alignment.BottomEnd).padding(bottom = 24.dp).clip(RoundedCornerShape(50))
            .background(cs.onBackground).clickable { s.newNote() }.padding(horizontal = 26.dp, vertical = 16.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(10.dp).clip(CircleShape).background(Red)); Spacer(Modifier.width(10.dp))
            Text("New note", color = cs.background, fontWeight = FontWeight.SemiBold)
        }
        NoteMenu(s, act, g, menu) { menu = null }
    }
}

@Composable
fun MenuRow(text: String, color: Color = Color.Unspecified, onClick: () -> Unit) {
    Text(text, color = color, fontSize = 17.sp,
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 14.dp))
}

/** Long press on a note in the list. Actions on locked notes ask for your PIN or fingerprint first. */
@Composable
fun NoteMenu(s: Store, act: FragmentActivity, g: Gate, n: Note?, onClose: () -> Unit) {
    var confirm by remember { mutableStateOf<Note?>(null) }
    if (n != null) AlertDialog(
        onDismissRequest = onClose,
        title = { Text(if (n.locked) "Locked note" else n.title.ifBlank { "Untitled" }, maxLines = 2, overflow = TextOverflow.Ellipsis) },
        text = {
            Column {
                MenuRow(if (n.pinned) "Unpin" else "Pin") { onClose(); s.setPinned(n.id, !n.pinned) }
                if (n.locked) MenuRow("Remove lock") { onClose(); requireKey(s, act, g) { s.unlockNote(n.id); s.master = null } }
                else MenuRow("Lock note") { onClose(); requireKey(s, act, g) { s.lockNote(n.id); s.master = null } }
                if (!n.locked) MenuRow("Share") {
                    onClose()
                    val i = Intent(Intent.ACTION_SEND).apply { type = "text/plain"; putExtra(Intent.EXTRA_TEXT, (n.title + "\n\n" + n.body).trim()) }
                    act.startActivity(Intent.createChooser(i, "Share note"))
                }
                MenuRow("Delete", Red) { onClose(); confirm = n }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClose) { Text("Cancel") } }
    )
    confirm?.let { c ->
        AlertDialog(
            onDismissRequest = { confirm = null }, text = { Text("Delete this note?") },
            confirmButton = {
                TextButton({
                    confirm = null
                    if (c.locked) requireKey(s, act, g) { s.delete(c.id); s.master = null } else s.delete(c.id)
                }) { Text("Delete") }
            },
            dismissButton = { TextButton({ confirm = null }) { Text("Cancel") } }
        )
    }
}

@Composable
fun EditorScreen(s: Store, act: FragmentActivity, g: Gate, n: Note) {
    val cs = MaterialTheme.colorScheme
    var ask by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    BackHandler { s.close() }
    Column(Modifier.fillMaxSize().padding(horizontal = 20.dp)) {
        Row(Modifier.fillMaxWidth().padding(vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
            Pill("Back", cs.onBackground) { s.close() }
            Spacer(Modifier.weight(1f))
            Pill(if (n.locked) "Unlock" else "Lock", if (n.locked) Red else cs.onBackground) {
                if (n.locked) ask = "Remove the lock from this note? It will be stored without encryption." to
                        { s.update(s.editing!!.copy(locked = false)) }
                else requireKey(s, act, g) { s.update(s.editing!!.copy(locked = true)) }
            }
            Spacer(Modifier.width(8.dp))
            Pill(if (n.pinned) "Unpin" else "Pin", if (n.pinned) Red else cs.onBackground) {
                s.update(n.copy(pinned = !n.pinned, updated = now()))
            }
            Spacer(Modifier.width(8.dp))
            Pill("Delete", Red) { ask = "Delete this note?" to { s.delete(n.id) } }
        }
        Field(n.title, { s.update(n.copy(title = it, updated = now())) }, "Title",
            Modifier.fillMaxWidth().padding(vertical = 8.dp), TextStyle(fontSize = 28.sp, fontWeight = FontWeight.Bold))
        Field(n.body, { s.update(n.copy(body = it, updated = now())) }, "Write something",
            Modifier.fillMaxWidth().weight(1f).padding(bottom = 16.dp),
            TextStyle(fontSize = 16.sp, lineHeight = 26.sp), single = false)
    }
    ask?.let { (msg, go) ->
        AlertDialog(onDismissRequest = { ask = null }, text = { Text(msg) },
            confirmButton = { TextButton({ ask = null; go() }) { Text("OK") } },
            dismissButton = { TextButton({ ask = null }) { Text("Cancel") } })
    }
}

@Composable
fun PinDialog(create: Boolean, error: String, bio: Boolean, onSubmit: (String) -> Unit, onBio: () -> Unit, onCancel: () -> Unit) {
    var a by remember { mutableStateOf("") }
    var b by remember { mutableStateOf("") }
    var local by remember { mutableStateOf("") }
    val kb = KeyboardOptions(keyboardType = KeyboardType.NumberPassword)
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text(if (create) "Create a PIN" else "Enter PIN") },
        text = {
            Column {
                if (create) Text("Locked notes are encrypted with this PIN. If you forget it, they cannot be recovered.",
                    modifier = Modifier.padding(bottom = 12.dp))
                OutlinedTextField(a, { a = it.filter(Char::isDigit).take(4) }, label = { Text("PIN") },
                    singleLine = true, visualTransformation = PasswordVisualTransformation(), keyboardOptions = kb)
                if (create) OutlinedTextField(b, { b = it.filter(Char::isDigit).take(4) }, label = { Text("Repeat PIN") },
                    singleLine = true, visualTransformation = PasswordVisualTransformation(), keyboardOptions = kb,
                    modifier = Modifier.padding(top = 8.dp))
                val msg = local.ifEmpty { error }
                if (msg.isNotEmpty()) Text(msg, color = Red, modifier = Modifier.padding(top = 8.dp))
            }
        },
        confirmButton = {
            TextButton({
                if (a.length != 4) local = "Use exactly 4 digits."
                else if (create && a != b) local = "The PINs do not match."
                else { local = ""; onSubmit(a); a = ""; b = "" }
            }) { Text("OK") }
        },
        dismissButton = {
            Row {
                if (bio) TextButton(onBio) { Text("Fingerprint") }
                TextButton(onCancel) { Text("Cancel") }
            }
        }
    )
}