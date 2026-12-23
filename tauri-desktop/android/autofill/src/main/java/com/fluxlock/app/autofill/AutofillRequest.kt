package com.fluxlock.app.autofill

import android.app.assist.AssistStructure
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.text.InputType
import android.view.autofill.AutofillId
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom

internal data class AppIdentity(val packageName: String, val certificates: List<String>) {
    fun json() = JSONObject().put("kind", "app").put("package", packageName)
        .put("certificates", JSONArray(certificates))

    companion object {
        @Suppress("DEPRECATION")
        fun read(context: Context, packageName: String): AppIdentity {
            val pm = context.packageManager
            val signatures = if (Build.VERSION.SDK_INT >= 28) {
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                    .signingInfo?.apkContentsSigners
            } else pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
            require(!signatures.isNullOrEmpty() && signatures.size <= 16)
            val hashes = signatures.map { signature ->
                MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                    .joinToString("") { "%02x".format(it.toInt() and 255) }
            }.distinct().sorted()
            return AppIdentity(packageName, hashes)
        }
    }
}

internal data class Form(val identity: AppIdentity, val username: AutofillId?, val password: AutofillId?, val totp: AutofillId? = null, val newPassword: AutofillId? = null, val confirmation: AutofillId? = null, val cards: Map<String,AutofillId> = emptyMap()) {
    val ids: Array<AutofillId> get() = if (cards.isNotEmpty()) cards.values.toTypedArray() else listOfNotNull(if (newPassword == null) username else null, if (newPassword == null) password else null, totp).toTypedArray()
    val savePassword: AutofillId? get() = newPassword ?: password
}

/** No field values are read. Web origins absent from this API are never guessed. */
internal object FormParser {
    fun parse(context: Context, structure: AssistStructure): Form? {
        if (Build.VERSION.SDK_INT < 26 || structure.windowNodeCount !in 1..8) return null
        val component = structure.activityComponent ?: return null
        if (component.packageName == context.packageName) return null
        val usernames = linkedSetOf<AutofillId>()
        val passwords = linkedSetOf<AutofillId>()
        val totps = linkedSetOf<AutofillId>()
        val newPasswords = linkedSetOf<AutofillId>()
        val cardFields = linkedMapOf<String,AutofillId>()
        var ambiguousCard = false
        var focusedCard = false
        var focusedTotp = false
        var visited = 0
        fun visit(node: AssistStructure.ViewNode, depth: Int) {
            require(++visited <= 2048 && depth <= 32)
            require(node.webDomain.isNullOrEmpty() && node.htmlInfo == null &&
                !(node.className ?: "").contains("WebView", ignoreCase = true))
            if (Build.VERSION.SDK_INT >= 28) require(node.webScheme.isNullOrEmpty())
            val id = node.autofillId
            if (id != null && node.autofillType == android.view.View.AUTOFILL_TYPE_TEXT &&
                node.visibility == android.view.View.VISIBLE) {
                val hints = node.autofillHints?.map { it.lowercase(java.util.Locale.ROOT) }.orEmpty()
                val variation = node.inputType and InputType.TYPE_MASK_VARIATION
                val text = node.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT
                val cardRole = hints.mapNotNull { hint -> when(hint) {
                    "creditcardnumber" -> "number"
                    "creditcardexpirationmonth" -> "month"
                    "creditcardexpirationyear" -> "year"
                    "creditcardexpirationdate" -> "expiry"
                    "creditcardsecuritycode" -> "cvc"
                    "creditcardname" -> "holder"
                    else -> null
                }}.distinct()
                if (cardRole.size == 1) {
                    if (cardFields.put(cardRole.single(),id)!=null) ambiguousCard=true
                    focusedCard=focusedCard || node.isFocused
                } else if (cardRole.size > 1) {
                    ambiguousCard=true
                    focusedCard=focusedCard || node.isFocused
                } else if (hints.any { it in setOf("totp", "totpcode", "authenticatorcode") } &&
                    hints.none { it.contains("sms") || it.contains("recovery") || it.contains("transaction") || it.startsWith("creditcard") }) {
                    totps.add(id)
                    focusedTotp = focusedTotp || node.isFocused
                } else if ("newpassword" in hints) {
                    newPasswords.add(id)
                } else if (hints.any { it.startsWith("creditcard") ||
                    it.contains("otp") || it.contains("recovery") || it.contains("transaction") }) {
                    // Never put a saved password in registration or payment fields.
                } else if ("password" in hints || (text && variation in setOf(
                    InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD))) passwords.add(id)
                else if (hints.any { it in setOf("username", "emailaddress", "email") } ||
                    (text && variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS)) usernames.add(id)
            }
            require(node.childCount in 0..2048)
            for (i in 0 until node.childCount) visit(node.getChildAt(i), depth + 1)
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, 0)
        val identity = AppIdentity.read(context, component.packageName)
        if (focusedCard) {
            if (ambiguousCard || "number" !in cardFields || "expiry" in cardFields && ("month" in cardFields || "year" in cardFields)) return null
            return Form(identity,null,null,cards=cardFields)
        }
        if (focusedTotp) {
            // No SMS/transaction inference, no arbitrary digit groups.
            if (totps.size != 1) return null
            return Form(identity, null, null, totps.single())
        }
        if (passwords.size > 1 || newPasswords.size > 2 || usernames.size > 1 ||
            passwords.isEmpty() && newPasswords.isEmpty() && usernames.isEmpty()) return null
        return Form(identity, usernames.firstOrNull(), passwords.firstOrNull(), newPassword = newPasswords.firstOrNull(), confirmation = newPasswords.drop(1).firstOrNull())
    }

    // Only the exact, previously parsed IDs are read when Android delivers a
    // SaveRequest. No general text collection or reading on focus/fill.
    fun saveValue(structure: AssistStructure, id: AutofillId): CharArray? {
        var visited = 0
        fun visit(node: AssistStructure.ViewNode, depth: Int): CharArray? {
            require(++visited <= 2048 && depth <= 32)
            if (node.autofillId == id) {
                val value = node.autofillValue ?: return null
                if (!value.isText) return null
                val text = value.textValue
                require(text.length in 1..4096)
                return CharArray(text.length) { text[it] }
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i), depth + 1)?.let { return it }
            return null
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, 0)?.let { return it }
        return null
    }
}

internal class SaveDraft(private val username: CharArray, private val password: CharArray) {
    private var consumed = false
    @Synchronized fun account(): String = if (consumed) "" else String(username)
    @Synchronized fun copy(): Pair<CharArray, CharArray>? {
        if (consumed) return null
        return username.clone() to password.clone()
    }
    @Synchronized fun clear() { consumed = true; username.fill('\u0000'); password.fill('\u0000') }
}


internal data class PasskeyCreation(val options: String, val clientDataHash: String)

internal class Ticket(val identity: AppIdentity, val form: Form? = null, val origin: String? = null, var saveDraft: SaveDraft? = null,
    val expires: Long = SystemClock.elapsedRealtime() + 60_000) {
    @Volatile var cancelled = false
    var passkeyCreate: PasskeyCreation? = null
    var credentialCreate = false
    fun valid() = !cancelled && SystemClock.elapsedRealtime() < expires
    val label: String get() = origin ?: identity.packageName
    fun target(): JSONObject = origin?.let { JSONObject().put("kind", "web").put("origin", it) } ?: identity.json()
}

internal object Requests {
    private val requests = linkedMapOf<String, Ticket>()
    @Synchronized fun create(form: Form, saveDraft: SaveDraft? = null): Pair<String, Ticket> {
        requests.entries.removeAll { entry -> if (!entry.value.valid()) { entry.value.saveDraft?.clear(); true } else false }
        require(requests.size < 8)
        val bytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
        val ticket = Ticket(form.identity, form, saveDraft = saveDraft)
        requests[nonce] = ticket
        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({ cancel(nonce) }, 60_000)
        return nonce to ticket
    }
    @Synchronized fun take(nonce: String): Ticket? {
        val ticket = requests.remove(nonce) ?: return null
        if (!ticket.valid()) { ticket.saveDraft?.clear(); return null }
        return ticket
    }
    @Synchronized fun cancel(nonce: String) {
        requests.remove(nonce)?.let { it.cancelled = true; it.saveDraft?.clear() }
    }
}
