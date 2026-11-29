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

internal data class Form(val identity: AppIdentity, val username: AutofillId?, val password: AutofillId?) {
    val ids: Array<AutofillId> get() = listOfNotNull(username, password).toTypedArray()
}

/** No field values are read. Web origins absent from this API are never guessed. */
internal object FormParser {
    fun parse(context: Context, structure: AssistStructure): Form? {
        if (Build.VERSION.SDK_INT < 26 || structure.windowNodeCount !in 1..8) return null
        val component = structure.activityComponent ?: return null
        if (component.packageName == context.packageName) return null
        val usernames = linkedSetOf<AutofillId>()
        val passwords = linkedSetOf<AutofillId>()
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
                if (hints.any { it == "newpassword" || it.startsWith("creditcard") }) {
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
        if (passwords.size > 1 || usernames.size > 1 || passwords.isEmpty() && usernames.isEmpty()) return null
        return Form(AppIdentity.read(context, component.packageName), usernames.firstOrNull(), passwords.firstOrNull())
    }
}

internal class Ticket(val identity: AppIdentity, val form: Form? = null, val origin: String? = null,
    val expires: Long = SystemClock.elapsedRealtime() + 60_000) {
    @Volatile var cancelled = false
    fun valid() = !cancelled && SystemClock.elapsedRealtime() < expires
    val label: String get() = origin ?: identity.packageName
    fun target(): JSONObject = origin?.let { JSONObject().put("kind", "web").put("origin", it) } ?: identity.json()
}

internal object Requests {
    private val requests = linkedMapOf<String, Ticket>()
    @Synchronized fun create(form: Form): Pair<String, Ticket> {
        requests.entries.removeAll { !it.value.valid() }
        require(requests.size < 8)
        val bytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
        val ticket = Ticket(form.identity, form)
        requests[nonce] = ticket
        return nonce to ticket
    }
    @Synchronized fun take(nonce: String): Ticket? = requests.remove(nonce)?.takeIf { it.valid() }
    @Synchronized fun cancel(nonce: String) { requests.remove(nonce)?.cancelled = true }
}
