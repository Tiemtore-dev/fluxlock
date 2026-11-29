package com.fluxlock.app.autofill

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.InputType
import android.text.InputFilter
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.nio.CharBuffer
import java.util.concurrent.Executors

/** Non-exported, no WebView, no saved credentials, one system result. */
class AutofillAuthActivity : Activity() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(null, task, "fluxlock-autofill", 8L * 1024 * 1024) }
    private var ticket: Ticket? = null
    private var providerAuth: ProviderAuth? = null
    private var handedOff = false
    @Volatile private var requestId: String? = null
    @Volatile private var closed = false
    private lateinit var content: LinearLayout
    private var passwordInput: EditText? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(null)
        setResult(RESULT_CANCELED, Intent().putExtras(Bundle()))
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        if (Build.VERSION.SDK_INT < 26 || savedInstanceState != null) { finish(); return }
        val nonce = intent.getStringExtra("nonce")
        if (nonce == null || intent.data?.toString() != "fluxlock-autofill:request/$nonce") { finish(); return }
        val provider = if (Build.VERSION.SDK_INT >= 34)
            runCatching { ProviderRequests.takeAuth(this, intent, nonce) }.getOrNull() else null
        providerAuth = provider
        val current = provider?.ticket ?: Requests.take(nonce)
        if (current == null) { finish(); return }
        ticket = current
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (24 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            isSaveEnabled = false
        }
        setContentView(ScrollView(this).apply { isSaveEnabled = false; addView(content) })
        label("FluXlock — autoriser le remplissage")
        label(current.label)
        label("Chargement du coffre…")
        main.postDelayed({ if (!isFinishing) finish() }, (current.expires - SystemClock.elapsedRealtime()).coerceAtLeast(1))
        work({
            verifyIdentity()
            val prompt = NativeVault.call(this, JSONObject().put("operation", "begin").put("target", current.target())) as JSONObject
            requestId = prompt.getString("request")
            prompt.getString("vault")
        }) { name -> authentication(name) }
    }

    private fun label(text: String) { content.addView(TextView(this).apply { this.text = text; textSize = 17f; setPadding(0, 12, 0, 12) }) }
    private fun button(text: String, action: () -> Unit) {
        content.addView(Button(this).apply { this.text = text; filterTouchesWhenObscured = true; setOnClickListener { action() } })
    }
    private fun authentication(vault: String) {
        content.removeAllViews()
        label("Coffre : $vault")
        label("Destination : ${ticket?.label.orEmpty()}")
        label("Saisissez le mot de passe maître pour cette demande.")
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = "Mot de passe maître"
            isSingleLine = true
            isSaveEnabled = false
            filterTouchesWhenObscured = true
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            filters = arrayOf(InputFilter.LengthFilter(4096))
        }
        passwordInput = input
        content.addView(input)
        button("Continuer") {
            val chars = CharArray(input.length())
            input.text.getChars(0, input.length(), chars, 0)
            input.text.clear()
            val buffer = Charsets.UTF_8.encode(CharBuffer.wrap(chars))
            chars.fill('\u0000')
            val secret = ByteArray(buffer.remaining()).also { buffer.get(it) }
            if (buffer.hasArray()) buffer.array().fill(0)
            work({
                val id = requestId ?: error("Demande absente")
                try { NativeVault.call(this, JSONObject().put("operation", "authenticate").put("request", id), secret) }
                finally { secret.fill(0) }
                accounts(false)
            }) { rows ->
                main.postDelayed({ if (!isFinishing) finish() }, 30_000)
                showAccounts(rows, false)
            }
        }
        button("Annuler") { finish() }
    }
    private fun accounts(enroll: Boolean): JSONArray {
        val rows = NativeVault.call(this,
            JSONObject().put("operation", "accounts").put("request", requestId).put("enroll", enroll)) as JSONArray
        val provider = providerAuth ?: return rows
        val allowed = provider.option.allowedUserIds
        val filtered = JSONArray()
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            val user = row.getString("username")
            if (user.isNotEmpty() && (allowed.isEmpty() || user in allowed)) filtered.put(row)
        }
        return filtered
    }

    private fun showAccounts(rows: JSONArray, enroll: Boolean) {
        content.removeAllViews(); passwordInput = null
        label(ticket?.label.orEmpty())
        label(if (enroll) "Choisissez l'identifiant à associer à cette application." else "Choisissez le compte à remplir.")
        if (rows.length() == 0) label("Aucun identifiant associé.")
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            val needsConsent = row.getBoolean("association_required")
            button("${row.getString("title")}\n${row.getString("username")}") {
                if (needsConsent) confirmAssociation(row.getString("handle"), row.getString("username"))
                else choose(row.getString("handle"), false, row.getString("username"))
            }
        }
        if (!enroll && ticket?.origin == null) button("Associer un autre identifiant…") { work({ accounts(true) }) { showAccounts(it, true) } }
        button("Annuler") { finish() }
    }
    private fun confirmAssociation(handle: String, username: String) {
        val identity = ticket?.identity ?: return
        val dialog = AlertDialog.Builder(this)
            .setTitle("Autoriser cette application")
            .setMessage("L'application ${identity.packageName} recevra cet identifiant. Vérifiez que vous l'avez installée depuis une source fiable.\n\nSignatures SHA-256 :\n${identity.certificates.joinToString("\n")}")
            .setNegativeButton("Annuler", null)
            .setPositiveButton("Associer et remplir") { _, _ -> choose(handle, true, username) }.create()
        dialog.show()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) dialog.window?.setHideOverlayWindows(true)
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).filterTouchesWhenObscured = true
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnTouchListener { _, event ->
            event.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        }
    }
    private fun choose(handle: String, consent: Boolean, username: String) {
        val provider = providerAuth
        if (provider != null && Build.VERSION.SDK_INT >= 34) {
            runCatching {
                verifyIdentity()
                val id = requestId ?: error("Demande absente")
                val output = ProviderRequests.prepareSelection(this, ProviderSelection(provider, id, handle, consent, username))
                setResult(RESULT_OK, output)
                handedOff = true
            }
            finish(); return
        }
        work({
            verifyIdentity()
            NativeVault.call(this, JSONObject().put("operation", "consume").put("request", requestId)
                .put("handle", handle).put("consent", consent)) as JSONObject
        }) { credential ->
            verifyIdentity()
            val form = ticket?.form ?: error("Demande absente")
            val dataset = Dataset.Builder()
            val presentation = android.widget.RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "Identifiant autorisé")
            }
            @Suppress("DEPRECATION")
            form.username?.let { dataset.setValue(it, AutofillValue.forText(credential.getString("username")), presentation) }
            @Suppress("DEPRECATION")
            form.password?.let { dataset.setValue(it, AutofillValue.forText(credential.getString("password")), presentation) }
            val response = FillResponse.Builder().addDataset(dataset.build()).build()
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
            credential.remove("username"); credential.remove("password")
            finish()
        }
    }
    private fun verifyIdentity() {
        val t = ticket ?: error("Demande absente")
        check(t.valid() && AppIdentity.read(this, t.identity.packageName) == t.identity) { "L'application destinataire a changé" }
    }
    private fun <T> work(action: () -> T, success: (T) -> Unit) {
        if (closed) return
        content.isEnabled = false
        // Disable child buttons too; repeated taps must not queue two consumptions.
        for (i in 0 until content.childCount) content.getChildAt(i).isEnabled = false
        worker.execute {
            val result = runCatching { action() }
            main.post {
                try {
                if (!closed && !isFinishing) {
                    content.isEnabled = true
                    for (i in 0 until content.childCount) content.getChildAt(i).isEnabled = true
                    result.fold({ value -> runCatching { success(value) }.onFailure { finish() } }, { error ->
                        label(error.message ?: "Remplissage refusé")
                    })
                }
                } finally {
                    // Includes late/cancelled delivery and exceptions in the UI callback.
                    (result.getOrNull() as? JSONObject)?.let { value ->
                        value.remove("password"); value.remove("username")
                    }
                }
            }
        }
    }
    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (event.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0) return false
        return super.dispatchTouchEvent(event)
    }
    override fun onStop() { super.onStop(); if (!isFinishing) finish() }
    override fun onSaveInstanceState(outState: Bundle) { /* No master, handles or datasets in saved state. */ }
    override fun onDestroy() {
        closed = true
        if (!handedOff) ticket?.cancelled = true
        passwordInput?.text?.clear()
        main.removeCallbacksAndMessages(null)
        worker.execute {
            if (!handedOff) requestId?.let { id -> runCatching { NativeVault.call(this, JSONObject().put("operation", "cancel").put("request", id)) } }
        }
        worker.shutdown()
        super.onDestroy()
    }
}
