package com.fluxlock.app.autofill

import androidx.fragment.app.FragmentActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.PendingIntentHandler
import com.fluxlock.app.BiometricBridge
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
class AutofillAuthActivity : FragmentActivity() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(null, task, "fluxlock-autofill", 8L * 1024 * 1024) }
    private var ticket: Ticket? = null
    private var providerAuth: ProviderAuth? = null
    private var handedOff = false
    @Volatile private var requestId: String? = null
    @Volatile private var closed = false
    private lateinit var content: LinearLayout
    private var passwordInput: EditText? = null
    private var biometricPrompt: BiometricPrompt? = null
    private var biometricAccount: String? = null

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
        val creation = if (provider == null && Build.VERSION.SDK_INT >= 34)
            runCatching { ProviderRequests.takeCreate(this, intent, nonce) }.getOrNull() else null
        val current = provider?.ticket ?: creation ?: Requests.take(nonce)
        if (creation != null) setIntent(Intent())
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
        label(if (current.form?.cards?.isNotEmpty() == true) "FluXlock — autoriser une carte" else if (current.passkeyCreate != null) "FluXlock — créer une passkey" else if (provider?.option is BeginGetPublicKeyCredentialOption) "FluXlock — utiliser une passkey" else if (current.saveDraft != null) "FluXlock — confirmer l’enregistrement" else if (current.form?.totp != null) "FluXlock — autoriser le code TOTP" else "FluXlock — autoriser le remplissage")
        label(current.label)
        label("Chargement du coffre…")
        main.postDelayed({ if (!isFinishing) finish() }, (current.expires - SystemClock.elapsedRealtime()).coerceAtLeast(1))
        work({
            verifyIdentity()
            val passkeyGet = provider?.option as? BeginGetPublicKeyCredentialOption
            val input = if (current.form?.cards?.isNotEmpty() == true) JSONObject()
                .put("operation","begin_card").put("target",current.target()).put("fields",JSONArray(current.form.cards.keys.toList()))
                else if (current.passkeyCreate != null || passkeyGet != null) JSONObject()
                .put("operation", "begin_passkey").put("target", current.target())
                .put("mode", if (passkeyGet != null) "get" else "create")
                .put("options_json", passkeyGet?.requestJson ?: current.passkeyCreate?.options)
                else JSONObject().put("operation", "begin").put("target", current.target()).put("totp", current.form?.totp != null).put("save", current.saveDraft != null)
            val prompt = NativeVault.call(this, input) as JSONObject
            requestId = prompt.getString("request")
            biometricAccount = prompt.optString("biometric_account").takeIf { it.isNotBlank() }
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
        ticket?.saveDraft?.let { draft ->
            label("Compte : ${draft.account()}")
            label("Confirmez que la connexion ou le changement de mot de passe a réussi.")
        }
        if (biometricAccount != null && BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS) {
            button("Autoriser avec la biométrie") { authenticateBiometric(vault) }
        }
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
    private fun authenticateBiometric(vault: String) {
        val account = biometricAccount ?: return
        if (biometricPrompt != null) return
        try {
            verifyIdentity()
            val (cipher, encrypted) = BiometricBridge.prepareDecrypt(this, account)
            val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    biometricPrompt = null
                    val secret = runCatching {
                        verifyIdentity()
                        val verifiedCipher = result.cryptoObject?.cipher ?: error("CryptoObject absent")
                        verifiedCipher.doFinal(encrypted)
                    }.getOrElse { label("Biométrie indisponible. Utilisez le mot de passe maître."); return }
                    if (closed || isFinishing) { secret.fill(0); return }
                    work({
                        try {
                            verifyIdentity()
                            val id = requestId ?: error("Demande absente")
                            NativeVault.call(this@AutofillAuthActivity, JSONObject().put("operation", "authenticate_biometric").put("request", id), secret)
                        } finally { secret.fill(0) }
                        accounts(false)
                    }) { rows ->
                        main.postDelayed({ if (!isFinishing) finish() }, 30_000)
                        showAccounts(rows, false)
                    }
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    biometricPrompt = null
                    if (!closed && !isFinishing) label("Biométrie interrompue. Utilisez le mot de passe maître ou annulez.")
                }
            })
            biometricPrompt = prompt
            val action = if (ticket?.form?.cards?.isNotEmpty() == true) "Autoriser une carte bancaire" else if (ticket?.passkeyCreate != null) "Créer une passkey" else if (providerAuth?.option is BeginGetPublicKeyCredentialOption) "Utiliser une passkey" else if (ticket?.saveDraft != null) "Autoriser l’enregistrement" else if (ticket?.form?.totp != null) "Autoriser un code TOTP" else "Autoriser le remplissage"
            prompt.authenticate(BiometricPrompt.PromptInfo.Builder()
                .setTitle("FluXlock — $action")
                .setSubtitle("${ticket?.label.orEmpty()} · $vault")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Mot de passe maître").build(), BiometricPrompt.CryptoObject(cipher))
        } catch (_: Exception) {
            biometricPrompt = null
            label("Biométrie indisponible. Utilisez le mot de passe maître.")
        }
    }

    private fun accounts(enroll: Boolean): JSONArray {
        val rows = NativeVault.call(this,
            JSONObject().put("operation", "accounts").put("request", requestId).put("enroll", enroll)) as JSONArray
        val provider = providerAuth ?: return rows
        val allowed = (provider.option as? BeginGetPasswordOption)?.allowedUserIds ?: return rows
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
        if (ticket?.saveDraft != null) { showSaveChoices(rows); return }
        if (ticket?.passkeyCreate != null) {
            label("Créer une passkey pour ${ticket?.label.orEmpty()} dans ce coffre.")
            button("Confirmer la création") { createPasskey() }
            button("Annuler") { finish() }
            return
        }
        label(ticket?.label.orEmpty())
        label(if (ticket?.form?.cards?.isNotEmpty() == true) "Choisissez la carte pour cette application." else if (ticket?.form?.totp != null) "Choisissez le compte dont le code TOTP sera rempli." else if (enroll) "Choisissez l'identifiant à associer à cette application." else "Choisissez le compte à remplir.")
        if (rows.length() == 0) label("Aucun identifiant associé.")
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            val needsConsent = row.getBoolean("association_required")
            button("${row.getString("title")}\n${row.getString("username")}") {
                if (needsConsent) confirmAssociation(row.getString("handle"), row.getString("username"))
                else choose(row.getString("handle"), false, row.getString("username"))
            }
        }
        if (!enroll && ticket?.origin == null && ticket?.form?.totp == null && ticket?.form?.cards?.isNotEmpty() != true && ticket?.passkeyCreate == null) button("Associer un autre identifiant…") { work({ accounts(true) }) { showAccounts(it, true) } }
        button("Annuler") { finish() }
    }
    private fun showSaveChoices(rows: JSONArray) {
        val draft = ticket?.saveDraft ?: return
        val username = draft.account()
        label("Destination : ${ticket?.label.orEmpty()}")
        label("Compte : $username")
        var matching = 0
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            if (!row.getBoolean("association_required") && row.getString("username") == username) {
                matching++
                button("Mettre à jour ${row.getString("title")}") { commitSave(row.getString("handle")) }
            }
        }
        if (matching == 0) button("Enregistrer le nouveau compte") { commitSave("new") }
        button("Annuler") { finish() }
    }

    private fun commitSave(selection: String) {
        val draft = ticket?.saveDraft ?: return
        val (username, password) = draft.copy() ?: return
        work({
            try {
                verifyIdentity()
                val buffer = Charsets.UTF_8.encode(CharBuffer.wrap(password))
                val bytes = ByteArray(buffer.remaining()).also { buffer.get(it) }
                if (buffer.hasArray()) buffer.array().fill(0)
                try {
                    NativeVault.call(this, JSONObject().put("operation", "commit_save").put("request", requestId)
                        .put("selection", selection).put("username", String(username)), bytes)
                } finally { bytes.fill(0) }
            } finally { username.fill('\u0000'); password.fill('\u0000') }
        }) {
            draft.clear()
            if (ticket?.credentialCreate == true && Build.VERSION.SDK_INT >= 34) {
                val output = Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, CreatePasswordResponse()) }
                setResult(RESULT_OK, output)
                finish()
                return@work
            }
            content.removeAllViews()
            label("Enregistrement confirmé dans le coffre FluXlock.")
            button("Fermer") { finish() }
        }
    }

    private fun retrySaveAuthorization() {
        val current=ticket ?: return
        if(current.saveDraft==null || !current.valid()) return
        work({
            verifyIdentity()
            val prompt=NativeVault.call(this,JSONObject().put("operation","begin").put("target",current.target()).put("save",true)) as JSONObject
            requestId=prompt.getString("request")
            biometricAccount=prompt.optString("biometric_account").takeIf {it.isNotBlank()}
            prompt.getString("vault")
        }) {name->authentication(name)}
    }

    private fun createPasskey() {
        val creation = ticket?.passkeyCreate ?: return
        if (Build.VERSION.SDK_INT < 34) return
        work({
            verifyIdentity()
            NativeVault.call(this, JSONObject().put("operation", "complete_passkey").put("request", requestId)
                .put("mode", "create").put("options_json", creation.options).put("client_data_hash", creation.clientDataHash)) as JSONObject
        }) { response ->
            verifyIdentity()
            val result = Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, CreatePublicKeyCredentialResponse(response.toString())) }
            setResult(RESULT_OK, result)
            finish()
        }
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
            val input = if (ticket?.form?.cards?.isNotEmpty() == true) JSONObject()
                .put("operation","consume_card").put("request",requestId).put("handle",handle)
                else JSONObject().put("operation", "consume").put("request", requestId).put("handle", handle).put("consent", consent)
            NativeVault.call(this,input) as JSONObject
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
            @Suppress("DEPRECATION")
            form.totp?.let { id ->
                val code = credential.getString("code")
                require(code.length in 6..8 && code.all { it in '0'..'9' })
                dataset.setValue(id, AutofillValue.forText(code), presentation)
            }
            for ((role,id) in form.cards) {
                if (!credential.has(role)) continue
                @Suppress("DEPRECATION")
                dataset.setValue(id,AutofillValue.forText(credential.getString(role)),presentation)
            }
            val response = FillResponse.Builder().addDataset(dataset.build()).build()
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
            credential.keys().asSequence().toList().forEach{credential.remove(it)}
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
                        if (ticket?.saveDraft != null && ticket?.valid() == true) {
                            button("Recommencer l’autorisation") { retrySaveAuthorization() }
                        }
                    })
                }
                } finally {
                    // Includes late/cancelled delivery and exceptions in the UI callback.
                    (result.getOrNull() as? JSONObject)?.let { value ->
                        value.keys().asSequence().toList().forEach{value.remove(it)}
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
        biometricPrompt?.cancelAuthentication()
        if (!handedOff) {
            ticket?.cancelled = true
            if (Build.VERSION.SDK_INT >= 34) ticket?.let { ProviderRequests.finish(it) }
        }
        passwordInput?.text?.clear()
        ticket?.saveDraft?.clear()
        main.removeCallbacksAndMessages(null)
        worker.execute {
            if (!handedOff) requestId?.let { id -> runCatching { NativeVault.call(this, JSONObject().put("operation", "cancel").put("request", id)) } }
        }
        worker.shutdown()
        super.onDestroy()
    }
}
