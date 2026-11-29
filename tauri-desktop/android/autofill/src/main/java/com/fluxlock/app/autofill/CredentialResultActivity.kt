package com.fluxlock.app.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PasswordCredential
import androidx.credentials.provider.PendingIntentHandler
import org.json.JSONObject
import java.util.concurrent.Executors

/** Final system selection: the previously chosen handle is consumed once. */
class CredentialResultActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(null, task, "fluxlock-credential", 8L * 1024 * 1024) }
    @Volatile private var closed = false
    private var selection: ProviderSelection? = null
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(null)
        setResult(RESULT_CANCELED, Intent().putExtras(Bundle()))
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT < 34 || savedInstanceState != null) { finish(); return }
        window.setHideOverlayWindows(true)
        val nonce = intent.getStringExtra("nonce")
        if (nonce == null || intent.data?.toString() != "fluxlock-autofill:request/$nonce") { finish(); return }
        val chosen = runCatching { ProviderRequests.takeSelection(this, intent, nonce) }.getOrNull()
        if (chosen == null) { finish(); return }
        selection = chosen
        worker.execute {
            val result = runCatching {
                val identity = AppIdentity.read(this, chosen.auth.ticket.identity.packageName)
                check(chosen.auth.ticket.valid() && identity == chosen.auth.ticket.identity)
                NativeVault.call(this, JSONObject().put("operation", "consume").put("request", chosen.requestId)
                    .put("handle", chosen.handle).put("consent", chosen.consent)) as JSONObject
            }
            runOnUiThread {
                result.onSuccess { credential ->
                    try {
                        if (!closed && !isFinishing) runCatching {
                        check(chosen.auth.ticket.valid() && AppIdentity.read(this, chosen.auth.ticket.identity.packageName) == chosen.auth.ticket.identity)
                        check(credential.getString("username") == chosen.username)
                        val response = GetCredentialResponse(PasswordCredential(chosen.username, credential.getString("password")))
                        val output = Intent().also { PendingIntentHandler.setGetCredentialResponse(it, response) }
                        setResult(RESULT_OK, output)
                        }
                    } finally { credential.remove("password"); credential.remove("username") }
                }
                finish()
            }
        }
    }
    override fun onStop() { super.onStop(); if (!isFinishing) finish() }
    override fun onSaveInstanceState(outState: Bundle) { }
    override fun onDestroy() {
        closed = true
        selection?.let { value ->
            value.auth.ticket.cancelled = true
            worker.execute { runCatching { NativeVault.call(this, JSONObject().put("operation", "cancel").put("request", value.requestId)) } }
        }
        worker.shutdown()
        super.onDestroy()
    }
}
