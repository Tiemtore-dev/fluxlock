package com.fluxlock.app.autofill

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.Handler
import android.os.Looper
import androidx.annotation.RequiresApi
import androidx.credentials.GetPasswordOption
import androidx.credentials.provider.*
import androidx.credentials.exceptions.*
import com.fluxlock.app.R
import java.security.MessageDigest
import java.security.SecureRandom

@RequiresApi(34)
class PasswordProviderService : CredentialProviderService() {
    override fun onBeginGetCredentialRequest(request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>) {
        if (cancellationSignal.isCanceled) return
        try {
            val options = request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>()
            if (options.size != 1 || request.callingAppInfo == null) {
                callback.onResult(BeginGetCredentialResponse()); return
            }
            val ticket = ProviderRequests.target(this, request.callingAppInfo ?: error("Appelant absent"))
            val auth = ProviderAuth(ticket, options.single())
            val pending = ProviderRequests.addAuth(this, auth)
            cancellationSignal.setOnCancelListener { auth.ticket.cancelled = true; pending.cancel() }
            if (!cancellationSignal.isCanceled) callback.onResult(BeginGetCredentialResponse(
                authenticationActions = listOf(AuthenticationAction("Autoriser avec FluXlock", pending))))
        } catch (_: Exception) {
            if (!cancellationSignal.isCanceled) callback.onError(GetCredentialUnknownException("Appelant ou origine non vérifiable"))
        }
    }
    override fun onBeginCreateCredentialRequest(request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>) {
        if (!cancellationSignal.isCanceled) callback.onError(CreateCredentialUnsupportedException("La création Android n'est pas prise en charge"))
    }
    override fun onClearCredentialStateRequest(request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>) {
        // No sticky account selection or authenticated session is kept for a client.
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }
}

internal data class ProviderAuth(val ticket: Ticket, val option: BeginGetPasswordOption)
internal data class ProviderSelection(val auth: ProviderAuth, val requestId: String, val handle: String,
    val consent: Boolean, val username: String)

@RequiresApi(34)
internal object ProviderRequests {
    private val auth = linkedMapOf<String, ProviderAuth>()
    private val selections = linkedMapOf<String, ProviderSelection>()
    private val cleanup = Handler(Looper.getMainLooper())
    private fun nonce(): String = ByteArray(32).also { SecureRandom().nextBytes(it) }
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun pending(context: Context, activity: Class<out Activity>, id: String): PendingIntent = PendingIntent.getActivity(
        context, 0, Intent(context, activity).setData(Uri.parse("fluxlock-autofill:request/$id")).putExtra("nonce", id),
        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT)

    fun target(context: Context, caller: CallingAppInfo): Ticket {
        val identity = AppIdentity.read(context, caller.packageName)
        val supplied = caller.signingInfo.apkContentsSigners.map { signature ->
            MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                .joinToString("") { "%02x".format(it.toInt() and 255) }
        }.distinct().sorted()
        check(supplied == identity.certificates)
        val allowlist = context.resources.openRawResource(R.raw.privileged_browsers).bufferedReader().use { it.readText() }
        // Throws for a non-null origin from an untrusted package/certificate.
        val origin = caller.getOrigin(allowlist)
        if (origin != null) {
            val uri = Uri.parse(origin)
            require(origin.length <= 2048 && uri.scheme == "https" && !uri.host.isNullOrEmpty() &&
                uri.userInfo == null && uri.query == null && uri.fragment == null && uri.path.isNullOrEmpty())
        }
        return Ticket(identity, origin = origin)
    }
    @Synchronized fun addAuth(context: Context, value: ProviderAuth): PendingIntent {
        auth.entries.removeAll { !it.value.ticket.valid() }
        require(auth.size < 8)
        val id = nonce(); auth[id] = value
        val intent = pending(context, AutofillAuthActivity::class.java, id)
        cleanup.postDelayed({ synchronized(this) { auth.remove(id) }; intent.cancel() }, 60_000)
        return intent
    }
    @Synchronized fun takeAuth(context: Context, intent: Intent, id: String): ProviderAuth? {
        val value = auth.remove(id)?.takeIf { it.ticket.valid() } ?: return null
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return null
        val actual = request.callingAppInfo?.let { target(context, it) } ?: return null
        val option = request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>().singleOrNull() ?: return null
        require(actual.identity == value.ticket.identity && actual.origin == value.ticket.origin &&
            option.id == value.option.id && option.allowedUserIds == value.option.allowedUserIds)
        return value
    }
    @Synchronized fun prepareSelection(context: Context, value: ProviderSelection): Intent {
        selections.entries.removeAll { !it.value.auth.ticket.valid() }
        require(selections.size < 8 && value.username.isNotEmpty())
        val id = nonce(); selections[id] = value
        cleanup.postDelayed({ synchronized(this) { selections.remove(id) } }, 30_000)
        val entry = PasswordCredentialEntry(context, value.username,
            pending(context, CredentialResultActivity::class.java, id), value.auth.option, isAutoSelectAllowed = false)
        return Intent().also { PendingIntentHandler.setBeginGetCredentialResponse(it,
            BeginGetCredentialResponse(credentialEntries = listOf(entry))) }
    }
    @Synchronized fun takeSelection(context: Context, intent: Intent, id: String): ProviderSelection? {
        val value = selections.remove(id)?.takeIf { it.auth.ticket.valid() } ?: return null
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return null
        val actual = target(context, request.callingAppInfo)
        val options = request.credentialOptions.filterIsInstance<GetPasswordOption>()
        require(options.size == 1 && actual.identity == value.auth.ticket.identity && actual.origin == value.auth.ticket.origin)
        val allowed = options.single().allowedUserIds
        require(allowed == value.auth.option.allowedUserIds && (allowed.isEmpty() || value.username in allowed))
        return value
    }
}
