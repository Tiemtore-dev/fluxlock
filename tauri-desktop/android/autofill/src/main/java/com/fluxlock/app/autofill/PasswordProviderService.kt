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
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePublicKeyCredentialRequest
import org.json.JSONObject
import java.util.concurrent.Executors
import androidx.credentials.provider.*
import androidx.credentials.exceptions.*
import com.fluxlock.app.R
import java.security.MessageDigest
import java.security.SecureRandom

@RequiresApi(34)
class PasswordProviderService : CredentialProviderService() {
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(null, task, "fluxlock-provider-query", 8L * 1024 * 1024) }

    override fun onBeginGetCredentialRequest(request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>) {
        if (cancellationSignal.isCanceled) return
        worker.execute {
            try {
                val caller = request.callingAppInfo ?: error("Appelant absent")
                val ticket = ProviderRequests.target(this, caller)
                val passkey = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().singleOrNull()
                val password = request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>().singleOrNull()
                val option = if (passkey != null && ticket.origin != null &&
                    NativeVault.call(this, JSONObject().put("operation", "passkey_available")
                        .put("mode", "get").put("target", ticket.target()).put("options_json", passkey.requestJson)) == true) passkey
                    else password
                if (option == null) { if (!cancellationSignal.isCanceled) callback.onResult(BeginGetCredentialResponse()); return@execute }
                val auth = ProviderAuth(ticket, option)
                val pending = ProviderRequests.addAuth(this, auth)
                cancellationSignal.setOnCancelListener { auth.ticket.cancelled = true; pending.cancel() }
                if (!cancellationSignal.isCanceled) callback.onResult(BeginGetCredentialResponse(
                    authenticationActions = listOf(AuthenticationAction(if (option is BeginGetPublicKeyCredentialOption) "Passkey FluXlock" else "Autoriser avec FluXlock", pending))))
            } catch (_: Exception) {
                if (!cancellationSignal.isCanceled) callback.onResult(BeginGetCredentialResponse())
            }
        }
    }
    override fun onBeginCreateCredentialRequest(request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>) {
        if (cancellationSignal.isCanceled) return
        worker.execute {
            try {
                val ticket = ProviderRequests.target(this, request.callingAppInfo ?: error("Appelant absent"))
                val options = when (request) {
                    is BeginCreatePublicKeyCredentialRequest -> {
                        require(ticket.origin != null)
                        require(NativeVault.call(this, JSONObject().put("operation", "passkey_available")
                            .put("mode", "create").put("target", ticket.target()).put("options_json", request.requestJson)) == true)
                        request.requestJson
                    }
                    is BeginCreatePasswordCredentialRequest -> null
                    else -> throw IllegalArgumentException("Demande incompatible")
                }
                val pending = ProviderRequests.addCreate(this, ProviderCreation(ticket, options))
                cancellationSignal.setOnCancelListener { ticket.cancelled = true; pending.cancel() }
                if (!cancellationSignal.isCanceled) callback.onResult(BeginCreateCredentialResponse(listOf(CreateEntry("FluXlock", pending))))
            } catch (_: Exception) {
                if (!cancellationSignal.isCanceled) callback.onError(CreateCredentialUnsupportedException("Demande ou origine non vérifiable"))
            }
        }
    }
    override fun onDestroy() { worker.shutdownNow(); super.onDestroy() }

    override fun onClearCredentialStateRequest(request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>) {
        if (cancellationSignal.isCanceled) return
        worker.execute {
            try {
                val caller=ProviderRequests.target(this,request.callingAppInfo)
                val requests=ProviderRequests.clear(caller.identity)
                for (id in requests) runCatching { NativeVault.call(this,JSONObject().put("operation","cancel").put("request",id)) }
                if (!cancellationSignal.isCanceled) callback.onResult(null)
            } catch (_:Exception) {
                if (!cancellationSignal.isCanceled) callback.onError(ClearCredentialUnknownException("Appelant non vérifiable"))
            }
        }
    }
}

internal data class ProviderAuth(val ticket: Ticket, val option: BeginGetCredentialOption)
internal data class ProviderSelection(val auth: ProviderAuth, val requestId: String, val handle: String,
    val consent: Boolean, val username: String, val finalOptions: String? = null, val clientDataHash: String? = null)
internal data class ProviderCreation(val ticket: Ticket, val options: String?)

@RequiresApi(34)
internal object ProviderRequests {
    private val auth = linkedMapOf<String, ProviderAuth>()
    private val selections = linkedMapOf<String, ProviderSelection>()
    private val creations = linkedMapOf<String, ProviderCreation>()
    private val active = linkedSetOf<Ticket>()
    private val cleanup = Handler(Looper.getMainLooper())
    private fun nonce(): String = ByteArray(32).also { SecureRandom().nextBytes(it) }
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun pending(context: Context, activity: Class<out Activity>, id: String): PendingIntent = PendingIntent.getActivity(
        context, id.hashCode(), Intent(context, activity).setData(Uri.parse("fluxlock-autofill:request/$id")).putExtra("nonce", id),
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
        require(actual.identity == value.ticket.identity && actual.origin == value.ticket.origin)
        when (val original = value.option) {
            is BeginGetPasswordOption -> {
                val option = request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>().singleOrNull() ?: return null
                require(option.id == original.id && option.allowedUserIds == original.allowedUserIds)
            }
            is BeginGetPublicKeyCredentialOption -> {
                val option = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().singleOrNull() ?: return null
                require(option.id == original.id && option.requestJson == original.requestJson && actual.origin != null)
            }
            else -> return null
        }
        active.removeAll { !it.valid() }
        active.add(value.ticket)
        return value
    }
    @Synchronized fun prepareSelection(context: Context, value: ProviderSelection): Intent {
        selections.entries.removeAll { !it.value.auth.ticket.valid() }
        require(selections.size < 8 && value.username.isNotEmpty())
        val id = nonce(); selections[id] = value
        cleanup.postDelayed({ synchronized(this) { selections.remove(id) } }, 30_000)
        val selection = pending(context, CredentialResultActivity::class.java, id)
        val entry = when (val option = value.auth.option) {
            is BeginGetPasswordOption -> PasswordCredentialEntry(context, value.username, selection, option, isAutoSelectAllowed = false)
            is BeginGetPublicKeyCredentialOption -> PublicKeyCredentialEntry(context = context, username = value.username,
                pendingIntent = selection, beginGetPublicKeyCredentialOption = option, isAutoSelectAllowed = false)
            else -> error("Demande incompatible")
        }
        return Intent().also { PendingIntentHandler.setBeginGetCredentialResponse(it,
            BeginGetCredentialResponse(credentialEntries = listOf(entry))) }
    }
    @Synchronized fun takeSelection(context: Context, intent: Intent, id: String): ProviderSelection? {
        val value = selections.remove(id)?.takeIf { it.auth.ticket.valid() } ?: return null
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return null
        val actual = target(context, request.callingAppInfo)
        require(actual.identity == value.auth.ticket.identity && actual.origin == value.auth.ticket.origin)
        when (val original = value.auth.option) {
            is BeginGetPasswordOption -> {
                val option = request.credentialOptions.filterIsInstance<GetPasswordOption>().singleOrNull() ?: return null
                require(option.allowedUserIds == original.allowedUserIds &&
                    (option.allowedUserIds.isEmpty() || value.username in option.allowedUserIds))
                return value
            }
            is BeginGetPublicKeyCredentialOption -> {
                val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().singleOrNull() ?: return null
                require(actual.origin != null && option.requestJson == original.requestJson)
                val hash = option.clientDataHash ?: return null
                require(hash.size == 32)
                return value.copy(finalOptions = option.requestJson, clientDataHash = hash.toHex())
            }
            else -> return null
        }
    }

    @Synchronized fun addCreate(context: Context, creation: ProviderCreation): PendingIntent {
        creations.entries.removeAll { !it.value.ticket.valid() }
        require(creations.size < 8)
        val id = nonce(); creations[id] = creation
        val intent = pending(context, AutofillAuthActivity::class.java, id)
        cleanup.postDelayed({ synchronized(this) { creations.remove(id) }; intent.cancel() }, 60_000)
        return intent
    }

    @Synchronized fun takeCreate(context: Context, intent: Intent, id: String): Ticket? {
        val creation = creations.remove(id)?.takeIf { it.ticket.valid() } ?: return null
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return null
        val actual = target(context, request.callingAppInfo)
        require(actual.identity == creation.ticket.identity && actual.origin == creation.ticket.origin)
        when (val final = request.callingRequest) {
            is CreatePublicKeyCredentialRequest -> {
                require(actual.origin != null && final.requestJson == creation.options)
                val hash = final.clientDataHash ?: return null
                require(hash.size == 32)
                creation.ticket.passkeyCreate = PasskeyCreation(final.requestJson, hash.toHex())
            }
            is CreatePasswordRequest -> {
                require(creation.options == null && final.id.length in 1..1024 && final.password.length in 1..4096)
                creation.ticket.saveDraft = SaveDraft(final.id.toCharArray(), final.password.toCharArray())
            }
            else -> return null
        }
        creation.ticket.credentialCreate = true
        active.removeAll { !it.valid() }
        active.add(creation.ticket)
        return creation.ticket
    }

    @Synchronized fun finish(ticket: Ticket) { active.remove(ticket) }

    @Synchronized fun clear(identity: AppIdentity): List<String> {
        for (ticket in active.filter { it.identity==identity }) ticket.cancelled=true
        active.removeAll { !it.valid() }
        auth.entries.removeAll { entry ->
            if (entry.value.ticket.identity==identity) {entry.value.ticket.cancelled=true;true} else false
        }
        creations.entries.removeAll { entry ->
            if (entry.value.ticket.identity==identity) {entry.value.ticket.cancelled=true;entry.value.ticket.saveDraft?.clear();true} else false
        }
        val ids=selections.values.filter { it.auth.ticket.identity==identity }.map { it.requestId }
        selections.entries.removeAll { entry ->
            if (entry.value.auth.ticket.identity==identity) {entry.value.auth.ticket.cancelled=true;true} else false
        }
        return ids
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 255) }
}
