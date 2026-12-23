package com.fluxlock.app.autofill

import android.app.PendingIntent
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.service.autofill.SaveInfo
import android.widget.RemoteViews
import org.json.JSONObject
import java.util.concurrent.Executors

class FluxAutofillService : AutofillService() {
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(null, task, "fluxlock-autofill-query", 8L * 1024 * 1024) }

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        if (cancellationSignal.isCanceled) return
        worker.execute { fillRequest(request, cancellationSignal, callback) }
    }

    private fun fillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        if (cancellationSignal.isCanceled) return
        var nonce: String? = null
        try {
            val structure = request.fillContexts.lastOrNull()?.structure
            val form = structure?.let { FormParser.parse(this, it) }
            if (form == null) { callback.onSuccess(null); return }
            if (form.totp != null) {
                val available = NativeVault.call(this, JSONObject().put("operation", "totp_available")
                    .put("target", form.identity.json())) == true
                if (cancellationSignal.isCanceled) return
                if (!available) { callback.onSuccess(null); return }
            }
            val builder = FillResponse.Builder()
            val saveInfo = if (Build.VERSION.SDK_INT >= 28 && form.totp == null && form.cards.isEmpty()) saveInfo(form) else null
            if (saveInfo != null) builder.setSaveInfo(saveInfo)
            if (form.ids.isEmpty()) {
                callback.onSuccess(if (saveInfo == null) null else builder.build())
                return
            }
            val (id, ticket) = Requests.create(form)
            nonce = id
            val intent = Intent(this, AutofillAuthActivity::class.java).apply {
                data = Uri.parse("fluxlock-autofill:request/$id")
                putExtra("nonce", id)
            }
            val flags = PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_CANCEL_CURRENT or
                if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            val pending = PendingIntent.getActivity(this, 0, intent, flags)
            cancellationSignal.setOnCancelListener {
                ticket.cancelled = true; Requests.cancel(id); pending.cancel()
            }
            if (cancellationSignal.isCanceled) return
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, if (form.cards.isNotEmpty()) "Choisir une carte FluXlock" else if (form.totp != null) "Code TOTP FluXlock" else "Autoriser avec FluXlock")
            }
            if (Build.VERSION.SDK_INT >= 33) builder.setAuthentication(form.ids, pending.intentSender,
                Presentations.Builder().setMenuPresentation(presentation).build())
            else {
                @Suppress("DEPRECATION")
                builder.setAuthentication(form.ids, pending.intentSender, presentation)
            }
            callback.onSuccess(builder.build())
        } catch (_: Exception) {
            nonce?.let { Requests.cancel(it) }
            if (!cancellationSignal.isCanceled) callback.onSuccess(null)
        }
    }
    private fun saveInfo(form: Form): SaveInfo? {
        val password = form.savePassword
        if (password != null) {
            val builder = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD, listOfNotNull(password,form.confirmation).toTypedArray())
            form.username?.let { builder.setOptionalIds(arrayOf(it)) }
            return builder.build()
        }
        if (Build.VERSION.SDK_INT >= 29 && form.username != null) {
            return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME, arrayOf(form.username))
                .setFlags(SaveInfo.FLAG_DELAY_SAVE).build()
        }
        return null
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        if (Build.VERSION.SDK_INT < 28) {
            callback.onFailure("La confirmation authentifiée nécessite Android 9 ou plus.")
            return
        }
        worker.execute {
            var username: CharArray? = null
            var password: CharArray? = null
            var nonce: String? = null
            try {
                var form: Form? = null
                var identity: AppIdentity? = null
                require(request.fillContexts.size in 1..16)
                for (context in request.fillContexts.asReversed()) {
                    val component = context.structure.activityComponent ?: error("Application absente")
                    val actual = AppIdentity.read(this, component.packageName)
                    if (identity == null) identity = actual else require(identity == actual)
                    val current = FormParser.parse(this, context.structure) ?: continue
                    require(current.identity == actual)
                    require(current.totp == null && current.cards.isEmpty())
                    if (form == null) form = current
                    else require(current.identity == form.identity)
                    if (username == null) current.username?.let { username = FormParser.saveValue(context.structure, it) }
                    if (password == null) current.savePassword?.let { id ->
                        val value = FormParser.saveValue(context.structure,id)
                        if (value != null && current.confirmation != null) {
                            val confirmation = FormParser.saveValue(context.structure,current.confirmation)
                            try { require(confirmation != null && value.contentEquals(confirmation)) }
                            catch (e:Exception) {value.fill('\u0000');throw e}
                            finally { confirmation?.fill('\u0000') }
                        }
                        password=value
                    }
                    // Continue checking caller identity in older contexts.

                }
                val target = form ?: error("Formulaire non vérifiable")
                val user = username ?: error("Identifiant absent")
                val secret = password ?: error("Mot de passe absent")
                require(user.size <= 1024)
                val (id, _) = Requests.create(target, SaveDraft(user, secret))
                nonce = id
                // Ownership moves to the expiring in-memory ticket. No secret
                // or master password is stored in a PendingIntent.
                username = null; password = null
                val intent = Intent(this, AutofillAuthActivity::class.java)
                    .setData(Uri.parse("fluxlock-autofill:request/$id")).putExtra("nonce", id)
                val pending = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE)
                callback.onSuccess(pending.intentSender)
            } catch (_: Exception) {
                nonce?.let { Requests.cancel(it) }
                callback.onFailure("Impossible de préparer une sauvegarde vérifiable.")
            } finally { username?.fill('\u0000'); password?.fill('\u0000') }
        }
    }
}
