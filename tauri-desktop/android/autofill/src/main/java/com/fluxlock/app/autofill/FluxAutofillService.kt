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
import android.widget.RemoteViews

class FluxAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        if (cancellationSignal.isCanceled) return
        var nonce: String? = null
        try {
            val structure = request.fillContexts.lastOrNull()?.structure
            val form = structure?.let { FormParser.parse(this, it) }
            if (form == null) { callback.onSuccess(null); return }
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
                setTextViewText(android.R.id.text1, "Autoriser avec FluXlock")
            }
            val builder = FillResponse.Builder()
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
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // No SaveInfo is advertised; never report a successful save that did not occur.
        callback.onFailure("L'enregistrement Android n'est pas pris en charge par ce service.")
    }
}
