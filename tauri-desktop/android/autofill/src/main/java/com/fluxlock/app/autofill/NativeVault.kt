package com.fluxlock.app.autofill

import android.content.Context
import org.json.JSONObject

/** Never exposed as a WebView JavascriptInterface. */
internal object NativeVault {
    init { System.loadLibrary("fluxlock_lib") }
    @JvmStatic private external fun exchange(directory: String, request: String, secret: ByteArray): ByteArray?
    fun call(context: Context, request: JSONObject, secret: ByteArray = ByteArray(0)): Any? {
        val bytes = try { exchange(context.applicationInfo.dataDir, request.toString(), secret) }
            finally { secret.fill(0) }
            ?: throw IllegalStateException("Le coffre natif est indisponible")
        val result = try { JSONObject(String(bytes, Charsets.UTF_8)) } finally { bytes.fill(0) }
        if (!result.getBoolean("ok")) throw IllegalStateException(result.optString("error", "Remplissage refusé"))
        return result.opt("value")
    }
}
