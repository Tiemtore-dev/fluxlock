package com.fluxlock.app.autofill

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.webkit.JavascriptInterface

class AutofillSettingsActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            val padding = (24 * resources.displayMetrics.density).toInt()
            setPadding(padding,padding,padding,padding)
        }
        layout.addView(android.widget.TextView(this).apply {
            text = "Choisissez volontairement les services FluXlock dans les réglages Android."
            textSize = 18f
        })
        if (Build.VERSION.SDK_INT >= 26) layout.addView(android.widget.Button(this).apply {
            text = "Remplissage et enregistrement"
            setOnClickListener {
                runCatching { startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:$packageName"))) }
            }
        })
        if (Build.VERSION.SDK_INT >= 34) layout.addView(android.widget.Button(this).apply {
            text = "Fournisseurs de mots de passe et passkeys"
            setOnClickListener {
                runCatching { androidx.credentials.CredentialManager.create(this@AutofillSettingsActivity).createSettingsPendingIntent().send() }
            }
        })
        layout.addView(android.widget.Button(this).apply { text = "Fermer"; setOnClickListener { finish() } })
        setContentView(layout)
    }
}

/** Opens an OS consent screen only; no vault operation is available to JS. */
class AutofillSettingsBridge(private val activity: Activity) {
    @JavascriptInterface fun openSettings() {
        activity.runOnUiThread { activity.startActivity(Intent(activity, AutofillSettingsActivity::class.java)) }
    }
    @JavascriptInterface fun isSupported(): Boolean = Build.VERSION.SDK_INT >= 26
}
