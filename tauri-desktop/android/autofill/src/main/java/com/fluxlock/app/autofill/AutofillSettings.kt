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
        if (Build.VERSION.SDK_INT >= 26) runCatching {
            startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:$packageName")))
        }
        finish()
    }
}

/** Opens an OS consent screen only; no vault operation is available to JS. */
class AutofillSettingsBridge(private val activity: Activity) {
    @JavascriptInterface fun openSettings() {
        activity.runOnUiThread { activity.startActivity(Intent(activity, AutofillSettingsActivity::class.java)) }
    }
    @JavascriptInterface fun isSupported(): Boolean = Build.VERSION.SDK_INT >= 26
}
