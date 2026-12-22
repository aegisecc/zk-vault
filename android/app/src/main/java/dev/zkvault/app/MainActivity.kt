package dev.zkvault.app

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import androidx.webkit.WebViewClientCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import org.json.JSONObject
import java.io.FileNotFoundException

/**
 * Hosts the ZK Vault web app from APK assets at https://appassets.androidplatform.net.
 * That origin is a secure context (Web Crypto works) and is private to this app; the
 * vault's ciphertext lives in this WebView's IndexedDB inside the app sandbox.
 */
class MainActivity : ComponentActivity() {

    private companion object {
        const val HOST = "appassets.androidplatform.net"
        const val ORIGIN = "https://$HOST"
    }

    private lateinit var web: WebView
    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private var pendingSave: String? = null

    private val pickFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        fileCallback?.onReceiveValue(uri?.let { arrayOf(it) })
        fileCallback = null
    }

    private val createFile = registerForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val content = pendingSave
        pendingSave = null
        if (uri == null || content == null) return@registerForActivityResult
        try {
            contentResolver.openOutputStream(uri, "wt")?.use { it.write(content.toByteArray()) }
            toast("Saved")
        } catch (e: Exception) {
            toast("Couldn't save the file")
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // No screenshots, screen recording, or recent-apps thumbnails of the vault.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Remote DevTools only in debug builds; release WebView can't be inspected over USB.
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)

        val loader = WebViewAssetLoader.Builder()
            .setDomain(HOST)
            .addPathHandler("/", SpaAssetHandler())
            .build()

        web = WebView(this).apply {
            setBackgroundColor(0xFF09090B.toInt())
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                allowFileAccess = false
                allowContentAccess = false
                setSupportMultipleWindows(false)
                setGeolocationEnabled(false)
                mediaPlaybackRequiresUserGesture = true
                textZoom = 100
            }
            webViewClient = object : WebViewClientCompat() {
                override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                    if (request.url.host == HOST) loader.shouldInterceptRequest(request.url) else null

                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val url = request.url
                    if (url.host == HOST) return false
                    // "Open ↗" links etc. go to the real browser — the vault origin never navigates away.
                    if (url.scheme == "https" || url.scheme == "http") {
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, url).addCategory(Intent.CATEGORY_BROWSABLE))
                        } catch (_: Exception) {
                            toast("No browser to open that link")
                        }
                    }
                    return true
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    view: WebView,
                    callback: ValueCallback<Array<Uri>>,
                    params: FileChooserParams,
                ): Boolean {
                    fileCallback?.onReceiveValue(null)
                    fileCallback = callback
                    pickFile.launch(arrayOf("application/json", "text/plain", "application/octet-stream"))
                    return true
                }
            }
        }

        // Native helpers, reachable only from our own asset origin.
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(web, "zkNative", setOf(ORIGIN)) { _, message, _, isMainFrame, _ ->
                if (isMainFrame) message.data?.let(::onBridgeMessage)
            }
        }

        // Edge-to-edge (targetSdk 35+): keep content clear of status/nav bars and the keyboard.
        ViewCompat.setOnApplyWindowInsetsListener(web) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }

        setContentView(web)
        web.loadUrl("$ORIGIN/")

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (web.canGoBack()) web.goBack() else finish()
            }
        })
    }

    private fun onBridgeMessage(raw: String) {
        val msg = try { JSONObject(raw) } catch (_: Exception) { return }
        val clipboard = getSystemService(ClipboardManager::class.java)
        when (msg.optString("type")) {
            "copy" -> {
                val clip = ClipData.newPlainText("ZK Vault", msg.optString("text"))
                // Android 13+: hide the value in the clipboard preview / keyboard suggestions.
                clip.description.extras = PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
                clipboard.setPrimaryClip(clip)
            }
            "clearClipboard" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) clipboard.clearPrimaryClip()
                else clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
            "saveFile" -> {
                pendingSave = msg.optString("content")
                createFile.launch(msg.optString("name", "zk-vault.txt"))
            }
        }
    }

    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_SHORT).show()

    override fun onDestroy() {
        web.destroy()
        super.onDestroy()
    }

    /** Serves files under assets/www, falling back to index.html for client-side routes (/vault, /settings …). */
    private inner class SpaAssetHandler : WebViewAssetLoader.PathHandler {
        override fun handle(path: String): WebResourceResponse? {
            val clean = path.trimStart('/').ifEmpty { "index.html" }
            if (clean.contains("..")) return null
            val file = try {
                assets.open("www/$clean").close(); clean
            } catch (_: FileNotFoundException) {
                if (clean.substringAfterLast('/').contains('.')) return null // real 404 for missing files
                "index.html"
            }
            val headers = mapOf(
                "X-Content-Type-Options" to "nosniff",
                "Referrer-Policy" to "no-referrer",
                "Cache-Control" to "no-store",
            )
            return WebResourceResponse(mimeOf(file), null, 200, "OK", headers, assets.open("www/$file"))
        }

        private fun mimeOf(f: String) = when (f.substringAfterLast('.').lowercase()) {
            "html" -> "text/html"
            "js", "mjs" -> "text/javascript"
            "css" -> "text/css"
            "svg" -> "image/svg+xml"
            "json" -> "application/json"
            "wasm" -> "application/wasm"
            "png" -> "image/png"
            "woff2" -> "font/woff2"
            else -> "application/octet-stream"
        }
    }
}
