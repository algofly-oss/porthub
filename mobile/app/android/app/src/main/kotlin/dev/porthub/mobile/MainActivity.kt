package dev.porthub.mobile

import android.content.Intent
import android.net.VpnService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : FlutterActivity() {
    private var consent: MethodChannel.Result? = null
    private val worker = Executors.newSingleThreadExecutor()

    override fun configureFlutterEngine(engine: FlutterEngine) {
        super.configureFlutterEngine(engine)
        MethodChannel(engine.dartExecutor.binaryMessenger, "dev.porthub.mobile/tunnel")
            .setMethodCallHandler { call, result ->
                if (call.method == "connect") {
                    val intent = VpnService.prepare(this)
                    if (intent == null) start(result)
                    else {
                        consent = result
                        startActivityForResult(intent, 810)
                    }
                } else worker.execute {
                    try {
                        val vault = Vault(this)
                        val answer = when (call.method) {
                            "preview" -> Core.call("preview", call.arguments as String)
                            "cancelEnrollment" -> Core.call("cancel")
                            "enroll" -> {
                                val key = vault.prepare()
                                Core.call("enroll").also { it.optJSONObject("profile")?.let { p -> vault.save(key, p) } }
                            }
                            "forget" -> {
                                check(!PhoneVpn.running)
                                Restart(this).clear()
                                vault.clear()
                                PhoneVpn.state = mapOf("state" to "disconnected")
                                null
                            }
                            "disconnect" -> { Restart(this).wanted = false; PhoneVpn.disconnect(); null }
                            "enableRestart", "disableRestart" -> {
                                Restart(this).enabled = call.method == "enableRestart"
                                null
                            }
                            "enableHosting", "disableHosting" -> {
                                Restart(this).serveVirtualHosts = call.method == "enableHosting"
                                null
                            }
                            "status" -> null
                            else -> throw IllegalArgumentException()
                        }
                        val error = answer?.optString("error").orEmpty()
                        val payload = if (call.method == "preview") answer?.optString("peer")
                            else vault.read()?.let {
                                val preferences = Restart(this)
                                mapOf(
                                    "server" to JSONObject(it).getString("server"),
                                    "restart" to preferences.enabled,
                                    "hosting" to preferences.serveVirtualHosts,
                                    "hostingActive" to PhoneVpn.hostingActive,
                                ) + PhoneVpn.state
                            }
                                ?: mapOf("state" to "unregistered")
                        runOnUiThread {
                            if (error.isNotEmpty()) result.error(error, null, null)
                            else result.success(payload)
                        }
                    } catch (_: Exception) { runOnUiThread { result.error("storage", null, null) } }
                }
            }
    }

    private fun start(result: MethodChannel.Result) {
        try {
            PhoneVpn.state = mapOf("state" to "connecting")
            startForegroundService(Intent(this, PhoneVpn::class.java))
            val preferences = Restart(this)
            preferences.wanted = true
            result.success(PhoneVpn.state + mapOf(
                "restart" to preferences.enabled,
                "hosting" to preferences.serveVirtualHosts,
                "hostingActive" to false,
            ))
        } catch (_: Exception) {
            PhoneVpn.state = mapOf("state" to "disconnected")
            result.error("permission", null, null)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 810) {
            val reply = consent ?: return
            consent = null
            if (resultCode == RESULT_OK) start(reply) else reply.error("permission", null, null)
        }
    }

    override fun onDestroy() { worker.shutdown(); super.onDestroy() }
}
