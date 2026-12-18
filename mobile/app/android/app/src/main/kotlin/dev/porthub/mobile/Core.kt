package dev.porthub.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object Core {
    init { System.loadLibrary("phone") }
    external fun command(op: String, data: String): String
    external fun send(bytes: ByteArray, length: Int)
    external fun receive(bytes: ByteArray): Int
    fun call(op: String, data: String = "") = JSONObject(command(op, data))
}

class Vault(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "private.device"))
    private val alias = "porthub.phone"
    private val store get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun prepare(): SecretKey {
        check(!file.baseFile.exists())
        return KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes("GCM").setEncryptionPaddings("NoPadding").setKeySize(256).build())
            generateKey()
        }
    }

    fun save(key: SecretKey, profile: JSONObject) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val bytes = cipher.doFinal(profile.toString().toByteArray())
        val stream = file.startWrite()
        try {
            stream.write(cipher.iv)
            stream.write(bytes)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
    }

    fun read(): String? {
        if (!file.baseFile.exists()) return null
        val bytes = file.readFully()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, store.getKey(alias, null), GCMParameterSpec(128, bytes, 0, 12))
        return String(cipher.doFinal(bytes, 12, bytes.size - 12))
    }

    fun clear() { file.delete(); store.deleteEntry(alias) }
}
