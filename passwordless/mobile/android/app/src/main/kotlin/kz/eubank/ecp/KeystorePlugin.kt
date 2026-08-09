package kz.eubank.ecp

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executor
import java.util.concurrent.Executors

/**
 * Ключи EC P-256 в Android Keystore.
 *
 * setUserAuthenticationRequired(true) + BiometricPrompt.CryptoObject означает,
 * что подпись физически невозможна без успешной биометрии — это не проверка
 * на уровне интерфейса, а свойство самого ключа.
 *
 * setInvalidatedByBiometricEnrollment(true): при добавлении нового отпечатка
 * или лица ключ уничтожается системой, требуется повторная привязка.
 */
class KeystorePlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware {

    private lateinit var channel: MethodChannel
    private var activity: FragmentActivity? = null
    private val executor: Executor = Executors.newSingleThreadExecutor()

    private companion object {
        const val CHANNEL = "kz.eubank.ecp/keystore"
        const val PROVIDER = "AndroidKeyStore"
        const val SIGN_ALGORITHM = "SHA256withECDSA"
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, CHANNEL)
        channel.setMethodCallHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity as? FragmentActivity
    }

    override fun onDetachedFromActivity() { activity = null }
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        onAttachedToActivity(binding)
    override fun onDetachedFromActivityForConfigChanges() = onDetachedFromActivity()

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        val alias = call.argument<String>("alias")
        if (alias.isNullOrBlank() && call.method != "ping") {
            result.error("BAD_ARGS", "alias обязателен", null); return
        }

        when (call.method) {
            "createOrGetKey" -> createOrGetKey(alias!!, result)
            "hasKey"         -> result.success(loadKeyStore().containsAlias(alias!!))
            "deleteKey"      -> { loadKeyStore().deleteEntry(alias!!); result.success(null) }
            "sign"           -> {
                val payload = call.argument<ByteArray>("payload")
                if (payload == null || payload.isEmpty()) {
                    result.error("BAD_ARGS", "payload пуст", null)
                } else {
                    sign(alias!!, payload, result)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun createOrGetKey(alias: String, result: MethodChannel.Result) {
        try {
            val ks = loadKeyStore()
            if (ks.containsAlias(alias)) {
                val cert = ks.getCertificate(alias)
                result.success(cert.publicKey.encoded) // X.509 SubjectPublicKeyInfo
                return
            }

            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setUserAuthenticationParameters(
                            0, // 0 = требовать подтверждение при каждой операции
                            KeyProperties.AUTH_BIOMETRIC_STRONG
                        )
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                        setInvalidatedByBiometricEnrollment(true)
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        setIsStrongBoxBacked(true)
                    }
                }
                .build()

            val generated = try {
                generate(spec)
            } catch (e: Exception) {
                // StrongBox есть не на всех устройствах — повторяем без него.
                val fallback = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(true)
                    .apply {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                            setInvalidatedByBiometricEnrollment(true)
                        }
                    }
                    .build()
                generate(fallback)
            }

            result.success(generated)
        } catch (e: Exception) {
            result.error("KEYGEN_FAILED", e.message, null)
        }
    }

    private fun generate(spec: KeyGenParameterSpec): ByteArray {
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        gen.initialize(spec)
        return gen.generateKeyPair().public.encoded
    }

    private fun sign(alias: String, payload: ByteArray, result: MethodChannel.Result) {
        val act = activity
        if (act == null) {
            result.error("NO_ACTIVITY", "Activity недоступна", null); return
        }

        val signature: Signature = try {
            val ks = loadKeyStore()
            val key = ks.getKey(alias, null)
                ?: return result.error("NO_KEY", "Ключ $alias не найден", null)
            Signature.getInstance(SIGN_ALGORITHM).apply { initSign(key as java.security.PrivateKey) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            result.error("KEY_INVALIDATED", e.message, null); return
        } catch (e: Exception) {
            result.error("SIGN_INIT_FAILED", e.message, null); return
        }

        val prompt = BiometricPrompt(act, executor,
            object : BiometricPrompt.AuthenticationCallback() {

                override fun onAuthenticationSucceeded(res: BiometricPrompt.AuthenticationResult) {
                    try {
                        val sig = res.cryptoObject?.signature
                            ?: return act.runOnUiThread {
                                result.error("NO_CRYPTO", "CryptoObject отсутствует", null)
                            }
                        sig.update(payload)
                        val out = sig.sign() // ASN.1 DER
                        act.runOnUiThread { result.success(out) }
                    } catch (e: Exception) {
                        act.runOnUiThread { result.error("SIGN_FAILED", e.message, null) }
                    }
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    val mapped = when (code) {
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_CANCELED -> "USER_CANCELED"
                        BiometricPrompt.ERROR_LOCKOUT,
                        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "BIOMETRY_LOCKOUT"
                        else -> "BIOMETRY_FAILED"
                    }
                    act.runOnUiThread { result.error(mapped, msg.toString(), null) }
                }

                override fun onAuthenticationFailed() {
                    // Одна неудачная попытка — окно остаётся открытым, ответ не шлём.
                }
            })

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Подтверждение входа")
            .setSubtitle("Подтвердите вход на компьютере")
            .setNegativeButtonText("Отмена")
            .setAllowedAuthenticators(androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(true)
            .build()

        act.runOnUiThread {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
        }
    }
}
