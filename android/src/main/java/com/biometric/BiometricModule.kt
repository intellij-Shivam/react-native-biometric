package com.biometric

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.bridge.WritableMap
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicBoolean

class BiometricModule(reactContext: ReactApplicationContext) :
  NativeBiometricSpec(reactContext) {

  // MARK: - Capabilities

  override fun getBiometrics(promise: Promise) {
    try {
      val manager = BiometricManager.from(reactApplicationContext)
      val strong = manager.canAuthenticate(BIOMETRIC_STRONG)
      val weak = manager.canAuthenticate(BIOMETRIC_WEAK)
      val keyguard =
        reactApplicationContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager

      val available =
        strong == BiometricManager.BIOMETRIC_SUCCESS ||
          weak == BiometricManager.BIOMETRIC_SUCCESS
      val hasHardware =
        strong != BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ||
          weak != BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE
      val enrolled =
        available ||
          (hasHardware &&
            strong != BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED &&
            weak != BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)

      val map = Arguments.createMap()
      map.putBoolean("available", available)
      map.putBoolean("enrolled", enrolled)
      map.putString("biometryType", if (hasHardware) "biometrics" else "none")
      map.putString(
        "securityLevel",
        when {
          strong == BiometricManager.BIOMETRIC_SUCCESS -> "strong"
          weak == BiometricManager.BIOMETRIC_SUCCESS -> "weak"
          else -> "none"
        }
      )
      map.putBoolean("deviceCredentialEnrolled", keyguard.isDeviceSecure)
      if (!available) {
        map.putString(
          "reason",
          when (weak) {
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "noHardware"
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "notEnrolled"
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "unavailable"
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
              "securityUpdateRequired"
            else -> "unavailable"
          }
        )
      }
      promise.resolve(map)
    } catch (e: Exception) {
      promise.reject("unknown", e.message, e)
    }
  }

  // MARK: - Prompt without cryptography

  override fun authenticate(options: ReadableMap, promise: Promise) {
    val allowCredential = options.getBoolean("allowDeviceCredential")
    val biometricClass =
      if (options.getString("securityLevel") == "weak") BIOMETRIC_WEAK else BIOMETRIC_STRONG
    val authenticators =
      biometricClass or (if (allowCredential) DEVICE_CREDENTIAL else 0)

    val preflight =
      BiometricManager.from(reactApplicationContext).canAuthenticate(authenticators)
    if (preflight != BiometricManager.BIOMETRIC_SUCCESS) {
      resolveFailure(promise, canAuthenticateCode(preflight, allowCredential), null)
      return
    }

    showPrompt(promise, options, authenticators, cryptoObject = null) { result, map ->
      map.putBoolean("success", true)
      map.putString("authMethod", authMethodOf(result))
      promise.resolve(map)
    }
  }

  // MARK: - Key management

  override fun createSigningKey(options: ReadableMap, promise: Promise) {
    try {
      val alias = options.getString("alias")!!
      val algorithm = options.getString("algorithm") ?: "ec256"
      val accessControl = options.getString("accessControl") ?: "biometryCurrentSet"
      val strongBox = options.getString("strongBox") ?: "preferred"

      val keyguard =
        reactApplicationContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
      if (!keyguard.isDeviceSecure) {
        promise.reject(
          "passcodeNotSet",
          "A secure lock screen is required before authentication-bound keys can be created"
        )
        return
      }
      val biometricStatus =
        BiometricManager.from(reactApplicationContext).canAuthenticate(BIOMETRIC_STRONG)
      if (
        accessControl != "biometryOrDeviceCredential" &&
        biometricStatus != BiometricManager.BIOMETRIC_SUCCESS
      ) {
        promise.reject(
          "notEnrolled",
          "A Class 3 (strong) biometric must be enrolled to create a biometric-bound key"
        )
        return
      }

      // Replace-on-create keeps the operation idempotent.
      keyStore().deleteEntry(alias)

      val wantStrongBox =
        strongBox != "never" &&
          Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
          reactApplicationContext.packageManager.hasSystemFeature(
            "android.hardware.strongbox_keystore"
          )
      if (strongBox == "required" && !wantStrongBox) {
        promise.reject("unsupported", "StrongBox is not available on this device")
        return
      }

      val usedStrongBox =
        try {
          generateKeyPair(alias, algorithm, accessControl, wantStrongBox)
          wantStrongBox
        } catch (e: Exception) {
          // Some devices advertise StrongBox but reject specific algorithms.
          val strongBoxFailed =
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
              (e is StrongBoxUnavailableException || e.cause is StrongBoxUnavailableException)
          if (wantStrongBox && strongBoxFailed && strongBox == "preferred") {
            generateKeyPair(alias, algorithm, accessControl, useStrongBox = false)
            false
          } else if (wantStrongBox && strongBoxFailed) {
            promise.reject("unsupported", "StrongBox rejected the requested key", e)
            return
          } else {
            throw e
          }
        }

      val publicKey = keyStore().getCertificate(alias).publicKey
      val map = Arguments.createMap()
      map.putString("publicKey", Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP))
      map.putString("algorithm", algorithm)
      map.putString("securityLevel", keySecurityLevel(alias, usedStrongBox))
      map.putBoolean("insideSecureHardware", keySecurityLevel(alias, usedStrongBox) != "software")
      promise.resolve(map)
    } catch (e: Exception) {
      promise.reject("unknown", "Failed to create signing key: ${e.message}", e)
    }
  }

  override fun getPublicKey(alias: String, promise: Promise) {
    try {
      val certificate = keyStore().getCertificate(alias)
      if (certificate == null) {
        promise.resolve(null)
      } else {
        promise.resolve(Base64.encodeToString(certificate.publicKey.encoded, Base64.NO_WRAP))
      }
    } catch (e: Exception) {
      promise.reject("unknown", e.message, e)
    }
  }

  override fun hasSigningKey(alias: String, promise: Promise) {
    try {
      promise.resolve(keyStore().containsAlias(alias))
    } catch (e: Exception) {
      promise.reject("unknown", e.message, e)
    }
  }

  override fun deleteSigningKey(alias: String, promise: Promise) {
    try {
      val store = keyStore()
      val existed = store.containsAlias(alias)
      if (existed) store.deleteEntry(alias)
      promise.resolve(existed)
    } catch (e: Exception) {
      promise.reject("unknown", e.message, e)
    }
  }

  // MARK: - Signing

  override fun sign(options: ReadableMap, promise: Promise) {
    val alias = options.getString("alias")!!
    val payload =
      try {
        decodePayload(options)
      } catch (e: IllegalArgumentException) {
        resolveFailure(promise, "unknown", "payload is not valid base64")
        return
      }

    val privateKey =
      try {
        keyStore().getKey(alias, null) as? PrivateKey
      } catch (e: Exception) {
        resolveFailure(promise, "unknown", "Failed to load key: ${e.message}")
        return
      }
    if (privateKey == null) {
      resolveFailure(promise, "keyNotFound", "No signing key exists under alias '$alias'")
      return
    }

    val signature =
      try {
        Signature.getInstance(signatureAlgorithmFor(privateKey)).apply { initSign(privateKey) }
      } catch (e: KeyPermanentlyInvalidatedException) {
        resolveFailure(
          promise,
          "keyInvalidated",
          "The key was invalidated because the biometric enrollment changed"
        )
        return
      } catch (e: Exception) {
        resolveFailure(promise, "unknown", "Failed to initialize signature: ${e.message}")
        return
      }

    // The key itself enforces auth-per-use, so signing is only possible through
    // the CryptoObject authorized by this prompt — there is no path that skips
    // it, and no "recently unlocked" grace period.
    val allowCredential =
      options.getBoolean("allowDeviceCredential") && keySupportsCredential(alias)
    val authenticators =
      BIOMETRIC_STRONG or (if (allowCredential) DEVICE_CREDENTIAL else 0)

    val preflight =
      BiometricManager.from(reactApplicationContext).canAuthenticate(authenticators)
    if (preflight != BiometricManager.BIOMETRIC_SUCCESS) {
      resolveFailure(promise, canAuthenticateCode(preflight, allowCredential), null)
      return
    }

    showPrompt(
      promise,
      options,
      authenticators,
      BiometricPrompt.CryptoObject(signature)
    ) { result, map ->
      try {
        // Always sign with the signature instance the prompt authorized, never
        // the outer reference — using the outer one races the Keystore auth
        // token and throws KEY_USER_NOT_AUTHENTICATED on some devices.
        val authorized = result.cryptoObject?.signature ?: signature
        authorized.update(payload)
        val bytes = authorized.sign()
        map.putBoolean("success", true)
        map.putString("signature", Base64.encodeToString(bytes, Base64.NO_WRAP))
        map.putString("authMethod", authMethodOf(result))
        promise.resolve(map)
      } catch (e: UserNotAuthenticatedException) {
        resolveFailure(promise, "unknown", "Keystore rejected the authorization: ${e.message}")
      } catch (e: Exception) {
        resolveFailure(promise, "unknown", "Failed to generate signature: ${e.message}")
      }
    }
  }

  // MARK: - Prompt plumbing

  private fun showPrompt(
    promise: Promise,
    options: ReadableMap,
    authenticators: Int,
    cryptoObject: BiometricPrompt.CryptoObject?,
    onSuccess: (BiometricPrompt.AuthenticationResult, WritableMap) -> Unit,
  ) {
    val activity = reactApplicationContext.currentActivity as? FragmentActivity
    if (activity == null) {
      resolveFailure(
        promise,
        "unknown",
        "Biometric prompt requires a foreground FragmentActivity"
      )
      return
    }

    val settled = AtomicBoolean(false)
    UiThreadUtil.runOnUiThread {
      try {
        val builder =
          BiometricPrompt.PromptInfo.Builder()
            .setTitle(options.getString("title") ?: "")
            .setAllowedAuthenticators(authenticators)
            .setConfirmationRequired(
              options.hasKey("confirmationRequired") &&
                options.getBoolean("confirmationRequired")
            )
        options.getString("subtitle")?.let { builder.setSubtitle(it) }
        options.getString("description")?.let { builder.setDescription(it) }
        if (authenticators and DEVICE_CREDENTIAL == 0) {
          // The negative button is forbidden when DEVICE_CREDENTIAL is allowed.
          builder.setNegativeButtonText(options.getString("cancelLabel") ?: "Cancel")
        }

        val prompt =
          BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
              override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (settled.compareAndSet(false, true)) {
                  resolveFailure(promise, promptErrorCode(errorCode), errString.toString())
                }
              }

              override fun onAuthenticationSucceeded(
                result: BiometricPrompt.AuthenticationResult
              ) {
                if (settled.compareAndSet(false, true)) {
                  onSuccess(result, Arguments.createMap())
                }
              }
              // onAuthenticationFailed is a retryable per-attempt event; the
              // prompt stays up, so it must not settle the promise.
            }
          )

        if (cryptoObject != null) {
          prompt.authenticate(builder.build(), cryptoObject)
        } else {
          prompt.authenticate(builder.build())
        }
      } catch (e: Exception) {
        if (settled.compareAndSet(false, true)) {
          resolveFailure(promise, "unknown", e.message)
        }
      }
    }
  }

  // MARK: - Helpers

  private fun keyStore(): KeyStore =
    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

  private fun generateKeyPair(
    alias: String,
    algorithm: String,
    accessControl: String,
    useStrongBox: Boolean,
  ) {
    val builder =
      KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setUserAuthenticationRequired(true)
        .setInvalidatedByBiometricEnrollment(accessControl == "biometryCurrentSet")

    // Auth-per-use: every signature requires a fresh authentication via the
    // prompt's CryptoObject. Duration-based keys would silently skip the
    // prompt after a recent device unlock.
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      val allowed =
        if (accessControl == "biometryOrDeviceCredential") {
          KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
        } else {
          KeyProperties.AUTH_BIOMETRIC_STRONG
        }
      builder.setUserAuthenticationParameters(0, allowed)
    } else {
      @Suppress("DEPRECATION")
      builder.setUserAuthenticationValidityDurationSeconds(-1)
    }

    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setIsStrongBoxBacked(true)
    }

    val generator: KeyPairGenerator
    if (algorithm == "rsa2048") {
      builder
        .setKeySize(2048)
        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
      generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
    } else {
      builder.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    }
    generator.initialize(builder.build())
    generator.generateKeyPair()
  }

  private fun keySecurityLevel(alias: String, usedStrongBox: Boolean): String {
    return try {
      val key = keyStore().getKey(alias, null) as PrivateKey
      val factory =
        java.security.KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
      val info = factory.getKeySpec(key, KeyInfo::class.java)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        when (info.securityLevel) {
          KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongBox"
          KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
          KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "trustedEnvironment"
          else -> "software"
        }
      } else {
        @Suppress("DEPRECATION")
        when {
          info.isInsideSecureHardware && usedStrongBox -> "strongBox"
          info.isInsideSecureHardware -> "trustedEnvironment"
          else -> "software"
        }
      }
    } catch (e: Exception) {
      "software"
    }
  }

  private fun keySupportsCredential(alias: String): Boolean {
    return try {
      val key = keyStore().getKey(alias, null) as PrivateKey
      val factory =
        java.security.KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
      val info = factory.getKeySpec(key, KeyInfo::class.java)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        info.userAuthenticationType and KeyProperties.AUTH_DEVICE_CREDENTIAL != 0
      } else {
        false
      }
    } catch (e: Exception) {
      false
    }
  }

  private fun signatureAlgorithmFor(key: PrivateKey): String =
    if (key.algorithm == KeyProperties.KEY_ALGORITHM_RSA) "SHA256withRSA" else "SHA256withECDSA"

  private fun decodePayload(options: ReadableMap): ByteArray {
    val payload = options.getString("payload") ?: ""
    return if (options.getString("payloadEncoding") == "base64") {
      Base64.decode(payload, Base64.DEFAULT)
    } else {
      payload.toByteArray(Charsets.UTF_8)
    }
  }

  private fun promptErrorCode(errorCode: Int): String =
    when (errorCode) {
      BiometricPrompt.ERROR_NEGATIVE_BUTTON,
      BiometricPrompt.ERROR_USER_CANCELED -> "userCancel"
      BiometricPrompt.ERROR_CANCELED -> "systemCancel"
      BiometricPrompt.ERROR_LOCKOUT -> "lockout"
      BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "lockoutPermanent"
      BiometricPrompt.ERROR_NO_BIOMETRICS -> "notEnrolled"
      BiometricPrompt.ERROR_HW_NOT_PRESENT -> "noHardware"
      BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> "passcodeNotSet"
      BiometricPrompt.ERROR_HW_UNAVAILABLE,
      BiometricPrompt.ERROR_UNABLE_TO_PROCESS,
      BiometricPrompt.ERROR_TIMEOUT -> "unavailable"
      else -> "unknown"
    }

  private fun canAuthenticateCode(status: Int, allowCredential: Boolean): String =
    when (status) {
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "noHardware"
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
        if (allowCredential) "passcodeNotSet" else "notEnrolled"
      BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE,
      BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> "unavailable"
      BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED -> "unsupported"
      else -> "unknown"
    }

  private fun authMethodOf(result: BiometricPrompt.AuthenticationResult): String =
    if (
      result.authenticationType ==
        BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL
    ) {
      "deviceCredential"
    } else {
      "biometric"
    }

  private fun resolveFailure(promise: Promise, code: String, message: String?) {
    val map = Arguments.createMap()
    map.putBoolean("success", false)
    map.putString("code", code)
    map.putString("message", message ?: code)
    promise.resolve(map)
  }

  companion object {
    const val NAME = NativeBiometricSpec.NAME
  }
}
