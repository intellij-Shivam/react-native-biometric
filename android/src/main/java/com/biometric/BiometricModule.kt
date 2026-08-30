package com.biometric

import com.facebook.react.bridge.ReactApplicationContext

class BiometricModule(reactContext: ReactApplicationContext) :
  NativeBiometricSpec(reactContext) {

  override fun multiply(a: Double, b: Double): Double {
    return a * b
  }

  companion object {
    const val NAME = NativeBiometricSpec.NAME
  }
}
