import Foundation
import LocalAuthentication
import Security

/// All iOS biometrics logic lives here, in Swift. `Biometric.mm` is a
/// thin Objective-C++ shim that only exists to satisfy TurboModule codegen's
/// C++ interop and forwards every call to this class.
@objc(BiometricImpl)
public final class BiometricImpl: NSObject {

  public typealias Resolve = (Any?) -> Void
  public typealias Reject = (String, String) -> Void

  // MARK: - Capabilities

  @objc public func getBiometrics(_ resolve: @escaping Resolve) {
    let context = LAContext()
    var biometryError: NSError?
    let available = context.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics, error: &biometryError)

    let biometryType: String
    switch context.biometryType {
    case .faceID: biometryType = "faceId"
    case .touchID: biometryType = "touchId"
    default:
      if #available(iOS 17.0, *), context.biometryType == .opticID {
        biometryType = "opticId"
      } else {
        biometryType = "none"
      }
    }

    let deviceCredentialEnrolled = LAContext().canEvaluatePolicy(
      .deviceOwnerAuthentication, error: nil)

    var enrolled = available
    var reason: String?
    if !available {
      switch biometryError.map({ LAError.Code(rawValue: $0.code) }) {
      case .biometryNotEnrolled, .passcodeNotSet:
        reason = "notEnrolled"
      case .biometryLockout:
        reason = "lockedOut"
        enrolled = true
      case .biometryNotAvailable:
        reason = context.biometryType == .none ? "noHardware" : "unavailable"
      default:
        reason = "unavailable"
      }
    }

    var result: [String: Any] = [
      "available": available,
      "enrolled": enrolled,
      "biometryType": biometryType,
      // Face ID / Touch ID / Optic ID are all Class-3-equivalent sensors.
      "securityLevel": available ? "strong" : "none",
      "deviceCredentialEnrolled": deviceCredentialEnrolled,
    ]
    if let reason { result["reason"] = reason }
    resolve(result)
  }

  // MARK: - Prompt without cryptography

  @objc public func authenticate(_ options: NSDictionary, resolve: @escaping Resolve) {
    let title = options["title"] as? String ?? ""
    let description = options["description"] as? String
    let allowCredential = options["allowDeviceCredential"] as? Bool ?? false

    let context = LAContext()
    if let cancelLabel = options["cancelLabel"] as? String, !cancelLabel.isEmpty {
      context.localizedCancelTitle = cancelLabel
    }
    if !allowCredential {
      // An empty fallback title hides the "Enter Passcode" button entirely,
      // making biometric-only enforcement match Android's behavior.
      context.localizedFallbackTitle = ""
    }

    let policy: LAPolicy =
      allowCredential ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics

    var preflightError: NSError?
    guard context.canEvaluatePolicy(policy, error: &preflightError) else {
      resolve(Self.failure(preflightError))
      return
    }

    // With a combined policy iOS never reports which method completed; record
    // which method it will offer first so authMethod is right in the common case.
    let biometryUsable = LAContext().canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics, error: nil)
    let authMethod = (!allowCredential || biometryUsable) ? "biometric" : "deviceCredential"

    let reason = description?.isEmpty == false ? description! : title
    context.evaluatePolicy(policy, localizedReason: reason) { success, error in
      if success {
        resolve(["success": true, "authMethod": authMethod])
      } else {
        resolve(Self.failure(error as NSError?))
      }
    }
  }

  // MARK: - Key management

  @objc public func createSigningKey(
    _ options: NSDictionary, resolve: @escaping Resolve, reject: @escaping Reject
  ) {
    let alias = options["alias"] as? String ?? ""
    let algorithm = options["algorithm"] as? String ?? "ec256"
    let accessControl = options["accessControl"] as? String ?? "biometryCurrentSet"
    let isRSA = algorithm == "rsa2048"

    guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
      reject(
        "passcodeNotSet",
        "A device passcode is required before authentication-bound keys can be created")
      return
    }
    if accessControl != "biometryOrDeviceCredential" {
      var biometryError: NSError?
      guard
        LAContext().canEvaluatePolicy(
          .deviceOwnerAuthenticationWithBiometrics, error: &biometryError)
      else {
        reject(
          Self.errorCode(biometryError),
          "A biometric must be enrolled to create a biometric-bound key")
        return
      }
    }

    let aclFlags: SecAccessControlCreateFlags
    switch accessControl {
    case "biometryAny":
      aclFlags = .biometryAny
    case "biometryOrDeviceCredential":
      aclFlags = .userPresence
    default:
      // Invalidate the key when the biometric enrollment changes, matching
      // Android's setInvalidatedByBiometricEnrollment(true).
      aclFlags = .biometryCurrentSet
    }

    // Replace-on-create keeps the operation idempotent.
    SecItemDelete(Self.keyQuery(alias) as CFDictionary)

    let wantsSecureEnclave = !isRSA  // The Secure Enclave only supports EC P-256.
    var flags = aclFlags
    if wantsSecureEnclave { flags.insert(.privateKeyUsage) }
    guard
      let acl = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, nil)
    else {
      reject("unknown", "Failed to create key access control")
      return
    }

    var attributes: [String: Any] = [
      kSecAttrKeyType as String: isRSA
        ? kSecAttrKeyTypeRSA : kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: isRSA ? 2048 : 256,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: Self.tag(alias),
        kSecAttrAccessControl as String: acl,
      ],
    ]

    var usedSecureEnclave = false
    var privateKey: SecKey?
    var createError: Unmanaged<CFError>?
    if wantsSecureEnclave {
      attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
      privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &createError)
      usedSecureEnclave = privateKey != nil
      if privateKey == nil {
        // No Secure Enclave (some simulators/older hardware) — fall back to a
        // keychain key with the same access control, and report it honestly.
        createError = nil
        attributes.removeValue(forKey: kSecAttrTokenID as String)
        privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &createError)
      }
    } else {
      privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &createError)
    }

    guard let privateKey else {
      let error = (createError?.takeRetainedValue()).map { $0 as Error as NSError }
      var message = "Failed to create signing key: \(error?.localizedDescription ?? "unknown error")"
      if error?.code == Int(errSecMissingEntitlement) {
        message +=
          " — the keychain rejected the app's signature (errSecMissingEntitlement)."
          + " Make sure the app is code-signed; unsigned builds (CODE_SIGNING_ALLOWED=NO)"
          + " cannot use the keychain."
      }
      reject("unknown", message)
      return
    }

    guard let publicKey = Self.exportPublicKeySPKI(privateKey) else {
      SecItemDelete(Self.keyQuery(alias) as CFDictionary)
      reject("unknown", "Failed to export public key")
      return
    }

    resolve([
      "publicKey": publicKey,
      "algorithm": algorithm,
      "securityLevel": usedSecureEnclave ? "secureEnclave" : "software",
      "insideSecureHardware": usedSecureEnclave,
    ])
  }

  @objc public func getPublicKey(
    _ alias: String, resolve: @escaping Resolve, reject: @escaping Reject
  ) {
    var status: OSStatus = errSecSuccess
    guard let privateKey = Self.copyPrivateKey(alias, context: nil, status: &status) else {
      if status == errSecItemNotFound {
        resolve(NSNull())
      } else {
        reject("unknown", "Keychain lookup failed (status \(status))")
      }
      return
    }
    guard let publicKey = Self.exportPublicKeySPKI(privateKey) else {
      reject("unknown", "Failed to export public key")
      return
    }
    resolve(publicKey)
  }

  @objc public func hasSigningKey(_ alias: String, resolve: @escaping Resolve) {
    var status: OSStatus = errSecSuccess
    let key = Self.copyPrivateKey(alias, context: nil, status: &status)
    resolve(key != nil)
  }

  @objc public func deleteSigningKey(
    _ alias: String, resolve: @escaping Resolve, reject: @escaping Reject
  ) {
    let status = SecItemDelete(Self.keyQuery(alias) as CFDictionary)
    switch status {
    case errSecSuccess: resolve(true)
    case errSecItemNotFound: resolve(false)
    default: reject("unknown", "Failed to delete key (status \(status))")
    }
  }

  // MARK: - Signing

  @objc public func sign(_ options: NSDictionary, resolve: @escaping Resolve) {
    let alias = options["alias"] as? String ?? ""
    let payload = options["payload"] as? String ?? ""
    let payloadEncoding = options["payloadEncoding"] as? String ?? "utf8"
    let title = options["title"] as? String ?? ""
    let cancelLabel = options["cancelLabel"] as? String
    let allowCredential = options["allowDeviceCredential"] as? Bool ?? false

    let data: Data
    if payloadEncoding == "base64" {
      guard let decoded = Data(base64Encoded: payload, options: .ignoreUnknownCharacters) else {
        resolve(Self.failure("unknown", "payload is not valid base64"))
        return
      }
      data = decoded
    } else {
      data = Data(payload.utf8)
    }

    // SecKeyCreateSignature blocks on the biometric prompt; never on the JS thread.
    DispatchQueue.global(qos: .userInitiated).async {
      Self.performSign(
        alias: alias, data: data, title: title, cancelLabel: cancelLabel,
        allowCredential: allowCredential, resolve: resolve)
    }
  }

  private static func performSign(
    alias: String, data: Data, title: String, cancelLabel: String?,
    allowCredential: Bool, resolve: @escaping Resolve
  ) {
    let context = LAContext()
      context.localizedReason = title
      if let cancelLabel, !cancelLabel.isEmpty {
        context.localizedCancelTitle = cancelLabel
      }
      if !allowCredential {
        context.localizedFallbackTitle = ""
      }

      var status: OSStatus = errSecSuccess
      guard let privateKey = Self.copyPrivateKey(alias, context: context, status: &status) else {
        if status == errSecItemNotFound {
          resolve(Self.failure("keyNotFound", "No signing key exists under alias '\(alias)'"))
        } else {
          resolve(Self.failure("unknown", "Keychain lookup failed (status \(status))"))
        }
        return
      }

      let attributes = SecKeyCopyAttributes(privateKey) as? [String: Any]
      let isRSA = attributes?[kSecAttrKeyType as String] as? String
        == kSecAttrKeyTypeRSA as String
      let algorithm: SecKeyAlgorithm =
        isRSA ? .rsaSignatureMessagePKCS1v15SHA256 : .ecdsaSignatureMessageX962SHA256

      // The ACL on the key gates this call: the system biometric prompt is
      // shown and the signature is only produced when it succeeds. There is no
      // code path that returns a signature without authentication.
      var signError: Unmanaged<CFError>?
      let signature = SecKeyCreateSignature(privateKey, algorithm, data as CFData, &signError)

      guard let signature else {
        let error = signError.map { $0.takeRetainedValue() as Error as NSError }
        let code = Self.errorCode(error)
        let message =
          code == "keyInvalidated"
          ? "The key can no longer be used, most likely because the biometric enrollment "
            + "changed. Delete the key and create a new one."
          : error?.localizedDescription ?? "Failed to generate signature"
        resolve(Self.failure(code, message))
        return
      }

      resolve([
        "success": true,
        "signature": (signature as Data).base64EncodedString(),
        "authMethod": "biometric",
      ])
  }

  // MARK: - Error mapping

  private static func errorCode(_ error: NSError?) -> String {
    guard let error else { return "unknown" }
    if error.domain == LAErrorDomain {
      switch LAError.Code(rawValue: error.code) {
      case .userCancel: return "userCancel"
      case .systemCancel, .appCancel: return "systemCancel"
      case .authenticationFailed: return "authenticationFailed"
      case .passcodeNotSet: return "passcodeNotSet"
      case .biometryNotAvailable: return "unavailable"
      case .biometryNotEnrolled: return "notEnrolled"
      case .biometryLockout: return "lockout"
      default: return "unknown"
      }
    }
    if error.domain == NSOSStatusErrorDomain {
      switch OSStatus(error.code) {
      case errSecUserCanceled: return "userCancel"
      case errSecItemNotFound: return "keyNotFound"
      case errSecAuthFailed:
        // For access-control-protected keys this means the ACL can no longer
        // be satisfied — in practice, the biometric enrollment changed after
        // a `biometryCurrentSet` key was created.
        return "keyInvalidated"
      default: return "unknown"
      }
    }
    return "unknown"
  }

  private static func failure(_ code: String, _ message: String) -> [String: Any] {
    ["success": false, "code": code, "message": message]
  }

  private static func failure(_ error: NSError?) -> [String: Any] {
    failure(errorCode(error), error?.localizedDescription ?? "Authentication failed")
  }

  // MARK: - Keychain helpers

  private static func tag(_ alias: String) -> Data {
    Data(alias.utf8)
  }

  private static func keyQuery(_ alias: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag(alias),
    ]
  }

  private static func copyPrivateKey(
    _ alias: String, context: LAContext?, status: inout OSStatus
  ) -> SecKey? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecAttrApplicationTag as String: tag(alias),
      kSecReturnRef as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    if let context {
      query[kSecUseAuthenticationContext as String] = context
    }
    var result: CFTypeRef?
    status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess else { return nil }
    // A kSecReturnRef match for kSecClassKey is always a SecKey.
    return (result as! SecKey)
  }

  // MARK: - DER / SPKI encoding
  // SecKeyCopyExternalRepresentation returns raw X9.63 points for EC keys and
  // PKCS#1 for RSA keys. Both are wrapped into X.509 SubjectPublicKeyInfo DER
  // here so the exported key is identical in format to Android's
  // PublicKey.getEncoded() and usable directly with OpenSSL / WebCrypto / JCA.

  private static func exportPublicKeySPKI(_ privateKey: SecKey) -> String? {
    guard let publicKey = SecKeyCopyPublicKey(privateKey),
      let external = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?
    else { return nil }
    let attributes = SecKeyCopyAttributes(publicKey) as? [String: Any]
    let isRSA = attributes?[kSecAttrKeyType as String] as? String
      == kSecAttrKeyTypeRSA as String
    return wrapInSPKI(external, isRSA: isRSA).base64EncodedString()
  }

  private static func derLength(_ length: Int) -> Data {
    if length < 0x80 {
      return Data([UInt8(length)])
    } else if length <= 0xFF {
      return Data([0x81, UInt8(length)])
    }
    return Data([0x82, UInt8(length >> 8), UInt8(length & 0xFF)])
  }

  private static func wrapInSPKI(_ rawKey: Data, isRSA: Bool) -> Data {
    let rsaAlgorithmId = Data([
      0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
      0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ])
    let ecAlgorithmId = Data([
      0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
      0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
      0xce, 0x3d, 0x03, 0x01, 0x07,
    ])
    let algorithmId = isRSA ? rsaAlgorithmId : ecAlgorithmId

    var bitString = Data([0x03])
    bitString.append(derLength(rawKey.count + 1))
    bitString.append(0x00)
    bitString.append(rawKey)

    var spki = Data([0x30])
    spki.append(derLength(algorithmId.count + bitString.count))
    spki.append(algorithmId)
    spki.append(bitString)
    return spki
  }
}
