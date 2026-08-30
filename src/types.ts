/**
 * Public types for react-native-biometric.
 *
 * Everything here is a string-literal union so consumers get autocomplete and
 * exhaustive switches. The native layer speaks plain strings (see
 * `NativeBiometric.ts`); values are validated/normalized at the API
 * boundary so an unexpected native value can never widen these types silently.
 */

/**
 * The kind of biometry present on the device.
 *
 * - iOS reports the concrete sensor (`faceId` / `touchId` / `opticId`).
 * - Android intentionally reports the generic `biometrics`: the platform does
 *   not expose which sensor (fingerprint, face, iris) will actually be used,
 *   and any library that claims otherwise is guessing from `PackageManager`
 *   features — a guess that breaks on devices with multiple sensors.
 */
export type BiometryType =
  'faceId' | 'touchId' | 'opticId' | 'biometrics' | 'none';

/**
 * Android biometric class of the strongest available sensor
 * (`strong` = Class 3, `weak` = Class 2). On iOS, Face ID / Touch ID /
 * Optic ID are always `strong`.
 */
export type BiometricSecurityLevel = 'strong' | 'weak' | 'none';

/** Why biometric authentication is not currently possible. */
export type UnavailableReason =
  | 'noHardware'
  | 'notEnrolled'
  | 'lockedOut'
  | 'unavailable'
  | 'securityUpdateRequired';

export interface BiometricsInfo {
  /** True if a biometric prompt can be shown right now. */
  available: boolean;
  /** True if at least one biometric credential is enrolled. */
  enrolled: boolean;
  biometryType: BiometryType;
  securityLevel: BiometricSecurityLevel;
  /** True if a device PIN/pattern/passcode is set. */
  deviceCredentialEnrolled: boolean;
  /** Present when `available` is false. */
  reason?: UnavailableReason;
}

/**
 * Stable, cross-platform error codes. Identical values are produced by both
 * platforms for the same logical condition.
 */
export type BiometricErrorCode =
  /** The user cancelled (cancel button, back gesture, or tapping outside). */
  | 'userCancel'
  /** The OS cancelled the prompt (app backgrounded, incoming call, …). */
  | 'systemCancel'
  /** The biometric did not match after the allowed retries (iOS; Android keeps the prompt open and eventually reports `lockout`). */
  | 'authenticationFailed'
  /** Too many failed attempts; biometry is temporarily locked. Device credential unlock is required. */
  | 'lockout'
  /** Biometry is permanently locked until the user re-authenticates with the device credential in Settings. */
  | 'lockoutPermanent'
  /** No biometric credential is enrolled. */
  | 'notEnrolled'
  /** The device has no biometric hardware. */
  | 'noHardware'
  /** No device PIN/pattern/passcode is set (required for `allowDeviceCredential`). */
  | 'passcodeNotSet'
  /** Biometric hardware is temporarily unavailable. */
  | 'unavailable'
  /** No signing key exists under the given alias. */
  | 'keyNotFound'
  /**
   * The key was permanently invalidated because the biometric enrollment
   * changed (e.g. a fingerprint or face was added/removed). Delete the key,
   * re-create it, and re-register the new public key with your server.
   * Both platforms report this identically.
   */
  | 'keyInvalidated'
  /** The requested option is not supported on this device (e.g. StrongBox `required`, weak-class signing). */
  | 'unsupported'
  /** Anything unexpected. `message` carries the platform detail. */
  | 'unknown';

/** How the user actually authenticated when a prompt succeeded. */
export type AuthMethod = 'biometric' | 'deviceCredential';

export interface AuthSuccess {
  success: true;
  authMethod: AuthMethod;
}

export interface AuthFailure {
  success: false;
  code: BiometricErrorCode;
  /** Human-readable platform detail. Never show this to end users verbatim. */
  message: string;
}

/**
 * Prompt results are a discriminated union, not exceptions: user cancellation
 * and lockout are expected control flow, not errors.
 */
export type AuthenticateResult = AuthSuccess | AuthFailure;

export interface AuthenticateOptions {
  /** Prompt title. Required — Android will not show a prompt without one. */
  title: string;
  /** Secondary line under the title (Android renders it; iOS ignores it). */
  subtitle?: string;
  /** Longer explanation (Android renders it; used as the reason string on iOS Touch ID). */
  description?: string;
  /** Label for the cancel button. */
  cancelLabel?: string;
  /**
   * Allow the user to fall back to their device PIN/pattern/passcode.
   * Defaults to `false` — and unlike other libraries, `false` reliably hides
   * the fallback on BOTH platforms.
   */
  allowDeviceCredential?: boolean;
  /**
   * Minimum Android biometric class to accept. `strong` (default) requires a
   * Class 3 sensor; `weak` also accepts Class 2 (typical camera-based face
   * unlock). iOS ignores this (its biometry is always strong).
   */
  securityLevel?: 'strong' | 'weak';
  /**
   * Android: require an explicit confirmation tap after a passive method
   * (face/iris) succeeds. Defaults to `false`.
   */
  confirmationRequired?: boolean;
}

export type KeyAlgorithm = 'ec256' | 'rsa2048';

/**
 * Who can use the key and what invalidates it.
 *
 * - `biometryCurrentSet` (default): usable only after biometric auth; the key
 *   is permanently invalidated when enrollment changes. Same behavior on both
 *   platforms.
 * - `biometryAny`: usable only after biometric auth; survives enrollment
 *   changes. Weaker — an attacker who can enroll their own biometric can use
 *   the key. Choose deliberately.
 * - `biometryOrDeviceCredential`: biometric or device PIN/pattern/passcode
 *   can authorize use. Survives enrollment changes (platform limitation).
 */
export type KeyAccessControl =
  'biometryCurrentSet' | 'biometryAny' | 'biometryOrDeviceCredential';

export interface CreateKeyOptions {
  /** Key alias. Omit for the library default. */
  alias?: string;
  /** `ec256` (default, NIST P-256 / ECDSA) or `rsa2048` (PKCS#1 v1.5). Both sign over SHA-256. */
  algorithm?: KeyAlgorithm;
  accessControl?: KeyAccessControl;
  /**
   * Android StrongBox secure element. `preferred` (default) tries StrongBox
   * and falls back to the TEE; `required` fails with `unsupported` when
   * absent; `never` skips it. iOS ignores this (EC keys always target the
   * Secure Enclave when available).
   */
  strongBox?: 'preferred' | 'required' | 'never';
}

/** Where the private key material lives. */
export type KeySecurityLevel =
  'strongBox' | 'secureEnclave' | 'trustedEnvironment' | 'software';

export interface CreateKeyResult {
  /**
   * Base64-encoded X.509 SubjectPublicKeyInfo (SPKI) DER — the format OpenSSL
   * and every server-side crypto library expects. Identical format on iOS and
   * Android, for both algorithms.
   */
  publicKey: string;
  algorithm: KeyAlgorithm;
  securityLevel: KeySecurityLevel;
  /** True when the private key is hardware-backed. */
  insideSecureHardware: boolean;
}

export interface SignOptions {
  /** Key alias. Omit for the library default. */
  alias?: string;
  /** The data to sign. */
  payload: string;
  /** How `payload` is encoded: `utf8` (default) or `base64` for binary data. */
  payloadEncoding?: 'utf8' | 'base64';
  /** Prompt title. Required. */
  title: string;
  subtitle?: string;
  cancelLabel?: string;
  /**
   * Allow device-credential fallback for this signature. Only honored when
   * the key was created with `biometryOrDeviceCredential`; otherwise the key
   * itself enforces biometric-only and this flag is ignored.
   */
  allowDeviceCredential?: boolean;
}

export interface SignSuccess {
  success: true;
  /**
   * Base64-encoded signature: ECDSA-SHA256 (ASN.1 DER, per RFC 3279) for
   * `ec256`, RSASSA-PKCS1-v1_5-SHA256 for `rsa2048`. Identical on both
   * platforms — verify with any standard crypto library.
   */
  signature: string;
  authMethod: AuthMethod;
}

export type SignResult = SignSuccess | AuthFailure;
