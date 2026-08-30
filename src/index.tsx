import NativeBiometric from './NativeBiometric';
import type {
  AuthenticateOptions,
  AuthenticateResult,
  AuthFailure,
  AuthMethod,
  BiometricErrorCode,
  BiometricsInfo,
  BiometricSecurityLevel,
  BiometryType,
  CreateKeyOptions,
  CreateKeyResult,
  KeyAlgorithm,
  KeySecurityLevel,
  SignOptions,
  SignResult,
  UnavailableReason,
} from './types';

export * from './types';

/** Alias used when none is provided. */
export const DEFAULT_KEY_ALIAS = 'react-native-biometric.default';

const ERROR_CODES: ReadonlySet<string> = new Set([
  'userCancel',
  'systemCancel',
  'authenticationFailed',
  'lockout',
  'lockoutPermanent',
  'notEnrolled',
  'noHardware',
  'passcodeNotSet',
  'unavailable',
  'keyNotFound',
  'keyInvalidated',
  'unsupported',
  'unknown',
]);

/**
 * Thrown by key-management functions (`createSigningKey`, `deleteSigningKey`,
 * …) for failures that are bugs or environment problems, not user choices.
 * Prompt-driven functions (`authenticate`, `sign`) never throw for user
 * cancellation — they resolve with `{ success: false }` instead.
 */
export class BiometricError extends Error {
  readonly code: BiometricErrorCode;

  constructor(code: BiometricErrorCode, message: string) {
    super(message);
    this.name = 'BiometricError';
    this.code = code;
  }
}

function toErrorCode(value: unknown): BiometricErrorCode {
  return typeof value === 'string' && ERROR_CODES.has(value)
    ? (value as BiometricErrorCode)
    : 'unknown';
}

function toError(e: unknown): BiometricError {
  if (e instanceof BiometricError) return e;
  const code = toErrorCode((e as { code?: unknown })?.code);
  const message =
    e instanceof Error ? e.message : 'Unknown native biometrics error';
  return new BiometricError(code, message);
}

function normalizeAlias(alias: string | undefined): string {
  const trimmed = alias?.trim();
  return trimmed ? trimmed : DEFAULT_KEY_ALIAS;
}

function requireTitle(title: string, fn: string): string {
  if (typeof title !== 'string' || title.trim().length === 0) {
    throw new BiometricError(
      'unknown',
      `${fn}: options.title is required and must be a non-empty string`
    );
  }
  return title;
}

function toAuthMethod(value: unknown): AuthMethod {
  return value === 'deviceCredential' ? 'deviceCredential' : 'biometric';
}

function toFailure(result: { code?: string; message?: string }): AuthFailure {
  return {
    success: false,
    code: toErrorCode(result.code),
    message: result.message ?? 'Authentication failed',
  };
}

const BIOMETRY_TYPES: ReadonlySet<string> = new Set([
  'faceId',
  'touchId',
  'opticId',
  'biometrics',
  'none',
]);

const UNAVAILABLE_REASONS: ReadonlySet<string> = new Set([
  'noHardware',
  'notEnrolled',
  'lockedOut',
  'unavailable',
  'securityUpdateRequired',
]);

/**
 * Describes what biometric capabilities the device has right now.
 * Never shows a prompt, never throws for expected states.
 */
export async function getBiometrics(): Promise<BiometricsInfo> {
  const info = await NativeBiometric.getBiometrics();
  return {
    available: info.available,
    enrolled: info.enrolled,
    biometryType: (BIOMETRY_TYPES.has(info.biometryType)
      ? info.biometryType
      : 'none') as BiometryType,
    securityLevel: (info.securityLevel === 'strong' ||
    info.securityLevel === 'weak'
      ? info.securityLevel
      : 'none') as BiometricSecurityLevel,
    deviceCredentialEnrolled: info.deviceCredentialEnrolled,
    ...(info.reason !== undefined && UNAVAILABLE_REASONS.has(info.reason)
      ? { reason: info.reason as UnavailableReason }
      : {}),
  };
}

/**
 * Shows a biometric prompt with no cryptography attached.
 *
 * Suitable for gating UI (e.g. "unlock to view"). NOT suitable for proving
 * anything to a server — use {@link createSigningKey} + {@link sign} for
 * that, since a UI-only check can be bypassed on a compromised device.
 */
export async function authenticate(
  options: AuthenticateOptions
): Promise<AuthenticateResult> {
  const result = await NativeBiometric.authenticate({
    title: requireTitle(options.title, 'authenticate'),
    subtitle: options.subtitle,
    description: options.description,
    cancelLabel: options.cancelLabel,
    allowDeviceCredential: options.allowDeviceCredential ?? false,
    securityLevel: options.securityLevel === 'weak' ? 'weak' : 'strong',
    confirmationRequired: options.confirmationRequired ?? false,
  });
  if (result.success) {
    return { success: true, authMethod: toAuthMethod(result.authMethod) };
  }
  return toFailure(result);
}

const KEY_SECURITY_LEVELS: ReadonlySet<string> = new Set([
  'strongBox',
  'secureEnclave',
  'trustedEnvironment',
  'software',
]);

/**
 * Creates a hardware-backed signing key pair. Silent on BOTH platforms — the
 * biometric prompt appears when you {@link sign}, never at creation time.
 *
 * If a key already exists under the alias it is replaced (the common intent;
 * check {@link hasSigningKey} first if you need to preserve one).
 *
 * @returns the public key as base64 X.509 SubjectPublicKeyInfo DER —
 * identical format on iOS and Android.
 * @throws BiometricError with `notEnrolled`, `unsupported`, …
 */
export async function createSigningKey(
  options: CreateKeyOptions = {}
): Promise<CreateKeyResult> {
  const algorithm: KeyAlgorithm =
    options.algorithm === 'rsa2048' ? 'rsa2048' : 'ec256';
  try {
    const result = await NativeBiometric.createSigningKey({
      alias: normalizeAlias(options.alias),
      algorithm,
      accessControl: options.accessControl ?? 'biometryCurrentSet',
      strongBox: options.strongBox ?? 'preferred',
    });
    return {
      publicKey: result.publicKey,
      algorithm,
      securityLevel: (KEY_SECURITY_LEVELS.has(result.securityLevel)
        ? result.securityLevel
        : 'software') as KeySecurityLevel,
      insideSecureHardware: result.insideSecureHardware,
    };
  } catch (e) {
    throw toError(e);
  }
}

/**
 * Returns the public key (base64 SPKI DER) for an existing key, or `null` if
 * no key exists under the alias. Never shows a prompt.
 */
export async function getPublicKey(alias?: string): Promise<string | null> {
  try {
    return await NativeBiometric.getPublicKey(normalizeAlias(alias));
  } catch (e) {
    throw toError(e);
  }
}

/** True if a signing key exists under the alias. Never shows a prompt. */
export async function hasSigningKey(alias?: string): Promise<boolean> {
  try {
    return await NativeBiometric.hasSigningKey(normalizeAlias(alias));
  } catch (e) {
    throw toError(e);
  }
}

/**
 * Deletes the signing key. Resolves `true` if a key was deleted, `false` if
 * none existed. Never shows a prompt.
 */
export async function deleteSigningKey(alias?: string): Promise<boolean> {
  try {
    return await NativeBiometric.deleteSigningKey(normalizeAlias(alias));
  } catch (e) {
    throw toError(e);
  }
}

/**
 * Signs `payload` with the private key, gated by a biometric prompt.
 *
 * The signature is produced by the same secure-hardware operation that the
 * prompt authorizes — there is no code path that returns a signature without
 * the user passing the prompt, and no "recently unlocked" grace period.
 *
 * A `keyInvalidated` failure means the biometric enrollment changed since the
 * key was created: delete the key, create a new one, and re-register its
 * public key with your server.
 */
export async function sign(options: SignOptions): Promise<SignResult> {
  const result = await NativeBiometric.sign({
    alias: normalizeAlias(options.alias),
    payload: options.payload,
    payloadEncoding: options.payloadEncoding === 'base64' ? 'base64' : 'utf8',
    title: requireTitle(options.title, 'sign'),
    subtitle: options.subtitle,
    cancelLabel: options.cancelLabel,
    allowDeviceCredential: options.allowDeviceCredential ?? false,
  });
  if (result.success && typeof result.signature === 'string') {
    return {
      success: true,
      signature: result.signature,
      authMethod: toAuthMethod(result.authMethod),
    };
  }
  return toFailure(result);
}
