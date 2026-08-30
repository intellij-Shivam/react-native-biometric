import { TurboModuleRegistry, type TurboModule } from 'react-native';

/**
 * Codegen spec. Deliberately uses only primitive types (string/boolean/number)
 * — no string-literal unions — because codegen rejects union types in module
 * specs on some React Native versions. Literal types live in the public API
 * layer (`src/index.tsx`), which validates before crossing the bridge.
 */

export interface NativeBiometricsInfo {
  available: boolean;
  enrolled: boolean;
  biometryType: string;
  securityLevel: string;
  deviceCredentialEnrolled: boolean;
  reason?: string;
}

export interface NativeAuthenticateOptions {
  title: string;
  subtitle?: string;
  description?: string;
  cancelLabel?: string;
  allowDeviceCredential: boolean;
  securityLevel: string;
  confirmationRequired: boolean;
}

export interface NativeAuthResult {
  success: boolean;
  authMethod?: string;
  code?: string;
  message?: string;
}

export interface NativeCreateKeyOptions {
  alias: string;
  algorithm: string;
  accessControl: string;
  strongBox: string;
}

export interface NativeCreateKeyResult {
  publicKey: string;
  algorithm: string;
  securityLevel: string;
  insideSecureHardware: boolean;
}

export interface NativeSignOptions {
  alias: string;
  payload: string;
  payloadEncoding: string;
  title: string;
  subtitle?: string;
  cancelLabel?: string;
  allowDeviceCredential: boolean;
}

export interface NativeSignResult {
  success: boolean;
  signature?: string;
  authMethod?: string;
  code?: string;
  message?: string;
}

export interface Spec extends TurboModule {
  getBiometrics(): Promise<NativeBiometricsInfo>;
  authenticate(options: NativeAuthenticateOptions): Promise<NativeAuthResult>;
  createSigningKey(
    options: NativeCreateKeyOptions
  ): Promise<NativeCreateKeyResult>;
  getPublicKey(alias: string): Promise<string | null>;
  hasSigningKey(alias: string): Promise<boolean>;
  deleteSigningKey(alias: string): Promise<boolean>;
  sign(options: NativeSignOptions): Promise<NativeSignResult>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('Biometric');
