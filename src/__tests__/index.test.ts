import NativeBiometric from '../NativeBiometric';
import {
  authenticate,
  createSigningKey,
  DEFAULT_KEY_ALIAS,
  deleteSigningKey,
  getBiometrics,
  sign,
  BiometricError,
} from '../index';

jest.mock('../NativeBiometric', () => ({
  __esModule: true,
  default: {
    getBiometrics: jest.fn(),
    authenticate: jest.fn(),
    createSigningKey: jest.fn(),
    getPublicKey: jest.fn(),
    hasSigningKey: jest.fn(),
    deleteSigningKey: jest.fn(),
    sign: jest.fn(),
  },
}));

const native = NativeBiometric as jest.Mocked<typeof NativeBiometric>;

beforeEach(() => {
  jest.clearAllMocks();
});

describe('getBiometrics', () => {
  it('passes valid native values through', async () => {
    native.getBiometrics.mockResolvedValue({
      available: true,
      enrolled: true,
      biometryType: 'faceId',
      securityLevel: 'strong',
      deviceCredentialEnrolled: true,
    });
    expect(await getBiometrics()).toEqual({
      available: true,
      enrolled: true,
      biometryType: 'faceId',
      securityLevel: 'strong',
      deviceCredentialEnrolled: true,
    });
  });

  it('normalizes unexpected native values instead of widening the types', async () => {
    native.getBiometrics.mockResolvedValue({
      available: false,
      enrolled: false,
      biometryType: 'palmVein',
      securityLevel: 'quantum',
      deviceCredentialEnrolled: false,
      reason: 'somethingNew',
    });
    const info = await getBiometrics();
    expect(info.biometryType).toBe('none');
    expect(info.securityLevel).toBe('none');
    expect(info.reason).toBeUndefined();
  });
});

describe('authenticate', () => {
  it('applies safe defaults before crossing the bridge', async () => {
    native.authenticate.mockResolvedValue({
      success: true,
      authMethod: 'biometric',
    });
    const result = await authenticate({ title: 'Unlock' });
    expect(native.authenticate).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Unlock',
        allowDeviceCredential: false,
        securityLevel: 'strong',
        confirmationRequired: false,
      })
    );
    expect(result).toEqual({ success: true, authMethod: 'biometric' });
  });

  it('rejects an empty title instead of showing a broken prompt', async () => {
    await expect(authenticate({ title: '   ' })).rejects.toThrow(
      BiometricError
    );
    expect(native.authenticate).not.toHaveBeenCalled();
  });

  it('returns cancellation as a result, not an exception', async () => {
    native.authenticate.mockResolvedValue({
      success: false,
      code: 'userCancel',
      message: 'Canceled by user',
    });
    const result = await authenticate({ title: 'Unlock' });
    expect(result).toEqual({
      success: false,
      code: 'userCancel',
      message: 'Canceled by user',
    });
  });

  it('coerces unknown native error codes to "unknown"', async () => {
    native.authenticate.mockResolvedValue({
      success: false,
      code: 'somethingBrandNew',
      message: 'what',
    });
    const result = await authenticate({ title: 'Unlock' });
    expect(result).toMatchObject({ success: false, code: 'unknown' });
  });
});

describe('createSigningKey', () => {
  it('normalizes an empty alias to the default alias', async () => {
    native.createSigningKey.mockResolvedValue({
      publicKey: 'AAA=',
      algorithm: 'ec256',
      securityLevel: 'secureEnclave',
      insideSecureHardware: true,
    });
    await createSigningKey({ alias: '  ' });
    expect(native.createSigningKey).toHaveBeenCalledWith(
      expect.objectContaining({ alias: DEFAULT_KEY_ALIAS })
    );
  });

  it('defaults to ec256 + biometryCurrentSet + StrongBox preferred', async () => {
    native.createSigningKey.mockResolvedValue({
      publicKey: 'AAA=',
      algorithm: 'ec256',
      securityLevel: 'strongBox',
      insideSecureHardware: true,
    });
    const result = await createSigningKey();
    expect(native.createSigningKey).toHaveBeenCalledWith({
      alias: DEFAULT_KEY_ALIAS,
      algorithm: 'ec256',
      accessControl: 'biometryCurrentSet',
      strongBox: 'preferred',
    });
    expect(result.securityLevel).toBe('strongBox');
  });

  it('wraps native rejections in BiometricError with the code intact', async () => {
    const nativeError = Object.assign(new Error('no biometrics enrolled'), {
      code: 'notEnrolled',
    });
    native.createSigningKey.mockRejectedValue(nativeError);
    await expect(createSigningKey()).rejects.toMatchObject({
      name: 'BiometricError',
      code: 'notEnrolled',
    });
  });
});

describe('sign', () => {
  it('returns the signature on success', async () => {
    native.sign.mockResolvedValue({
      success: true,
      signature: 'c2ln',
      authMethod: 'biometric',
    });
    const result = await sign({ payload: 'challenge', title: 'Sign in' });
    expect(native.sign).toHaveBeenCalledWith(
      expect.objectContaining({
        alias: DEFAULT_KEY_ALIAS,
        payload: 'challenge',
        payloadEncoding: 'utf8',
        allowDeviceCredential: false,
      })
    );
    expect(result).toEqual({
      success: true,
      signature: 'c2ln',
      authMethod: 'biometric',
    });
  });

  it('treats a success response without a signature as a failure', async () => {
    native.sign.mockResolvedValue({ success: true });
    const result = await sign({ payload: 'x', title: 'Sign in' });
    expect(result.success).toBe(false);
  });

  it('surfaces keyInvalidated so callers can rotate keys', async () => {
    native.sign.mockResolvedValue({
      success: false,
      code: 'keyInvalidated',
      message: 'enrollment changed',
    });
    const result = await sign({ payload: 'x', title: 'Sign in' });
    expect(result).toMatchObject({ success: false, code: 'keyInvalidated' });
  });
});

describe('deleteSigningKey', () => {
  it('resolves with the native boolean', async () => {
    native.deleteSigningKey.mockResolvedValue(true);
    expect(await deleteSigningKey()).toBe(true);
    expect(native.deleteSigningKey).toHaveBeenCalledWith(DEFAULT_KEY_ALIAS);
  });
});
