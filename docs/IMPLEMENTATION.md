# Implementation guide

A step-by-step walkthrough for integrating `react-native-biometric` into a real app — from install to a server-verified biometric login, including error handling, testing on simulators/emulators, and troubleshooting.

> API reference lives in the [README](../README.md). This guide is about *flows*: which functions to call, in what order, and what to do with each result.

<p align="center">
  <img src="./ios-example-home.png" alt="Example app: capability card and actions" width="300" />
  &nbsp;&nbsp;
  <img src="./ios-example-signing.png" alt="Example app: key creation and signing log" width="300" />
</p>
<p align="center"><em>The bundled example app on the iOS simulator: live capability card (left) and a full key-creation + signing run (right).</em></p>

---

## 1. Install

```sh
npm install @intellij-shivam/react-native-biometric
# or
yarn add @intellij-shivam/react-native-biometric

cd ios && pod install
```

Requires React Native **0.76+ with the New Architecture** (the default since 0.76). No extra native setup beyond the two items below.

### iOS — `Info.plist`

iOS requires a usage description whenever Face ID may be used. Without it, the app **crashes** the first time a Face ID prompt would appear:

```xml
<key>NSFaceIDUsageDescription</key>
<string>Authenticate with Face ID to sign in</string>
```

### Android — nothing

The `USE_BIOMETRIC` permission ships in the library manifest and is merged automatically. Your `MainActivity` must extend `ReactActivity` (every template does), which provides the `FragmentActivity` that `BiometricPrompt` needs.

---

## 2. Decide which flow you need

| You want to… | Use | Why |
|---|---|---|
| Hide/show something locally (privacy screen, notes lock) | **Flow A** — `authenticate()` | Simple prompt; the result only matters to your JS |
| Let a server trust that *this user on this device* approved something (login, payment confirm) | **Flow B** — `createSigningKey()` + `sign()` | The OS signs a server challenge with a hardware-backed key; JS cannot fake it |

Rule of thumb: **if the "success" travels to a backend, it must be Flow B.** A compromised device can lie to your JavaScript about `authenticate()`'s result, but it cannot forge a signature from a key it can't extract.

---

## 3. Flow A — gate UI with a prompt

```tsx
import { getBiometrics, authenticate } from '@intellij-shivam/react-native-biometric';

async function unlockNotes(): Promise<boolean> {
  // 1. Check capabilities first — so you can render the right button label
  //    ("Unlock with Face ID" vs "Unlock with PIN") and skip dead ends.
  const info = await getBiometrics();
  if (!info.available && !info.deviceCredentialEnrolled) {
    return true; // nothing to authenticate with — decide your own policy
  }

  // 2. Show the prompt. Cancellation is a *result*, not an exception.
  const result = await authenticate({
    title: 'Unlock your notes',
    subtitle: 'Confirm it’s you',          // Android renders this
    description: 'Your notes are protected',   // iOS uses this as the reason
    cancelLabel: 'Not now',
    allowDeviceCredential: true,               // PIN/pattern/passcode fallback
  });

  if (result.success) {
    // result.authMethod: 'biometric' | 'deviceCredential'
    return true;
  }

  switch (result.code) {
    case 'userCancel':
      return false;                            // no error UI — they chose to bail
    case 'lockout':
    case 'lockoutPermanent':
      showMessage('Biometrics are locked. Use your device passcode.');
      return false;
    case 'notEnrolled':
      showMessage('Set up Face ID / fingerprint in system settings first.');
      return false;
    default:
      showMessage('Authentication unavailable right now.');
      return false;
  }
}
```

Notes:

- `title` is required — Android refuses to show a prompt without one.
- Devices with only **Class 2 face unlock** (many budget Android phones): pass `securityLevel: 'weak'` to accept them for UI gating. Weak sensors can never authorize Flow B signing — that's an Android platform rule.
- `allowDeviceCredential: false` (the default) reliably hides the PIN/passcode fallback on **both** platforms.

---

## 4. Flow B — server-verified biometric login

Two phases: **enrollment** (once, after the user logs in normally) and **login** (every time).

```
 Enrollment                                Login
 ──────────                                ─────
 app: createSigningKey()                   app: GET /challenge
   └─ silent, no prompt                    server: random nonce, stored
 app: POST /biometric-keys {publicKey}     app: sign({ payload: nonce })  ← Face ID prompt
 server: store SPKI against the user         └─ hardware signs after auth
                                           app: POST /login {nonce, signature}
                                           server: verify(nonce, signature, storedKey) → session
```

### Client — enrollment (run while the user has a normal session)

```ts
import { createSigningKey } from '@intellij-shivam/react-native-biometric';

async function enableBiometricLogin(api: Api) {
  const key = await createSigningKey();       // ec256, biometryCurrentSet — the right defaults
  // key.publicKey is base64 X.509 SPKI DER — same format on iOS and Android
  await api.post('/biometric-keys', {
    publicKey: key.publicKey,
    algorithm: key.algorithm,                 // 'ec256'
  });
}
```

This is **silent on both platforms** — no prompt appears until signing. If it throws, the two codes worth handling are `notEnrolled` (send the user to system settings) and `passcodeNotSet` (a lock screen is required for hardware-backed keys).

### Client — login

```ts
import { sign, createSigningKey } from '@intellij-shivam/react-native-biometric';

async function biometricLogin(api: Api): Promise<Session | null> {
  const { nonce } = await api.get('/challenge');

  const result = await sign({
    payload: nonce,
    title: 'Sign in',
    cancelLabel: 'Use password',
  });

  if (result.success) {
    return api.post('/login', { nonce, signature: result.signature });
  }

  if (result.code === 'keyInvalidated') {
    // The user added/removed a fingerprint or face since enrollment.
    // The key is dead by design — fall back to password, then re-enroll.
    await promptPasswordLogin();
    await enableBiometricLogin(api);          // rotate: new key, new registration
    return null;
  }
  if (result.code === 'keyNotFound') {
    // App reinstalled or key deleted — treat like "not enrolled yet".
    return null;
  }
  return null;                                // userCancel, lockout, … → password screen
}
```

**Never skip the `keyInvalidated` branch.** Invalidation-on-enrollment-change is the security feature that stops someone who learns the device PIN from enrolling their own face and inheriting the victim's biometric login.

### Server — verification (Node.js example)

```js
const { createVerify, createPublicKey, timingSafeEqual, randomBytes } = require('node:crypto');

// Challenge endpoint: issue a single-use nonce with a short TTL.
app.get('/challenge', (req, res) => {
  const nonce = randomBytes(32).toString('base64url');
  nonceStore.put(nonce, { userId: req.user.id, expires: Date.now() + 60_000 });
  res.json({ nonce });
});

// Login endpoint: verify the signature against the enrolled key.
app.post('/login', (req, res) => {
  const { nonce, signature } = req.body;
  const entry = nonceStore.take(nonce);                    // single use — delete on read
  if (!entry || entry.expires < Date.now()) return res.sendStatus(401);

  const spkiDer = Buffer.from(getUserBiometricKey(entry.userId), 'base64');
  const key = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });

  const valid = createVerify('sha256')
    .update(nonce)
    .verify(key, Buffer.from(signature, 'base64'));

  if (!valid) return res.sendStatus(401);
  res.json(createSession(entry.userId));
});
```

Works identically for keys created on iOS and Android because the exported format is the same. For `rsa2048` keys the code above is unchanged (`createVerify('sha256')` handles both).

Verification in other stacks:

- **Java/Kotlin**: `Signature.getInstance("SHA256withECDSA")` + `KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der))`
- **Python**: `cryptography.hazmat` → `load_der_public_key(der).verify(sig, payload, ec.ECDSA(hashes.SHA256()))`
- **WebCrypto**: import as `spki`, but note WebCrypto expects **raw (r||s)** ECDSA signatures — convert from DER first (e.g. with an asn1 helper).

---

## 5. Error handling cookbook

Every failure carries one of these codes — resolved (`{ success: false, code }`) for prompts, thrown (`BiometricError.code`) for key management:

| Code | What to do |
|---|---|
| `userCancel` | Nothing. Return to the previous screen; don't show an error. |
| `authenticationFailed` | Offer retry or password (iOS only; Android keeps the prompt open). |
| `lockout` / `lockoutPermanent` | Route to password/PIN. For permanent: tell the user to unlock biometrics in system settings. |
| `notEnrolled` | Deep-link to system security settings; hide biometric toggles in your UI. |
| `noHardware` / `unavailable` / `unsupported` | Hide biometric features; use password only. |
| `passcodeNotSet` | Ask the user to set a device lock screen first. |
| `keyNotFound` | Treat as "biometric login not set up" — run enrollment. |
| `keyInvalidated` | Delete key → password login → re-enroll → re-register public key. |
| `unknown` | Log `message` for diagnostics; show a generic failure. |

---

## 6. Testing on simulators and emulators

### iOS Simulator

- Enroll Face ID: **Features → Face ID → Enrolled**. Approve a visible prompt with **Features → Face ID → Matching Face**.
- `authenticate()` prompts appear and behave normally.
- Two things differ from real devices, and the library reports both honestly rather than faking them:
  - Most simulators have **no Secure Enclave**: `createSigningKey()` falls back to a keychain key and reports `securityLevel: 'software'`. On a real device you'll see `secureEnclave`.
  - The simulator keychain **does not enforce key ACLs**, so `sign()` may complete without showing the Face ID sheet. On real hardware the prompt is mandatory — always verify signing UX on a device.

### Android Emulator

- Set up a screen lock, then enroll a fingerprint: **Settings → Security → Fingerprint**; when asked to touch the sensor, run:

  ```sh
  adb -e emu finger touch 1
  ```

- Approve a visible prompt with the same command. Keys use the emulator's software TEE and behave like a device (prompt enforced, `keyInvalidated` on enrollment change works).

### Unit testing your own code

Mock the JS API (it's plain functions), and drive both branches of the discriminated union:

```ts
jest.mock('@intellij-shivam/react-native-biometric', () => ({
  authenticate: jest.fn(),
  sign: jest.fn(),
}));

(sign as jest.Mock).mockResolvedValue({
  success: false,
  code: 'keyInvalidated',
  message: 'enrollment changed',
});
// assert your rotation flow runs
```

---

## 7. Troubleshooting

**iOS: `Failed to create signing key … errSecMissingEntitlement (-34018)`**
The app binary isn't code-signed (e.g. built with `CODE_SIGNING_ALLOWED=NO`). The keychain refuses unsigned callers. Build normally through Xcode / `react-native run-ios` — simulator builds are auto-signed.

**iOS: app crashes when the prompt should appear**
Missing `NSFaceIDUsageDescription` in `Info.plist`.

**Android: prompt never appears, `unknown` with "requires a foreground FragmentActivity"**
Your activity doesn't extend `ReactActivity`/`FragmentActivity`, or you're calling from a headless context (background task). Prompts need a foreground activity.

**Android: `notEnrolled` even though face unlock is set up**
The device's face unlock is Class 2 (weak). Signing requires a Class 3 sensor by platform rule; `authenticate({ securityLevel: 'weak' })` still works for UI gating.

**`keyInvalidated` right after enrolling a new fingerprint**
Working as designed — see the rotation flow in section 4.

**`getPublicKey()` returns `null` after reinstalling the app**
Android wipes app Keystore entries on uninstall. iOS keychain items *can* survive reinstalls, but never rely on it — treat `keyNotFound`/`null` as "enroll again".
