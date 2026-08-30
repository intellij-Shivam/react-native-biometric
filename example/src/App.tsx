import { useCallback, useEffect, useState } from 'react';
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  type PressableProps,
} from 'react-native';
import {
  authenticate,
  createSigningKey,
  deleteSigningKey,
  getBiometrics,
  getPublicKey,
  hasSigningKey,
  sign,
  BiometricError,
  type BiometricsInfo,
} from '@intellij-shivam/react-native-biometric';

function Button({
  label,
  ...props
}: PressableProps & {
  label: string;
}) {
  return (
    <Pressable
      {...props}
      style={({ pressed }) => [styles.button, pressed && styles.buttonPressed]}
    >
      <Text style={styles.buttonLabel}>{label}</Text>
    </Pressable>
  );
}

export default function App() {
  const [info, setInfo] = useState<BiometricsInfo | null>(null);
  const [log, setLog] = useState<string[]>([]);

  const append = useCallback((line: string) => {
    setLog((prev) => [
      `${new Date().toLocaleTimeString()}  ${line}`,
      ...prev.slice(0, 30),
    ]);
  }, []);

  const refresh = useCallback(async () => {
    setInfo(await getBiometrics());
  }, []);

  useEffect(() => {
    refresh().catch(() => {});
  }, [refresh]);

  const run = useCallback(
    (name: string, fn: () => Promise<string>) => async () => {
      try {
        append(`${name}: ${await fn()}`);
      } catch (e) {
        if (e instanceof BiometricError) {
          append(`${name} threw [${e.code}] ${e.message}`);
        } else {
          append(`${name} threw ${String(e)}`);
        }
      }
    },
    [append]
  );

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.title}>Biometric</Text>

      <View style={styles.card}>
        {info ? (
          <>
            <Row label="Available" value={String(info.available)} />
            <Row label="Enrolled" value={String(info.enrolled)} />
            <Row label="Biometry" value={info.biometryType} />
            <Row label="Class" value={info.securityLevel} />
            <Row
              label="Device credential"
              value={String(info.deviceCredentialEnrolled)}
            />
            {info.reason ? <Row label="Reason" value={info.reason} /> : null}
          </>
        ) : (
          <Text>Loading…</Text>
        )}
      </View>

      <Button
        label="Refresh capabilities"
        onPress={run('getBiometrics', async () => {
          await refresh();
          return 'ok';
        })}
      />
      <Button
        label="Authenticate (biometric only)"
        onPress={run('authenticate', async () => {
          const result = await authenticate({
            title: 'Unlock demo',
            subtitle: 'Biometric only',
            cancelLabel: 'Not now',
          });
          return result.success
            ? `success via ${result.authMethod}`
            : `[${result.code}] ${result.message}`;
        })}
      />
      <Button
        label="Authenticate (allow device credential)"
        onPress={run('authenticate', async () => {
          const result = await authenticate({
            title: 'Unlock demo',
            allowDeviceCredential: true,
          });
          return result.success
            ? `success via ${result.authMethod}`
            : `[${result.code}] ${result.message}`;
        })}
      />
      <Button
        label="Create signing key"
        onPress={run('createSigningKey', async () => {
          const key = await createSigningKey();
          return `${key.algorithm} in ${key.securityLevel}, spki ${key.publicKey.slice(0, 24)}…`;
        })}
      />
      <Button
        label="Sign a challenge"
        onPress={run('sign', async () => {
          const result = await sign({
            payload: `challenge-${Date.now()}`,
            title: 'Sign in to demo',
          });
          return result.success
            ? `via ${result.authMethod}, sig ${result.signature.slice(0, 24)}…`
            : `[${result.code}] ${result.message}`;
        })}
      />
      <Button
        label="Key status"
        onPress={run('hasSigningKey', async () => {
          const exists = await hasSigningKey();
          const publicKey = exists ? await getPublicKey() : null;
          return exists ? `exists, spki ${publicKey?.slice(0, 24)}…` : 'absent';
        })}
      />
      <Button
        label="Delete signing key"
        onPress={run('deleteSigningKey', async () =>
          (await deleteSigningKey()) ? 'deleted' : 'nothing to delete'
        )}
      />

      <View style={styles.card}>
        {log.length === 0 ? (
          <Text style={styles.logEmpty}>Actions will be logged here.</Text>
        ) : (
          log.map((line, index) => (
            <Text key={index} style={styles.logLine}>
              {line}
            </Text>
          ))
        )}
      </View>
    </ScrollView>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <View style={styles.row}>
      <Text style={styles.rowLabel}>{label}</Text>
      <Text style={styles.rowValue}>{value}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#f2f2f7',
  },
  content: {
    padding: 20,
    paddingTop: 72,
    gap: 10,
  },
  title: {
    fontSize: 28,
    fontWeight: '700',
    marginBottom: 8,
  },
  card: {
    backgroundColor: '#ffffff',
    borderRadius: 12,
    padding: 14,
    gap: 6,
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
  },
  rowLabel: {
    color: '#6e6e73',
  },
  rowValue: {
    fontWeight: '600',
  },
  button: {
    backgroundColor: '#0a84ff',
    borderRadius: 12,
    paddingVertical: 12,
    alignItems: 'center',
  },
  buttonPressed: {
    opacity: 0.7,
  },
  buttonLabel: {
    color: '#ffffff',
    fontWeight: '600',
  },
  logEmpty: {
    color: '#6e6e73',
  },
  logLine: {
    fontSize: 12,
    fontVariant: ['tabular-nums'],
    color: '#3a3a3c',
  },
});
