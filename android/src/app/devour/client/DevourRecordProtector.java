package app.devour.client;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.Key;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The Android counterpart of the Windows current-user record protector used
 * for pending device renames and revocations: AES-256-GCM with a non-exportable
 * Android keystore key. The scope binding is the GCM associated data, so a
 * record cannot be replayed into another account scope. Output is the 12-byte
 * IV, then ciphertext and tag. Every failure returns null (fail closed).
 */
final class DevourRecordProtector {
    private static final String ALIAS_SUFFIX = ".record-protector.v1";
    private static final int IV_SIZE = 12;
    private static final int TAG_BITS = 128;
    private static final int MAXIMUM_INPUT_SIZE = 64 * 1024 + IV_SIZE + TAG_BITS / 8;
    private static final int MAXIMUM_BINDING_SIZE = 512;

    private DevourRecordProtector() {
    }

    /** Called from native code; never throws. */
    static synchronized byte[] transform(
            Context context, byte[] input, byte[] binding, boolean encrypt) {
        if (context == null || input == null || binding == null
                || input.length == 0 || input.length > MAXIMUM_INPUT_SIZE
                || binding.length == 0 || binding.length > MAXIMUM_BINDING_SIZE
                || (!encrypt && input.length <= IV_SIZE + TAG_BITS / 8)) {
            return null;
        }
        try {
            SecretKey key = key(context.getPackageName() + ALIAS_SUFFIX, encrypt);
            if (key == null) {
                return null;
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            if (encrypt) {
                cipher.init(Cipher.ENCRYPT_MODE, key);
                cipher.updateAAD(binding);
                byte[] iv = cipher.getIV();
                byte[] sealed = cipher.doFinal(input);
                if (iv == null || iv.length != IV_SIZE) {
                    return null;
                }
                byte[] output = new byte[IV_SIZE + sealed.length];
                System.arraycopy(iv, 0, output, 0, IV_SIZE);
                System.arraycopy(sealed, 0, output, IV_SIZE, sealed.length);
                return output;
            }
            cipher.init(Cipher.DECRYPT_MODE, key,
                    new GCMParameterSpec(TAG_BITS, input, 0, IV_SIZE));
            cipher.updateAAD(binding);
            return cipher.doFinal(input, IV_SIZE, input.length - IV_SIZE);
        } catch (Throwable failure) {
            return null;
        }
    }

    private static SecretKey key(String alias, boolean mayCreate) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        Key existing = keyStore.getKey(alias, null);
        if (existing instanceof SecretKey) {
            return (SecretKey) existing;
        }
        // Decrypting without a key means the record can never be read again.
        if (existing != null || !mayCreate) {
            return null;
        }
        KeyGenerator generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build());
        return generator.generateKey();
    }
}
