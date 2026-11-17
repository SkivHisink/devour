package app.devour.client;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Native-facing opaque record store. No method logs identities, plaintext,
 * keys, exception messages, or encrypted records.
 */
public final class DevourSecureRecordStore {
    private static final Object JVM_LOCK = new Object();

    private static final byte[] RESULT_MAGIC =
            "RBAR0001".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OUTER_MAGIC =
            "RBAK0001".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PLAIN_MAGIC =
            "RBAP0001".getBytes(StandardCharsets.US_ASCII);

    private static final int STATUS_NONE = 0;
    private static final int STATUS_NOT_FOUND = 1;
    private static final int STATUS_ACCESS_DENIED = 2;
    private static final int STATUS_DECODE_FAILURE = 3;
    private static final int STATUS_INVALID_RECORD = 4;
    private static final int STATUS_CONFLICT = 5;
    private static final int STATUS_STORAGE_FAILURE = 6;

    private static final int OP_SAVE = 0;
    private static final int OP_ADD_IF_ABSENT = 1;
    private static final int OP_REPLACE_IF_BINDING_MATCHES = 2;
    private static final int OP_LOAD = 3;
    private static final int OP_REMOVE = 4;
    private static final int OP_REMOVE_IF_BINDING_MATCHES = 5;

    private static final int MAXIMUM_RECORD_SIZE = 1024 * 1024;
    private static final int MAXIMUM_BINDING_SIZE = 512;
    private static final int MAXIMUM_CONFIGURATION_SIZE = 255;
    private static final int MAXIMUM_ENVELOPE_OVERHEAD = 4096;
    private static final int GCM_TAG_BITS = 128;
    private static final int LOCK_ATTEMPTS = 80;
    private static final long LOCK_RETRY_MILLISECONDS = 25L;

    private DevourSecureRecordStore() {
    }

    public static byte[] transact(
            Context context,
            String service,
            String account,
            int maximumRecordSize,
            int operation,
            byte[] record,
            byte[] expectedBinding,
            byte[] replacementBinding) {
        if (!validRequest(
                context,
                service,
                account,
                maximumRecordSize,
                operation,
                record,
                expectedBinding,
                replacementBinding)) {
            return encodeResult(STATUS_INVALID_RECORD, null);
        }

        synchronized (JVM_LOCK) {
            try {
                Context appContext = context.getApplicationContext();
                if (appContext == null) {
                    appContext = context;
                }
                return transactLocked(
                        appContext,
                        service,
                        account,
                        maximumRecordSize,
                        operation,
                        record,
                        expectedBinding,
                        replacementBinding);
            } catch (DecodeException error) {
                return encodeResult(STATUS_DECODE_FAILURE, null);
            } catch (MissingKeyException error) {
                return encodeResult(STATUS_ACCESS_DENIED, null);
            } catch (GeneralSecurityException error) {
                return encodeResult(STATUS_ACCESS_DENIED, null);
            } catch (IOException | RuntimeException error) {
                return encodeResult(STATUS_STORAGE_FAILURE, null);
            }
        }
    }

    private static byte[] transactLocked(
            Context context,
            String service,
            String account,
            int maximumRecordSize,
            int operation,
            byte[] record,
            byte[] expectedBinding,
            byte[] replacementBinding)
            throws IOException, GeneralSecurityException, DecodeException,
            MissingKeyException {
        File root = new File(
                context.getNoBackupFilesDir(),
                "devour-secure-state-v1");
        if ((!root.exists() && !root.mkdirs()) ||
                !root.isDirectory()) {
            return encodeResult(STATUS_ACCESS_DENIED, null);
        }

        String identity = digestHex(
                service + "\u0000" + account);
        AtomicFile atomicFile = new AtomicFile(
                new File(root, identity + ".record"));
        File lockFile = new File(root, identity + ".lock");

        try (RandomAccessFile randomAccessFile =
                     new RandomAccessFile(lockFile, "rw");
             FileChannel channel = randomAccessFile.getChannel()) {
            FileLock lock = acquireProcessLock(channel);
            if (lock == null) {
                return encodeResult(STATUS_ACCESS_DENIED, null);
            }
            try (FileLock heldLock = lock) {
                if (!heldLock.isValid()) {
                    return encodeResult(STATUS_ACCESS_DENIED, null);
                }
                return performOperation(
                        context,
                        atomicFile,
                        service,
                        account,
                        identity,
                        maximumRecordSize,
                        operation,
                        record,
                        expectedBinding,
                        replacementBinding);
            }
        }
    }

    private static FileLock acquireProcessLock(FileChannel channel)
            throws IOException {
        for (int attempt = 0; attempt < LOCK_ATTEMPTS; ++attempt) {
            try {
                FileLock lock = channel.tryLock();
                if (lock != null) {
                    return lock;
                }
            } catch (OverlappingFileLockException error) {
                // The JVM monitor prevents this process from reaching here
                // concurrently, but fail closed if another class loader does.
            }
            try {
                Thread.sleep(LOCK_RETRY_MILLISECONDS);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        return null;
    }

    private static byte[] performOperation(
            Context context,
            AtomicFile atomicFile,
            String service,
            String account,
            String identity,
            int maximumRecordSize,
            int operation,
            byte[] record,
            byte[] expectedBinding,
            byte[] replacementBinding)
            throws IOException, GeneralSecurityException, DecodeException,
            MissingKeyException {
        boolean exists = recordExists(atomicFile);
        String alias = context.getPackageName() +
                ".devour.secure-state." + identity;
        byte[] aad = associatedData(
                context.getPackageName(), service, account);

        if (operation == OP_LOAD) {
            if (!exists) {
                return encodeResult(STATUS_NOT_FOUND, null);
            }
            PlainRecord loaded = readRecord(
                    atomicFile,
                    alias,
                    aad,
                    maximumRecordSize);
            try {
                return encodeResult(STATUS_NONE, loaded.record);
            } finally {
                Arrays.fill(loaded.binding, (byte) 0);
                Arrays.fill(loaded.record, (byte) 0);
            }
        }
        if (operation == OP_REMOVE) {
            if (!exists) {
                return encodeResult(STATUS_NOT_FOUND, null);
            }
            atomicFile.delete();
            return recordExists(atomicFile)
                    ? encodeResult(STATUS_STORAGE_FAILURE, null)
                    : encodeResult(STATUS_NONE, null);
        }
        if (operation == OP_ADD_IF_ABSENT && exists) {
            return encodeResult(STATUS_CONFLICT, null);
        }
        if (operation == OP_REPLACE_IF_BINDING_MATCHES ||
                operation == OP_REMOVE_IF_BINDING_MATCHES) {
            if (!exists) {
                return encodeResult(STATUS_CONFLICT, null);
            }
            PlainRecord loaded = readRecord(
                    atomicFile,
                    alias,
                    aad,
                    maximumRecordSize);
            boolean bindingMatches;
            try {
                bindingMatches = MessageDigest.isEqual(
                        loaded.binding, expectedBinding);
            } finally {
                Arrays.fill(loaded.binding, (byte) 0);
                Arrays.fill(loaded.record, (byte) 0);
            }
            if (!bindingMatches) {
                return encodeResult(
                        STATUS_CONFLICT, null);
            }
            if (operation == OP_REMOVE_IF_BINDING_MATCHES) {
                atomicFile.delete();
                return recordExists(atomicFile)
                        ? encodeResult(STATUS_STORAGE_FAILURE, null)
                        : encodeResult(STATUS_NONE, null);
            }
        }

        boolean mayCreateKey = !exists;
        SecretKey key = loadKey(alias, mayCreateKey);
        byte[] plaintext = encodePlainRecord(
                replacementBinding, record);
        byte[] encrypted;
        byte[] iv;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            cipher.updateAAD(aad);
            iv = cipher.getIV();
            encrypted = cipher.doFinal(plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
        writeAtomically(
                atomicFile, encodeOuterEnvelope(iv, encrypted));
        return encodeResult(STATUS_NONE, null);
    }

    private static SecretKey loadKey(
            String alias,
            boolean mayCreate)
            throws GeneralSecurityException, IOException,
            MissingKeyException {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        Key existing = keyStore.getKey(alias, null);
        if (existing instanceof SecretKey) {
            return (SecretKey) existing;
        }
        if (existing != null || !mayCreate) {
            throw new MissingKeyException();
        }

        KeyGenerator generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT |
                        KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(
                        KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build());
        return generator.generateKey();
    }

    private static PlainRecord readRecord(
            AtomicFile atomicFile,
            String alias,
            byte[] aad,
            int maximumRecordSize)
            throws IOException, GeneralSecurityException, DecodeException,
            MissingKeyException {
        byte[] outer = readBounded(
                atomicFile,
                maximumRecordSize +
                        MAXIMUM_BINDING_SIZE +
                        MAXIMUM_ENVELOPE_OVERHEAD);
        EncryptedRecord encrypted = decodeOuterEnvelope(
                outer,
                maximumRecordSize);
        SecretKey key = loadKey(alias, false);
        byte[] plaintext;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    key,
                    new GCMParameterSpec(
                            GCM_TAG_BITS, encrypted.iv));
            cipher.updateAAD(aad);
            plaintext = cipher.doFinal(encrypted.ciphertext);
        } catch (AEADBadTagException error) {
            throw new DecodeException();
        }
        try {
            return decodePlainRecord(
                    plaintext, maximumRecordSize);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static byte[] readBounded(
            AtomicFile atomicFile,
            int maximumSize)
            throws IOException, DecodeException {
        try (FileInputStream input = atomicFile.openRead();
             ByteArrayOutputStream output =
                     new ByteArrayOutputStream(
                             Math.min(maximumSize, 16384))) {
            byte[] chunk = new byte[8192];
            int total = 0;
            int read;
            while ((read = input.read(chunk)) != -1) {
                if (read == 0) {
                    continue;
                }
                if (total > maximumSize - read) {
                    throw new DecodeException();
                }
                output.write(chunk, 0, read);
                total += read;
            }
            return output.toByteArray();
        }
    }

    private static boolean recordExists(AtomicFile atomicFile)
            throws IOException {
        try (FileInputStream input = atomicFile.openRead()) {
            return input.getFD().valid();
        } catch (FileNotFoundException error) {
            return false;
        }
    }

    private static void writeAtomically(
            AtomicFile atomicFile,
            byte[] encoded)
            throws IOException {
        FileOutputStream output = null;
        try {
            output = atomicFile.startWrite();
            output.write(encoded);
            atomicFile.finishWrite(output);
            output = null;
        } finally {
            if (output != null) {
                atomicFile.failWrite(output);
            }
        }
    }

    private static byte[] encodePlainRecord(
            byte[] binding,
            byte[] record) {
        ByteBuffer buffer = ByteBuffer.allocate(
                PLAIN_MAGIC.length + 8 +
                        binding.length + record.length)
                .order(ByteOrder.LITTLE_ENDIAN);
        buffer.put(PLAIN_MAGIC);
        buffer.putInt(binding.length);
        buffer.putInt(record.length);
        buffer.put(binding);
        buffer.put(record);
        return buffer.array();
    }

    private static PlainRecord decodePlainRecord(
            byte[] encoded,
            int maximumRecordSize)
            throws DecodeException {
        if (encoded.length < PLAIN_MAGIC.length + 8) {
            throw new DecodeException();
        }
        ByteBuffer buffer = ByteBuffer.wrap(encoded)
                .order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[PLAIN_MAGIC.length];
        buffer.get(magic);
        int bindingSize = buffer.getInt();
        int recordSize = buffer.getInt();
        if (!MessageDigest.isEqual(magic, PLAIN_MAGIC) ||
                bindingSize <= 0 ||
                bindingSize > MAXIMUM_BINDING_SIZE ||
                recordSize <= 0 ||
                recordSize > maximumRecordSize ||
                buffer.remaining() != bindingSize + recordSize) {
            throw new DecodeException();
        }
        byte[] binding = new byte[bindingSize];
        byte[] record = new byte[recordSize];
        buffer.get(binding);
        buffer.get(record);
        return new PlainRecord(binding, record);
    }

    private static byte[] encodeOuterEnvelope(
            byte[] iv,
            byte[] ciphertext) {
        ByteBuffer buffer = ByteBuffer.allocate(
                OUTER_MAGIC.length + 8 +
                        iv.length + ciphertext.length)
                .order(ByteOrder.LITTLE_ENDIAN);
        buffer.put(OUTER_MAGIC);
        buffer.putInt(iv.length);
        buffer.putInt(ciphertext.length);
        buffer.put(iv);
        buffer.put(ciphertext);
        return buffer.array();
    }

    private static EncryptedRecord decodeOuterEnvelope(
            byte[] encoded,
            int maximumRecordSize)
            throws DecodeException {
        if (encoded.length < OUTER_MAGIC.length + 8) {
            throw new DecodeException();
        }
        ByteBuffer buffer = ByteBuffer.wrap(encoded)
                .order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[OUTER_MAGIC.length];
        buffer.get(magic);
        int ivSize = buffer.getInt();
        int ciphertextSize = buffer.getInt();
        int maximumCiphertext = maximumRecordSize +
                MAXIMUM_BINDING_SIZE + MAXIMUM_ENVELOPE_OVERHEAD;
        if (!MessageDigest.isEqual(magic, OUTER_MAGIC) ||
                ivSize < 12 || ivSize > 32 ||
                ciphertextSize <= 16 ||
                ciphertextSize > maximumCiphertext ||
                buffer.remaining() != ivSize + ciphertextSize) {
            throw new DecodeException();
        }
        byte[] iv = new byte[ivSize];
        byte[] ciphertext = new byte[ciphertextSize];
        buffer.get(iv);
        buffer.get(ciphertext);
        return new EncryptedRecord(iv, ciphertext);
    }

    private static byte[] encodeResult(
            int status,
            byte[] payload) {
        byte[] safePayload = payload == null
                ? new byte[0] : payload;
        if (status != STATUS_NONE) {
            safePayload = new byte[0];
        }
        ByteBuffer buffer = ByteBuffer.allocate(
                RESULT_MAGIC.length + 5 + safePayload.length)
                .order(ByteOrder.LITTLE_ENDIAN);
        buffer.put(RESULT_MAGIC);
        buffer.put((byte) status);
        buffer.putInt(safePayload.length);
        buffer.put(safePayload);
        return buffer.array();
    }

    private static byte[] associatedData(
            String packageName,
            String service,
            String account) {
        return (packageName + "\u0000" +
                service + "\u0000" + account)
                .getBytes(StandardCharsets.UTF_8);
    }

    private static String digestHex(String value)
            throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8));
        StringBuilder encoded = new StringBuilder(
                digest.length * 2);
        for (byte item : digest) {
            encoded.append(String.format(
                    java.util.Locale.ROOT, "%02x", item & 0xff));
        }
        return encoded.toString();
    }

    private static boolean validRequest(
            Context context,
            String service,
            String account,
            int maximumRecordSize,
            int operation,
            byte[] record,
            byte[] expectedBinding,
            byte[] replacementBinding) {
        if (context == null ||
                !validConfigurationValue(service) ||
                !validConfigurationValue(account) ||
                maximumRecordSize <= 0 ||
                maximumRecordSize > MAXIMUM_RECORD_SIZE ||
                operation < OP_SAVE ||
                operation > OP_REMOVE_IF_BINDING_MATCHES ||
                record == null ||
                expectedBinding == null ||
                replacementBinding == null) {
            return false;
        }
        if (operation == OP_SAVE ||
                operation == OP_ADD_IF_ABSENT) {
            return validRecord(record, maximumRecordSize) &&
                    validBinding(replacementBinding) &&
                    expectedBinding.length == 0;
        }
        if (operation == OP_REPLACE_IF_BINDING_MATCHES) {
            return validRecord(record, maximumRecordSize) &&
                    validBinding(expectedBinding) &&
                    validBinding(replacementBinding);
        }
        if (operation == OP_REMOVE_IF_BINDING_MATCHES) {
            return record.length == 0 &&
                    validBinding(expectedBinding) &&
                    replacementBinding.length == 0;
        }
        return record.length == 0 &&
                expectedBinding.length == 0 &&
                replacementBinding.length == 0;
    }

    private static boolean validConfigurationValue(String value) {
        if (value == null ||
                value.length() == 0 ||
                value.length() > MAXIMUM_CONFIGURATION_SIZE) {
            return false;
        }
        for (int index = 0; index < value.length(); ++index) {
            char character = value.charAt(index);
            if (character < 0x21 || character > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private static boolean validRecord(
            byte[] record,
            int maximumRecordSize) {
        return record.length > 0 &&
                record.length <= maximumRecordSize;
    }

    private static boolean validBinding(byte[] binding) {
        return binding.length > 0 &&
                binding.length <= MAXIMUM_BINDING_SIZE;
    }

    private static final class PlainRecord {
        final byte[] binding;
        final byte[] record;

        PlainRecord(byte[] binding, byte[] record) {
            this.binding = binding;
            this.record = record;
        }
    }

    private static final class EncryptedRecord {
        final byte[] iv;
        final byte[] ciphertext;

        EncryptedRecord(byte[] iv, byte[] ciphertext) {
            this.iv = iv;
            this.ciphertext = ciphertext;
        }
    }

    private static final class DecodeException extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private static final class MissingKeyException extends Exception {
        private static final long serialVersionUID = 1L;
    }
}
