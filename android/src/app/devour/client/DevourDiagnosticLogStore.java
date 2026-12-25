package app.devour.client;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;

/** Bounded numeric-only service log. It belongs to the process, never an Activity. */
final class DevourDiagnosticLogStore {
    interface PrivateFilePermissions { void apply(File file) throws IOException; }
    private static final int MAXIMUM_BYTES = 512 * 1024;
    private static final int FILE_COUNT = 4;
    private static final String[] FIELDS = {"code", "engine", "status", "state",
            "generation", "received_bytes", "sent_bytes", "reason_code", "mode",
            "utc_ms", "elapsed_ms"};
    private final File directory;
    private final boolean serviceProcess;
    private final PrivateFilePermissions permissions;
    private final Object fileLock = new Object();
    private final ArrayBlockingQueue<long[]> pending = new ArrayBlockingQueue<>(256);
    private final AtomicLong dropped = new AtomicLong();
    private volatile boolean failed;
    private final Thread writer;

    DevourDiagnosticLogStore(File privateDirectory, boolean vpnProcess,
            PrivateFilePermissions filePermissions) throws IOException {
        directory = privateDirectory.getCanonicalFile();
        serviceProcess = vpnProcess;
        if (filePermissions == null) throw new IOException("missing_permission_policy");
        permissions = filePermissions;
        if (!directory.equals(privateDirectory.getAbsoluteFile()) || !directory.isDirectory()) {
            throw new IOException("unsafe_diagnostic_directory");
        }
        for (int index = 0; index < FILE_COUNT; ++index) validate(file(index));
        writer = new Thread(this::consume, "DevourDiagnosticLog");
        writer.setDaemon(true);
        writer.start();
    }

    boolean failed() { return failed; }
    long dropped() { return dropped.get(); }

    void record(long... fields) {
        if (fields.length != FIELDS.length || failed) return;
        for (long field : fields) if (field < 0) return;
        if (!pending.offer(fields.clone())) dropped.incrementAndGet();
    }

    private void consume() {
        try {
            while (!Thread.currentThread().isInterrupted()) {
                append(pending.take());
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException error) {
            failed = true;
        }
    }

    private File file(int index) {
        return file(index, serviceProcess);
    }

    private File file(int index, boolean service) {
        String prefix = service ? "service-" : "android-ui-";
        return new File(directory, index == 0 ? prefix + "current.jsonl" : prefix + index + ".jsonl");
    }

    private static void validate(File file) throws IOException {
        if (!file.getCanonicalFile().equals(file.getAbsoluteFile()) ||
                (file.exists() && (!file.isFile() || file.length() > MAXIMUM_BYTES))) {
            throw new IOException("unsafe_diagnostic_file");
        }
    }

    private void append(long[] fields) throws IOException {
        StringBuilder line = new StringBuilder(320);
        line.append(serviceProcess ? "{\"schema\":1,\"role\":\"android_service\""
                : "{\"schema\":1,\"role\":\"android_ui\"");
        for (int index = 0; index < FIELDS.length; ++index) {
            line.append(",\"").append(FIELDS[index]).append("\":").append(fields[index]);
        }
        line.append(",\"dropped\":").append(dropped.get()).append("}\n");
        byte[] bytes = line.toString().getBytes(StandardCharsets.US_ASCII);
        synchronized (fileLock) {
            File current = file(0);
            validate(current);
            if (current.length() + bytes.length > MAXIMUM_BYTES) {
                for (int index = FILE_COUNT - 1; index >= 0; --index) validate(file(index));
                File oldest = file(FILE_COUNT - 1);
                if (oldest.exists() && !oldest.delete()) throw new IOException("diagnostic_rotate");
                for (int index = FILE_COUNT - 1; index > 0; --index) {
                    File previous = file(index - 1);
                    if (previous.exists() && !previous.renameTo(file(index))) {
                        throw new IOException("diagnostic_rotate");
                    }
                }
            }
            try (FileOutputStream stream = new FileOutputStream(current, true)) {
                // No public storage. Android's own-UID parent is mode 0700.
                permissions.apply(current);
                stream.write(bytes);
                stream.getFD().sync();
            }
        }
    }

    /** Deletes the files of both processes; each process appends to a new file. */
    boolean erase() {
        synchronized (fileLock) {
            pending.clear();
            boolean erased = true;
            for (int index = 0; index < FILE_COUNT * 2; ++index) {
                File file = file(index / 2, index % 2 == 0);
                if (file.exists() && !file.delete()) erased = false;
            }
            return erased;
        }
    }

    /** A bounded tail, oldest file first, skipping a partial first record. */
    String snapshot(int maximumBytes) throws IOException {
        int remaining = Math.max(0, Math.min(maximumBytes, MAXIMUM_BYTES));
        StringBuilder snapshot = new StringBuilder(remaining);
        synchronized (fileLock) {
            String[] tails = new String[FILE_COUNT * 2];
            for (int index = 0; index < FILE_COUNT * 2 && remaining > 0; ++index) {
                File input = file(index / 2, index % 2 == 0);
                validate(input);
                if (!input.exists()) continue;
                try (RandomAccessFile stream = new RandomAccessFile(input, "r")) {
                    long offset = Math.max(0, stream.length() - remaining);
                    stream.seek(offset);
                    if (offset > 0) stream.readLine();
                    int size = (int) (stream.length() - stream.getFilePointer());
                    byte[] data = new byte[size];
                    stream.readFully(data);
                    remaining -= size;
                    tails[index] = new String(data, StandardCharsets.US_ASCII);
                }
            }
            for (int index = FILE_COUNT * 2 - 1; index >= 0; --index) {
                if (tails[index] != null) snapshot.append(tails[index]);
            }
        }
        return snapshot.toString();
    }
}
