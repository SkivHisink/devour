package android.os;

import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;

/** Minimal ownership-aware descriptor stub for host-only contract tests. */
public final class ParcelFileDescriptor implements Closeable {
    private static ParcelFileDescriptor lastDuplicate;
    private static ParcelFileDescriptor lastAdopted;
    private static ParcelFileDescriptor lastConstructed;

    private final int sourceFileDescriptor;
    private final FileDescriptor fileDescriptor = new FileDescriptor();
    private boolean closed;
    private boolean detached;

    public ParcelFileDescriptor(int sourceFileDescriptor) {
        this.sourceFileDescriptor = sourceFileDescriptor;
        lastConstructed = this;
    }

    public static ParcelFileDescriptor fromFd(int sourceFileDescriptor)
            throws IOException {
        if (sourceFileDescriptor < 0) {
            throw new IOException("invalid descriptor");
        }
        lastDuplicate = new ParcelFileDescriptor(sourceFileDescriptor);
        return lastDuplicate;
    }

    public static ParcelFileDescriptor adoptFd(int ownedFileDescriptor) {
        if (ownedFileDescriptor < 0) {
            throw new IllegalArgumentException("invalid descriptor");
        }
        lastAdopted = new ParcelFileDescriptor(ownedFileDescriptor);
        return lastAdopted;
    }

    public static void resetContractState() {
        lastDuplicate = null;
        lastAdopted = null;
        lastConstructed = null;
    }

    public static ParcelFileDescriptor lastDuplicate() {
        return lastDuplicate;
    }

    public static ParcelFileDescriptor lastAdopted() {
        return lastAdopted;
    }

    public static ParcelFileDescriptor lastConstructed() {
        return lastConstructed;
    }

    public FileDescriptor getFileDescriptor() {
        if (closed || detached) {
            throw new IllegalStateException("descriptor is not owned");
        }
        return fileDescriptor;
    }

    public int getFd() {
        if (closed || detached) {
            throw new IllegalStateException("descriptor is not owned");
        }
        return sourceFileDescriptor;
    }

    public int detachFd() {
        if (closed || detached) {
            throw new IllegalStateException("descriptor is not owned");
        }
        detached = true;
        return sourceFileDescriptor;
    }

    public int sourceFileDescriptor() {
        return sourceFileDescriptor;
    }

    public boolean isClosed() {
        return closed;
    }

    public boolean isDetached() {
        return detached;
    }

    @Override
    public void close() throws IOException {
        closed = true;
    }
}
