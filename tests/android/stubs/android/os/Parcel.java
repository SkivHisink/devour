package android.os;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Byte-based host model to exercise actual bounded Binder serialization. */
public final class Parcel {
    public static java.util.function.Consumer<byte[]> onWriteByteArrayForContract;
    public static java.util.function.Consumer<byte[]> onReadByteArrayForContract;
    public static byte[] lastCreatedByteArrayForContract;
    private byte[] bytes = new byte[1024 * 1024];
    private int position;
    private int size;
    private Parcel() { }
    public static Parcel obtain() { return new Parcel(); }
    public int dataAvail() { return size - position; }
    public int dataSize() { return size; }
    public void setDataPosition(int value) { position = value; }
    public void recycle() { Arrays.fill(bytes, (byte) 0); }
    public void writeInt(int value) {
        ByteBuffer.wrap(bytes, position, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(value);
        position += 4; size = Math.max(size, position);
    }
    public int readInt() {
        if (dataAvail() < 4) throw new IllegalArgumentException("parcel EOF");
        int value = ByteBuffer.wrap(bytes, position, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        position += 4; return value;
    }
    public void writeLong(long value) {
        writeInt((int) value);
        writeInt((int) (value >>> 32));
    }
    public long readLong() {
        return Integer.toUnsignedLong(readInt()) | ((long) readInt() << 32);
    }
    public void writeByteArray(byte[] value) {
        if (onWriteByteArrayForContract != null) onWriteByteArrayForContract.accept(value);
        writeInt(value.length);
        System.arraycopy(value, 0, bytes, position, value.length);
        position += value.length; size = Math.max(size, position);
    }
    public void readByteArray(byte[] value) {
        if (readInt() != value.length || dataAvail() < value.length) throw new IllegalArgumentException("parcel bytes");
        System.arraycopy(bytes, position, value, 0, value.length); position += value.length;
        if (onReadByteArrayForContract != null) onReadByteArrayForContract.accept(value);
    }
    public byte[] createByteArray() {
        int length = readInt();
        if (length < 0 || length > dataAvail()) throw new IllegalArgumentException("parcel length");
        byte[] value = Arrays.copyOfRange(bytes, position, position + length); position += length;
        lastCreatedByteArrayForContract = value;
        return value;
    }
    public void writeString(String value) { writeByteArray(value.getBytes(StandardCharsets.UTF_8)); }
    public String readString() { return new String(createByteArray(), StandardCharsets.UTF_8); }
    public void writeInterfaceToken(String value) { writeString(value); }
    public void enforceInterface(String value) { if (!value.equals(readString())) throw new SecurityException(); }
    public void writeNoException() { writeInt(0); }
    public void readException() { if (readInt() != 0) throw new IllegalStateException(); }
}
