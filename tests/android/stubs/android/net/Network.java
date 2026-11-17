package android.net;

import java.io.FileDescriptor;
import java.util.List;

/** Minimal compile/runtime stub for host-only Java contract tests. */
public class Network implements android.os.Parcelable {
    public static final android.os.Parcelable.Creator<Network> CREATOR = parcel -> { parcel.readInt(); return new Network(); };
    private final List<String> events;

    public Network() {
        this(null);
    }

    public Network(List<String> events) {
        this.events = events;
    }

    @Override public void writeToParcel(android.os.Parcel parcel, int flags) { parcel.writeInt(1); }

    public void bindSocket(FileDescriptor socket) {
        if (socket == null) {
            throw new IllegalArgumentException("socket");
        }
        if (events != null) {
            events.add("bind");
        }
    }
}
