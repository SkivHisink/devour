package android.os;
public class Binder implements IBinder {
    public static int callerUid = 1000;
    public static int getCallingUid() { return callerUid; }
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException { return false; }
    @Override public boolean transact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
        data.setDataPosition(0);
        boolean result = onTransact(code, data, reply, flags);
        reply.setDataPosition(0);
        return result;
    }
    @Override public boolean isBinderAlive() { return true; }
}
