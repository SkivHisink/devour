package android.os;
public final class Process {
    private Process() { }
    public static int myUid() { return 1000; }
    public static int myPid() { return 123; }
    public static void killProcess(int pid) { }
}
