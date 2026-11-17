package app.devour.client;

/** Host-only numeric observer for the isolated protected-clock contracts. */
final class DevourVpnDiagnostics {
    private DevourVpnDiagnostics() { }
    static int lastReason;
    static void validity(int code, int reason, int mode) { lastReason = reason; }
}
