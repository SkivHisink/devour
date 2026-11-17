package app.devour.client;

import android.content.Context;
import android.provider.Settings;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Focused clock/boot/secure-marker contracts; no host network or disk access. */
public final class DevourProfileValidityContractTests {
    private static final String BOOT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private DevourProfileValidityContractTests() { }

    public static void main(String[] args) throws Exception {
        oneSecondAheadSignedAnchorIsNotRawWallRollback();
        largeSignedFloorAgesAndExpiresByElapsedTime();
        actualRawWallRollbackRemainsTerminal();
        elapsedRollbackRemainsTerminal();
        protectedHighWaterUsesEffectiveSignedTimeAcrossRestart();
        bootRawBytesMatchNativeHexHandoffAcrossProcessRestart();
        realRebootRejectsOldHandoffAndAcceptsFreshBoot();
        terminalMarkerIsNotRenewedBySameVersion();
        roundedAnchorReopensOnFirstAttemptWithoutRenewingTime();
        durableRawWallRollbackStillRejectsAcrossInstances();
        durableElapsedAndBootBindingStillRejectAcrossInstances();
        exactLegacyFloorMigratesWithoutClearingOwnership();
        legacyAheadFloorRequiresFreshSignedVersion();
        System.out.println("13/13 Java Android profile validity contract tests passed");
    }

    private static void oneSecondAheadSignedAnchorIsNotRawWallRollback() {
        DevourMobileProtocolHandoff.Validity validity = validity(BOOT);
        expect(validity.permits(999L, 5000L, BOOT, true),
                "signed anchor one second ahead of phone falsely counted as raw wall rollback");
        expect(validity.observedWall() == 1000L,
                "effective signed high-water was replaced with the raw phone wall");
    }

    private static void largeSignedFloorAgesAndExpiresByElapsedTime() {
        DevourMobileProtocolHandoff.Validity validity = validity(BOOT);
        expect(validity.permits(400L, 5000L, BOOT, true),
                "ahead signed time was not accepted as a protected effective floor");
        expect(validity.permits(400L, 104999L, BOOT, true) &&
                        validity.observedWall() == 1099L,
                "stalled raw wall prevented elapsed aging of the signed floor");
        expect(!validity.permits(400L, 105000L, BOOT, true),
                "ahead signed floor extended the signed offline deadline");
        expect(validity.rejectionReason() == 7, "offline expiry lost numeric refusal reason");
        DevourMobileProtocolHandoff.Validity continuation = validity(BOOT);
        expect(continuation.permits(400L, 204999L, BOOT, false) &&
                        !continuation.permits(400L, 205000L, BOOT, false),
                "signed continuation deadline changed when raw wall lagged");
        expect(continuation.rejectionReason() == 8, "continuation expiry lost numeric refusal reason");
    }

    private static void actualRawWallRollbackRemainsTerminal() {
        DevourMobileProtocolHandoff.Validity validity = validity(BOOT);
        expect(validity.permits(400L, 5000L, BOOT, true) &&
                        validity.permits(401L, 6000L, BOOT, true),
                "initial raw clock samples failed");
        expect(!validity.permits(400L, 7000L, BOOT, true) &&
                        !validity.permits(402L, 8000L, BOOT, true),
                "actual raw wall rollback was revived by later time");
        expect(validity.rejectionReason() == 2, "raw wall rollback lost numeric refusal reason");
    }

    private static void elapsedRollbackRemainsTerminal() {
        DevourMobileProtocolHandoff.Validity validity = validity(BOOT);
        expect(validity.permits(1000L, 6000L, BOOT, true), "elapsed rollback fixture failed");
        expect(!validity.permits(1001L, 5999L, BOOT, true),
                "elapsed rollback was accepted");
        expect(validity.rejectionReason() == 3, "elapsed rollback lost numeric refusal reason");
    }

    private static void protectedHighWaterUsesEffectiveSignedTimeAcrossRestart() {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validity(BOOT);
        expect(first.permits(400L, 5000L, BOOT, true) &&
                        DevourProfileValidityStore.acquire(context, first),
                "ahead signed-floor lease was not acquired");
        expect(first.permits(400L, 95000L, BOOT, false) &&
                        first.observedWall() == 1090L &&
                        DevourProfileValidityStore.release(context, first),
                "release did not preserve effective signed high-water");
        DevourMobileProtocolHandoff.Validity stale = validity(BOOT);
        expect(stale.permits(400L, 5000L, BOOT, true) &&
                        !DevourProfileValidityStore.acquire(context, stale),
                "restart bypassed protected effective high-water with raw wall");
        DevourMobileProtocolHandoff.Validity reopened = validity(BOOT);
        expect(reopened.permits(400L, 95000L, BOOT, true) &&
                        DevourProfileValidityStore.acquire(context, reopened),
                "same-boot restart rejected valid effective signed aging");
        expect(DevourProfileValidityStore.release(context, reopened), "reopened lease cleanup failed");
    }

    private static void bootRawBytesMatchNativeHexHandoffAcrossProcessRestart() throws Exception {
        DevourSecureRecordStore.reset();
        clearBootCache();
        Settings.Global.bootCountForContract = 100;
        Context context = new Context();
        byte[] sampled = DevourAndroidPlatformRuntime.transact(context, 7, 0L, 0L, "");
        expect(sampled[9] == 0, "real platform session-time response failed");
        String nativeHex = hex(Arrays.copyOfRange(sampled, 36, 68));
        expect(nativeHex.equals(DevourAndroidPlatformRuntime.profileValidityBootId(context)),
                "session-time raw32/native hex differs from Java VPN validity boot identity");
        clearBootCache();
        expect(nativeHex.equals(DevourAndroidPlatformRuntime.profileValidityBootId(context)),
                "process restart or same-boot package update rotated protected boot identity");
        expect(validity(nativeHex).permits(999L, 5000L, nativeHex, true),
                "same-boot native hex handoff was rejected after restart");
    }

    private static void realRebootRejectsOldHandoffAndAcceptsFreshBoot() throws Exception {
        Context context = new Context();
        Settings.Global.bootCountForContract = 100;
        String oldBoot = DevourAndroidPlatformRuntime.profileValidityBootId(context);
        Settings.Global.bootCountForContract = 101;
        clearBootCache();
        String freshBoot = DevourAndroidPlatformRuntime.profileValidityBootId(context);
        expect(oldBoot != null && freshBoot != null && !oldBoot.equals(freshBoot),
                "actual OS boot-count change reused previous protected identity");
        DevourMobileProtocolHandoff.Validity old = validity(oldBoot);
        expect(!old.permits(1000L, 5000L, freshBoot, true) && old.rejectionReason() == 5,
                "reboot replayed an old native handoff");
        expect(validity(freshBoot).permits(999L, 5000L, freshBoot, true),
                "fresh signed profile could not use the new boot binding");
    }

    private static void terminalMarkerIsNotRenewedBySameVersion() {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validity(BOOT);
        expect(first.permits(1000L, 5000L, BOOT, true) &&
                        DevourProfileValidityStore.acquire(context, first) &&
                        DevourProfileValidityStore.invalidate(context, first),
                "terminal marker fixture failed");
        DevourMobileProtocolHandoff.Validity replay = validity(BOOT);
        expect(replay.permits(1000L, 5000L, BOOT, true) &&
                        !DevourProfileValidityStore.acquire(context, replay),
                "same manifest renewed a protected terminal tuple");
    }

    private static void roundedAnchorReopensOnFirstAttemptWithoutRenewingTime() {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validityWithAnchor(BOOT, 1001L);
        expect(first.permits(400L, 95000L, BOOT, true) &&
                DevourProfileValidityStore.acquire(context, first) &&
                DevourProfileValidityStore.release(context, first), "rounded anchor setup failed");
        long oldDeadline = first.deadlineElapsedMilliseconds();
        DevourMobileProtocolHandoff.Validity reopened = validity(BOOT);
        expect(reopened.permits(400L, 95000L, BOOT, true) && reopened.observedWall() == 1090L,
                "restart rounding fixture is not one second behind the saved floor");
        expect(DevourProfileValidityStore.acquire(context, reopened) && reopened.observedWall() == 1091L,
                "first automatic same-boot acquisition rejected the protected elapsed proof");
        expect(reopened.deadlineElapsedMilliseconds() <= oldDeadline,
                "protected floor restoration extended the old signed deadline");
        expect(!reopened.permits(400L, 104000L, BOOT, true),
                "restored floor stopped aging or renewed the offline window");
    }

    private static void durableRawWallRollbackStillRejectsAcrossInstances() {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validity(BOOT);
        expect(first.permits(1001L, 6000L, BOOT, true) &&
                DevourProfileValidityStore.acquire(context, first) &&
                DevourProfileValidityStore.release(context, first), "durable raw clock setup failed");
        DevourMobileProtocolHandoff.Validity rolled = validity(BOOT);
        expect(rolled.permits(1000L, 7000L, BOOT, true) &&
                !DevourProfileValidityStore.acquire(context, rolled),
                "process restart hid a real raw wall rollback");
    }

    private static void durableElapsedAndBootBindingStillRejectAcrossInstances() {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validity(BOOT);
        expect(first.permits(1000L, 7000L, BOOT, true) &&
                DevourProfileValidityStore.acquire(context, first) &&
                DevourProfileValidityStore.release(context, first), "durable boot setup failed");
        DevourMobileProtocolHandoff.Validity olderElapsed = validity(BOOT);
        expect(olderElapsed.permits(1001L, 6000L, BOOT, true) &&
                !DevourProfileValidityStore.acquire(context, olderElapsed),
                "same-version elapsed rollback bypassed durable floor");
        String otherBoot = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        DevourMobileProtocolHandoff.Validity rebooted = validity(otherBoot);
        expect(rebooted.permits(1001L, 8000L, otherBoot, true) &&
                !DevourProfileValidityStore.acquire(context, rebooted),
                "old manifest reused a protected floor from a different OS boot");
    }

    private static void exactLegacyFloorMigratesWithoutClearingOwnership() throws Exception {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validity(BOOT);
        installLegacyRecord(context, first, 1000L, 0);
        expect(first.permits(1000L, 5000L, BOOT, true) &&
                DevourProfileValidityStore.acquire(context, first), "exact legacy floor did not migrate");
        byte[] stored = DevourSecureRecordStore.transact(context,
                "com.devour.mobile-profile-validity-v1", first.profileBinding, 81, 3,
                new byte[0], new byte[0], new byte[0]);
        expect(stored.length == 94 && stored[20] == '2' && stored[45] == 1,
                "migration lost protected v2 proof or occupied marker");
        expect(!DevourProfileValidityStore.acquire(context, validity(BOOT)),
                "migration made an occupied record reusable");
    }

    private static void legacyAheadFloorRequiresFreshSignedVersion() throws Exception {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity first = validity(BOOT);
        installLegacyRecord(context, first, 1001L, 0);
        expect(first.permits(999L, 5000L, BOOT, true) &&
                !DevourProfileValidityStore.acquire(context, first),
                "unanchored legacy floor was lowered without a signed refresh");
        byte[] payload = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality());
        putLong(payload, 240, first.manifestVersion + 1L);
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(payload);
        expect(decoded != null && decoded.validity().permits(999L, 5000L, BOOT, true) &&
                DevourProfileValidityStore.acquire(context, decoded.validity()),
                "fresh signed version could not replace a legacy floor requiring renewal");
        decoded.close();
    }

    private static void installLegacyRecord(Context context,
            DevourMobileProtocolHandoff.Validity validity, long floor, int mode) throws Exception {
        byte[] record = new byte[33];
        System.arraycopy("RBVL0001".getBytes(StandardCharsets.US_ASCII), 0, record, 0, 8);
        putLong(record, 8, validity.manifestVersion);
        putLong(record, 16, validity.epoch);
        putLong(record, 24, floor);
        record[32] = (byte) mode;
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(record);
        expect(DevourSecureRecordStore.transact(context, "com.devour.mobile-profile-validity-v1",
                validity.profileBinding, 81, 1, record, new byte[0], hash)[8] == 0,
                "legacy record fixture did not install");
    }

    private static void putLong(byte[] bytes, int offset, long value) {
        for (int index = 0; index < 8; ++index) bytes[offset + index] = (byte) (value >>> (index * 8));
    }

    private static DevourMobileProtocolHandoff.Validity validityWithAnchor(String boot, long anchor) {
        byte[] payload = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality());
        System.arraycopy(boot.getBytes(StandardCharsets.US_ASCII), 0, payload, 112, 64);
        putLong(payload, 96, anchor);
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(payload);
        expect(decoded != null, "invalid rounded anchor fixture");
        DevourMobileProtocolHandoff.Validity result = decoded.validity();
        decoded.close();
        return result;
    }

    private static DevourMobileProtocolHandoff.Validity validity(String boot) {
        byte[] payload = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality());
        byte[] encoded = boot.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(encoded, 0, payload, 112, encoded.length);
        DevourMobileProtocolHandoff handoff = DevourMobileProtocolHandoff.parseOwned(payload);
        expect(handoff != null && handoff.validity() != null, "invalid clock fixture");
        DevourMobileProtocolHandoff.Validity result = handoff.validity();
        handoff.close();
        return result;
    }

    private static void clearBootCache() throws Exception {
        Field cached = DevourProfileValidityStore.class.getDeclaredField("cachedBootIdentity");
        cached.setAccessible(true);
        cached.set(null, null);
        Field count = DevourProfileValidityStore.class.getDeclaredField("cachedBootCount");
        count.setAccessible(true);
        count.setLong(null, -1L);
    }

    private static String hex(byte[] bytes) {
        StringBuilder value = new StringBuilder(64);
        for (byte current : bytes) value.append(String.format(java.util.Locale.ROOT, "%02x", current & 255));
        return value.toString();
    }

    private static void expect(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
