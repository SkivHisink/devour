package app.devour.client;

/** Stable, bounded renewal results. Values contain no candidate or credential data. */
final class DevourProfileRenewalReason {
    static final int ACCEPTED = 0;
    static final int NO_HANDOFF = 1;
    static final int REQUEST_MISMATCH = 2;
    static final int REQUEST_SIZE = 3;
    static final int CURRENT_VALIDITY = 4;
    static final int NO_OWNED_PLAN = 5;
    static final int SESSION_EPOCH = 6;
    static final int CURRENT_INDEX = 7;
    static final int REQUEST_CANDIDATE = 8;
    static final int RENEWED_INDEX = 9;
    static final int RENEWED_CANDIDATE = 10;
    static final int RENEWED_ENTRY = 11;
    static final int CONFIG_LENGTH = 12;
    static final int CONFIG_HEADER = 13;
    static final int CONFIG_PAYLOAD = 14;
    static final int REPLACEMENT_DECODE = 15;
    static final int REPLACEMENT_VALIDITY = 16;
    static final int PROFILE_BINDING = 17;
    static final int BOOT_ID = 18;
    static final int MANIFEST_VERSION = 19;
    static final int LEASE_EPOCH = 20;
    static final int PERMITS = 21;
    static final int ALARM_UNAVAILABLE = 22;
    static final int ALARM_INSTALL = 23;
    static final int ACQUIRE = 24;
    static final int COMPLETION_EXCEPTION = 25;
    static final int RENEWAL_ALARM = 26;
    static final int WORKER_TIMEOUT = 27;
    static final int WORKER_START = 28;
    static final int ACTIVE_VALIDITY_MISSING = 29;
    static final int REPLACEMENT_NO_PLAN = 30;

    static final int PLAN_SHAPE = 40;
    static final int HANDOFF_SIZE = 41;
    static final int CANDIDATE_HASH = 42;
    static final int ENTRY_DIGEST = 43;
    static final int NETWORK = 44;
    static final int DUPLICATE_CANDIDATE = 45;
    static final int PLAN_SIZE = 46;
    static final int HANDOFF_DECODE = 47;
    static final int HANDOFF_VALIDITY = 48;
    static final int PLAN_LEASE_MISMATCH = 49;
    static final int PLAN_EXCEPTION = 50;
    static final int ENVELOPE_SIZE = 51;
    static final int ENVELOPE_MAGIC = 52;
    static final int ENVELOPE_COUNT = 53;
    static final int ENVELOPE_RESERVED = 54;
    static final int ENVELOPE_METADATA = 55;
    static final int ENVELOPE_HANDOFF_SIZE = 56;
    static final int NETWORK_CAPABILITY = 57;
    static final int ENVELOPE_TRAILING = 58;
    static final int ENVELOPE_EXCEPTION = 59;

    private DevourProfileRenewalReason() { }

    static int workerFailure(int reason) {
        return reason == NO_HANDOFF || (reason >= PLAN_SHAPE && reason <= ENVELOPE_EXCEPTION)
                ? reason : NO_HANDOFF;
    }
}
