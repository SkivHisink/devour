pragma Singleton

import QtQuick

// Turns the lifecycle's diagnostic codes into sentences a person can act on.
// The codes themselves stay machine-shaped on purpose - they go into logs and
// bug reports - so the translation lives in exactly one place instead of being
// re-invented by every screen that has to show a failure.
QtObject {
    function metadataMessage(code) {
        switch (code) {
        case "":
        case "none": return ""
        case "transport_failure":
        case "api_failure":
        case "unavailable": return qsTr("Service information could not be loaded. Check the connection and retry.")
        case "unauthorized":
        case "authentication_required": return qsTr("The session needs to be refreshed before service information can be loaded.")
        case "stale":
        case "expired": return qsTr("Service information has expired. Retry to get a current update.")
        case "invalid_signature":
        case "verification_failed":
        case "invalid_response":
        case "trust_failure":
        case "rollback": return qsTr("Service information could not be verified. It was not used. Retry or report the problem.")
        case "cache_failure":
        case "storage_failure": return qsTr("Service information could not be saved on this device. Retry or report the problem.")
        default: return qsTr("Service information is unavailable. Retry or report the problem.")
        }
    }

    function serviceStateMessage(state) {
        switch (state) {
        case "UP": return qsTr("Available")
        case "DEGRADED": return qsTr("Limited")
        case "DOWN": return qsTr("Unavailable")
        default: return qsTr("Unknown")
        }
    }

    function serviceRoleMessage(role) {
        return role === "entry" ? qsTr("Entries") : role === "exit" ? qsTr("Exits") : qsTr("Service")
    }

    function serviceProtocolMessage(protocol) {
        switch (protocol) {
        case "wireguard": return "WireGuard"
        case "amneziawg": return "AmneziaWG"
        case "openvpn": return "OpenVPN"
        case "hysteria2": return "Hysteria2"
        case "xray": return "Xray"
        case "vless": return "VLESS"
        case "vmess": return "VMess"
        case "trojan": return "Trojan"
        case "shadowsocks": return qsTr("Shadowsocks")
        case "vless_tls": return qsTr("VLESS + TLS")
        default: return qsTr("Connection")
        }
    }

    // What went wrong, in the user's terms. Anything unmapped falls through to
    // a truthful "we do not know", never to silence: a screen that shows
    // nothing after a failed action reads as if the action succeeded.
    // `recoverable` says an enrolment is on file that this device could still
    // finish, which is the only evidence available on this side that the key
    // itself was fine. Optional: callers that do not know pass nothing and get
    // the cautious wording.
    function enrollmentMessage(code, recoverable) {
        switch (code) {
        case "none":
            return ""
        case "invalid_input":
            return qsTr("That key is not in the right shape. Check it for a "
                        + "mistyped character.")
        case "api_failure":
            // Two different failures reach this one code, and telling them
            // apart matters: a key the service refused is the user's problem to
            // solve, while a key it accepted and then failed to act on is ours.
            // Reporting the second as the first sends the user off to re-check
            // a key that was never at fault - and invites them to burn another
            // device slot proving it.
            return recoverable
                ? qsTr("The server could not set up your connection. Try again later.")
                : qsTr("The server could not complete activation. Try again later.")
        case "provisioning_failed":
            return qsTr("The server could not set up your connection. Try again later.")
        case "request_timeout":
            return qsTr("The server did not answer in time. Try again.")
        case "server_unavailable":
            return qsTr("The server is temporarily unavailable. Retrying automatically; you can also try again.")
        case "transport_failure":
            return qsTr("Could not reach the server. Check your internet connection.")
        case "cancelled":
            return qsTr("Activation cancelled. You can try again.")
        case "activation_reset_failed":
            return qsTr("Could not start entering another key. Try again.")
        case "access_key_bound":
            return qsTr("This key is already bound to a device. Use another key.")
        case "unauthorized":
            return qsTr("The key was not accepted: it may be revoked, replaced or mistyped. Get the current key from your VPN provider.")
        case "revoked":
            return qsTr("Access for this device was revoked. Get a new key from your VPN provider.")
        case "rate_limited":
            return qsTr("Too many attempts. Try again later.")
        case "device_limit_reached":
            return qsTr("The plan's device limit has been reached. Remove an old device or use another key.")
        case "client_upgrade_required":
            return qsTr("Update Devour to continue activation.")
        case "clock_skew":
            return qsTr("The computer's date and time differ from the server. Check the clock and try again.")
        case "pending_deactivation":
            return qsTr("Sign-out is unfinished. Finish it or keep this key on the device.")
        case "request_in_progress":
            return qsTr("Your request is still being processed. Wait a moment.")
        case "enrollment_expired":
            return qsTr("Activation timed out. Enter your access key again.")
        case "conflict":
            return qsTr("The server could not apply this change. Try again.")
        case "replay_rejected":
            return qsTr("The server refused a repeated request. Try again.")
        case "invalid_dpop_proof":
            return qsTr("The server could not verify this device. Update the app and try again.")
        case "subscription_inactive":
            return qsTr("The subscription is inactive. Contact your VPN provider.")
        case "plan_quota_exhausted":
            return qsTr("The plan's traffic allowance is used up. Contact your VPN provider.")
        case "no_routes":
            return qsTr("The provider has no available connections for this device. Contact your VPN provider.")
        case "invalid_request":
            return qsTr("The server refused the activation request. Update the app and try again.")
        case "capability_unavailable":
            return qsTr("The service does not support this action.")
        case "invalid_response":
        case "invalid_api_response":
            return qsTr("The service answered in a way this version does not "
                        + "understand. Try again after updating.")
        case "identity_failure":
        case "request_identity_failure":
        case "proof_failure":
            return qsTr("The app could not prepare activation data. Enter your access key again.")
        case "credential_store_failure":
        case "pending_enrollment_store_failure":
        case "control_operation_journal_failure":
            return qsTr("This device could not store its credentials. Check "
                        + "that the disk is writable and not full.")
        case "account_index_write_failed":
        case "account_index_reset_failed":
            return qsTr("The app could not save its accounts. Check that the disk is writable and not full, then try again.")
        case "account_index_read_failed":
        case "account_index_invalid":
        case "client_storage_unavailable":
            return qsTr("The app could not open its saved accounts. Check access to the app's data and restart the app.")
        case "local_activation_unreadable":
            return qsTr("The saved activation is unavailable. Enter your access key again.")
        case "local_activation_unusable":
            return qsTr("The saved activation no longer matches this device. Enter your access key again.")
        case "already_activated":
            return qsTr("This device is already activated. To use another key, choose Activate again.")
        case "pending_enrollment_expired":
            return qsTr("The unfinished activation ran out of time and has "
                        + "been cleared. Enter your access key again.")
        case "pending_control_operation_expired":
            return qsTr("The previous attempt did not finish. Try the action again.")
        case "control_operation_conflict":
            return qsTr("Another operation on this device is still finishing. "
                        + "Wait a moment and try again.")
        case "profile_failure":
            return qsTr("The service issued a profile this app rejected. "
                        + "Nothing was activated.")
        case "session_unavailable":
            return qsTr("The session expired before activation finished. "
                        + "Start again.")
        case "no_pending_enrollment":
        case "no_pending_control_operation":
            return ""
        case "service_unavailable":
            return qsTr("Cannot reach the VPN service. Retrying shortly.")
        case "service_identity_rejected":
            return qsTr("The app could not verify the VPN service endpoint. Run the installer to repair Devour.")
        case "service_incompatible":
            return qsTr("The app and VPN service do not match. Run the installer to repair the app.")
        case "tls_intercepted":
            return qsTr("Antivirus software or a proxy is intercepting the secure connection. Add Devour to its exceptions.")
        case "profile_not_found":
            return qsTr("The provider has not prepared a connection for this device yet. Try again later.")
        case "exit_unavailable":
            return qsTr("The selected location is unavailable. Choose another location or try again later.")
        case "profile_mismatch":
            return qsTr("The connection settings have changed. Refresh them and try again.")
        case "invalid_device_key":
            return qsTr("The provider could not confirm this device. Activate it again with your access key.")
        case "stale_operation":
            return qsTr("The service is restoring the previous request. Please try again later.")
        case "initialization_failure":
            return qsTr("The client could not start. Restart the app; if this "
                        + "repeats, reinstall the app.")
        case "invalid_snapshot":
            return qsTr("The client reached an inconsistent state and stopped "
                        + "rather than guess. Restart the app.")
        case "invalid_access_key":
            return qsTr("That key is incomplete or mistyped.")
        case "deactivation_failed":
            return qsTr("This device could not be signed out of its key - "
                        + "the service did not answer. Nothing changed; check "
                        + "the connection and try again.")
        case "profile_refresh_required":
            return qsTr("After a restart this computer needs a fresh profile "
                        + "from the service. The app is getting it and keeps "
                        + "retrying on its own.")
        case "agent_rejected":
            return qsTr("The VPN service could not use the saved connection. The "
                        + "app will fetch a new one; if this repeats, restart "
                        + "the computer.")
        case "agent_unavailable":
            return qsTr("Cannot reach the VPN service. Retrying shortly.")
        case "agent_protocol_mismatch":
            return qsTr("The app needs to be updated. Reinstall the app.")
        case "unsupported_protocol":
            return qsTr("This connection type is unavailable. Update the app and try again.")
        case "invalid_manifest":
            return qsTr("The service issued a profile this app rejected. "
                        + "Nothing was activated.")
        default:
            return qsTr("Activation could not be completed. Try again.")
        }
    }

    // True when retrying the same key could plausibly work. A revoked or
    // exhausted key is not retryable, but this side cannot tell those apart
    // from a network failure, so it errs towards offering the retry.
    function enrollmentRetryable(code) {
        switch (code) {
        case "invalid_input":
        case "invalid_access_key":
        case "access_key_bound":
        case "initialization_failure":
        case "invalid_snapshot":
            return false
        default:
            return true
        }
    }
}
