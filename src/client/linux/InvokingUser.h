#pragma once

// A Linux desktop client started through sudo or pkexec must behave exactly
// like the same command run by the invoking user. Root has another HOME, XDG
// runtime directory and session bus, so without this `sudo devour ...` would
// open an empty root profile: no access key, no keyring, and root-owned files
// left behind. The client never needs root itself (privileged work belongs to
// the system agent), so it returns to the invoking user before anything else
// runs. Only client entry points call this; the system agent never does.

#include <charconv>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace devour::client::linux_desktop {

struct InvokingUserDecision {
    enum class Kind { Stay, Adopt, Refuse };
    Kind kind{Kind::Stay};
    std::uint32_t uid{};
    bool hasGid{};
    std::uint32_t gid{};
    const char* reason{""};
};

[[nodiscard]] inline bool parseInvokingId(const char* text, std::uint32_t& value) noexcept
{
    if (text == nullptr || *text == '\0') {
        return false;
    }
    const std::string_view view(text);
    if (view.size() > 10U) {
        return false;
    }
    std::uint32_t parsed{};
    const auto [end, error] = std::from_chars(view.data(), view.data() + view.size(), parsed);
    // (uid_t)-1 means "unchanged" to setresuid, so it is never a real user.
    if (error != std::errc{} || end != view.data() + view.size() || parsed == UINT32_MAX) {
        return false;
    }
    value = parsed;
    return true;
}

// Pure decision, testable on every host. sudo sets SUDO_UID/SUDO_GID (also for
// `sudo -i` and `sudo -s` shells); pkexec sets PKEXEC_UID. Root that was not
// reached through either stays root with its own profile.
[[nodiscard]] inline InvokingUserDecision decideInvokingUser(
    std::uint32_t effectiveUid, const char* sudoUid, const char* sudoGid, const char* pkexecUid) noexcept
{
    InvokingUserDecision decision;
    if (effectiveUid != 0U) {
        return decision;
    }
    const bool viaSudo = sudoUid != nullptr && *sudoUid != '\0';
    const char* source = viaSudo ? sudoUid : pkexecUid;
    if (source == nullptr || *source == '\0') {
        return decision;
    }
    std::uint32_t uid{};
    if (!parseInvokingId(source, uid)) {
        decision.kind = InvokingUserDecision::Kind::Refuse;
        decision.reason = "invalid_invoking_user";
        return decision;
    }
    if (uid == 0U) {
        return decision;
    }
    decision.kind = InvokingUserDecision::Kind::Adopt;
    decision.uid = uid;
    std::uint32_t gid{};
    if (viaSudo && parseInvokingId(sudoGid, gid)) {
        decision.hasGid = true;
        decision.gid = gid;
    }
    return decision;
}

} // namespace devour::client::linux_desktop

#if defined(__linux__) && !defined(__ANDROID__)

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <grp.h>
#include <pwd.h>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace devour::client::linux_desktop {
namespace invoking_user_detail {

[[nodiscard]] inline bool ownedBy(const std::string& path, uid_t uid, bool socket) noexcept
{
    struct stat status {};
    if (::lstat(path.c_str(), &status) != 0 || status.st_uid != uid) {
        return false;
    }
    return socket ? S_ISSOCK(status.st_mode) : (S_ISDIR(status.st_mode) && (status.st_mode & 077) == 0);
}

// sudo resets the environment, so the invoking user's own session values
// (its session bus, display) are gone. They are still in the environment of
// the nearest ancestor process that runs as that user, normally the shell
// that ran sudo. Read as that user after the switch (same uid, no privilege).
[[nodiscard]] inline std::string ancestorValue(uid_t uid, std::string_view name)
{
    pid_t pid = ::getppid();
    for (int depth = 0; depth < 8 && pid > 1; ++depth) {
        const std::string base = "/proc/" + std::to_string(pid);
        std::FILE* status = std::fopen((base + "/status").c_str(), "re");
        if (status == nullptr) {
            return {};
        }
        long parent = 0;
        long realUid = -1;
        long effectiveUid = -1;
        char line[256];
        while (std::fgets(line, sizeof line, status) != nullptr) {
            const std::string_view text(line);
            if (text.substr(0, 5) == "PPid:") {
                parent = std::strtol(line + 5, nullptr, 10);
            } else if (text.substr(0, 4) == "Uid:") {
                char* next = nullptr;
                realUid = std::strtol(line + 4, &next, 10);
                effectiveUid = std::strtol(next, nullptr, 10);
            }
        }
        std::fclose(status);
        // sudo itself is real=user, effective=root: skip it (its environ is
        // root-only anyway) and keep walking to the user's own process.
        std::FILE* environment = realUid == static_cast<long>(uid) && effectiveUid == static_cast<long>(uid)
            ? std::fopen((base + "/environ").c_str(), "re")
            : nullptr;
        if (environment != nullptr) {
            std::string entry;
            std::string found;
            for (int character = 0; (character = std::fgetc(environment)) != EOF;) {
                if (character != '\0') {
                    if (entry.size() < 8192U) entry.push_back(static_cast<char>(character));
                    continue;
                }
                if (entry.size() > name.size() && entry.compare(0, name.size(), name) == 0 &&
                    entry[name.size()] == '=') {
                    found = entry.substr(name.size() + 1U);
                }
                entry.clear();
            }
            std::fclose(environment);
            return found;
        }
        pid = static_cast<pid_t>(parent);
    }
    return {};
}

[[nodiscard]] inline bool under(const char* value, const std::string& home) noexcept
{
    if (value == nullptr) {
        return false;
    }
    const std::string_view path(value);
    return path == home ||
        (path.size() > home.size() && path.substr(0, home.size()) == home && path[home.size()] == '/');
}

} // namespace invoking_user_detail

// Returns false only when the process had to become the invoking user and
// could not; the caller then exits without touching any state. Call it first
// in main(), before any Qt object, thread or file exists.
[[nodiscard]] inline bool adoptInvokingUser(const char* program) noexcept
{
    namespace detail = invoking_user_detail;
    const auto decision = decideInvokingUser(static_cast<std::uint32_t>(::geteuid()),
        std::getenv("SUDO_UID"), std::getenv("SUDO_GID"), std::getenv("PKEXEC_UID"));
    const auto refuse = [program](const char* reason) {
        std::fprintf(stderr, "%s: %s\n", program, reason);
        return false;
    };
    if (decision.kind == InvokingUserDecision::Kind::Stay) {
        return true;
    }
    if (decision.kind == InvokingUserDecision::Kind::Refuse) {
        return refuse(decision.reason);
    }

    const long hint = ::sysconf(_SC_GETPW_R_SIZE_MAX);
    std::vector<char> buffer(hint > 0 ? static_cast<std::size_t>(hint) : 16384U);
    passwd entry {};
    passwd* found = nullptr;
    int lookup = 0;
    while ((lookup = ::getpwuid_r(static_cast<uid_t>(decision.uid), &entry, buffer.data(), buffer.size(), &found)) ==
            ERANGE &&
        buffer.size() < (1U << 20U)) {
        buffer.resize(buffer.size() * 2U);
    }
    if (lookup != 0 || found == nullptr || entry.pw_name == nullptr || entry.pw_dir == nullptr ||
        *entry.pw_dir != '/') {
        return refuse("invoking_user_unknown");
    }
    const auto uid = static_cast<uid_t>(decision.uid);
    const auto gid = decision.hasGid ? static_cast<gid_t>(decision.gid) : entry.pw_gid;
    const std::string name(entry.pw_name);
    const std::string home(entry.pw_dir);

    // Groups first (needs root), then gid, then uid; all three ids of each.
    if (::initgroups(name.c_str(), gid) != 0 || ::setresgid(gid, gid, gid) != 0 ||
        ::setresuid(uid, uid, uid) != 0) {
        return refuse("invoking_user_switch_failed");
    }
    uid_t realUid{}, effectiveUid{}, savedUid{};
    gid_t realGid{}, effectiveGid{}, savedGid{};
    if (::getresuid(&realUid, &effectiveUid, &savedUid) != 0 || realUid != uid || effectiveUid != uid ||
        savedUid != uid || ::getresgid(&realGid, &effectiveGid, &savedGid) != 0 || realGid != gid ||
        effectiveGid != gid || savedGid != gid) {
        return refuse("invoking_user_switch_unverified");
    }
    if (::setresuid(0, 0, 0) == 0) {
        // Root must be unrecoverable after the switch; never continue as root.
        std::fputs("invoking_user_switch_reversible\n", stderr);
        std::_Exit(70);
    }
    // A credential change marks the process non-dumpable, which leaves its
    // /proc/self entries owned by root. Nothing privileged was read before the
    // switch, so restore ordinary user-process semantics.
    (void)::prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);

    ::setenv("HOME", home.c_str(), 1);
    ::setenv("USER", name.c_str(), 1);
    ::setenv("LOGNAME", name.c_str(), 1);
    const std::string runtime = "/run/user/" + std::to_string(uid);
    if (detail::ownedBy(runtime, uid, false)) {
        ::setenv("XDG_RUNTIME_DIR", runtime.c_str(), 1);
    } else {
        ::unsetenv("XDG_RUNTIME_DIR");
    }
    // The user's own session values win (sudo -E kept them, or the shell that
    // ran sudo still has them); root's session bus is never kept.
    for (const char* variable : {"DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"}) {
        const char* current = std::getenv(variable);
        const bool rootBus = current != nullptr && std::string_view(variable) == "DBUS_SESSION_BUS_ADDRESS" &&
            std::string_view(current).find("/run/user/0/") != std::string_view::npos;
        if (current != nullptr && *current != '\0' && !rootBus) {
            continue;
        }
        try {
            const std::string inherited = detail::ancestorValue(uid, variable);
            if (!inherited.empty()) {
                ::setenv(variable, inherited.c_str(), 1);
            } else if (rootBus) {
                ::unsetenv(variable);
            }
        } catch (...) {
            if (rootBus) ::unsetenv(variable);
        }
    }
    const std::string bus = runtime + "/bus";
    if (std::getenv("DBUS_SESSION_BUS_ADDRESS") == nullptr && detail::ownedBy(bus, uid, true)) {
        const std::string address = "unix:path=" + bus;
        ::setenv("DBUS_SESSION_BUS_ADDRESS", address.c_str(), 1);
    }
    for (const char* variable : {"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"}) {
        if (std::getenv(variable) != nullptr && !detail::under(std::getenv(variable), home)) {
            ::unsetenv(variable);
        }
    }
    // sudo keeps root's XAUTHORITY on some distributions; the user cannot read
    // it, and without it X11 falls back to the user's own ~/.Xauthority.
    if (const char* authority = std::getenv("XAUTHORITY"); authority != nullptr && ::access(authority, R_OK) != 0) {
        ::unsetenv("XAUTHORITY");
    }
    return true;
}

} // namespace devour::client::linux_desktop

#endif
