// Host-portable checks of the sudo/pkexec decision. The privilege switch
// itself needs root and runs only in the Linux lab (plain and sudo rows).
#include "client/linux/InvokingUser.h"

#include <cstdlib>
#include <iostream>

namespace {

using devour::client::linux_desktop::decideInvokingUser;
using Kind = devour::client::linux_desktop::InvokingUserDecision::Kind;

int failures = 0;

void check(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "FAIL " << message << '\n';
        ++failures;
    }
}

} // namespace

int main()
{
    // An ordinary user is never switched, whatever the environment says.
    check(decideInvokingUser(1000U, "1001", "1001", nullptr).kind == Kind::Stay, "non-root process was switched");
    check(decideInvokingUser(1000U, nullptr, nullptr, "1001").kind == Kind::Stay, "non-root pkexec env was switched");

    // Root without sudo/pkexec (a real root login or a service) keeps root.
    check(decideInvokingUser(0U, nullptr, nullptr, nullptr).kind == Kind::Stay, "plain root was switched");
    check(decideInvokingUser(0U, "", "", "").kind == Kind::Stay, "empty variables switched root");

    // sudo from user 1000.
    const auto sudo = decideInvokingUser(0U, "1000", "1000", nullptr);
    check(sudo.kind == Kind::Adopt && sudo.uid == 1000U && sudo.hasGid && sudo.gid == 1000U, "sudo user not adopted");

    // sudo with a missing or broken SUDO_GID still adopts; the passwd gid is used.
    const auto noGid = decideInvokingUser(0U, "1000", "x", nullptr);
    check(noGid.kind == Kind::Adopt && !noGid.hasGid, "broken SUDO_GID was trusted");

    // pkexec from user 1000; its gid always comes from passwd.
    const auto pkexec = decideInvokingUser(0U, nullptr, nullptr, "1000");
    check(pkexec.kind == Kind::Adopt && pkexec.uid == 1000U && !pkexec.hasGid, "pkexec user not adopted");

    // sudo inside a pkexec shell: the innermost elevation (sudo) wins.
    check(decideInvokingUser(0U, "1002", "1002", "1000").uid == 1002U, "sudo did not win over pkexec");

    // root running sudo stays root.
    check(decideInvokingUser(0U, "0", "0", nullptr).kind == Kind::Stay, "sudo by root switched");

    // Garbage never silently falls back to the root profile.
    for (const char* bad : {"abc", "-1", "1000x", " 1000", "4294967295", "99999999999"}) {
        check(decideInvokingUser(0U, bad, "1000", nullptr).kind == Kind::Refuse, "malformed SUDO_UID accepted");
        check(decideInvokingUser(0U, nullptr, nullptr, bad).kind == Kind::Refuse, "malformed PKEXEC_UID accepted");
    }

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "PASS invoking-user decision (sudo, pkexec, plain root, malformed ids)\n";
    return EXIT_SUCCESS;
}
