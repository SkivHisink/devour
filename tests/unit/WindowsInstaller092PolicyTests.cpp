#include "packaging/windows/InstallerCleanupPolicy.h"
#include <cstdlib>

namespace {
void check(bool condition) { if (!condition) std::abort(); }
}
int main() {
    using namespace devour::installer;
    static_assert(provisionerWaitBudgetMs >= 600000);
    check(requiresRollbackInfrastructure(false, false));
    check(requiresRollbackInfrastructure(false, true));
    check(requiresRollbackInfrastructure(true, false));
    check(!requiresRollbackInfrastructure(true, true));
    check(nativeWaitDisposition(999, 1000, false, true, 1) == NativeWaitDisposition::Wait);
    check(nativeWaitDisposition(1000, 1000, false, true, 1) == NativeWaitDisposition::RetainedPending);
    check(nativeWaitDisposition(1001, 1000, true, true, 0) == NativeWaitDisposition::Terminal);
    check(nativeWaitDisposition(1001, 1000, true, false, 0) == NativeWaitDisposition::RetainedPending);
    check(nativeWaitDisposition(999, 1000, true, true, 1) == NativeWaitDisposition::Wait);
    check(nativeWaitDisposition(1000, 1000, true, true, 1) == NativeWaitDisposition::RetainedPending);
    check(uninstallFailureCanRollback(false, false));
    check(!uninstallFailureCanRollback(true, false));
    check(!uninstallFailureCanRollback(false, true));
    check(!uninstallFailureCanRollback(true, true));
}
