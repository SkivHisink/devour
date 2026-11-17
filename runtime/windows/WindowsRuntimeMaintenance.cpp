#include "runtime/windows/WindowsRuntimeMaintenance.h"
#include <stdexcept>
#include <limits>
namespace devour::runtime {
WindowsRuntimeMaintenance::WindowsRuntimeMaintenance(MaintenanceHooks hooks,qint64 bound)
    :hooks_(std::move(hooks)),boundMs_(bound)
{
    if(!hooks_.freeze || !hooks_.outstanding || !hooks_.flush || bound<1 || bound>30000)
        throw std::invalid_argument("invalid_runtime_drain_policy");
}
void WindowsRuntimeMaintenance::beginDrain(qint64 now)
{
    if(frozen()) return; // Duplicate triggers cannot extend the deadline.
    phase_=DrainPhase::Draining;
    lastNow_=now;
    deadline_=now>std::numeric_limits<qint64>::max()-boundMs_?
        std::numeric_limits<qint64>::max():now+boundMs_;
    try { hooks_.freeze();freezeSucceeded_=true; }
    catch(...) { phase_=DrainPhase::FlushFailed;return; }
    pump(now);
}
void WindowsRuntimeMaintenance::pump(qint64 now)
{
    if(!frozen() || !freezeSucceeded_ || phase_==DrainPhase::Flushed || pumping_) return;
    if(now<0 || now<lastNow_) {timedOut_=true;phase_=DrainPhase::TimedOut;return;}
    lastNow_=now;
    pumping_=true;
    struct Reset { bool& value;~Reset(){value=false;} } reset{pumping_};
    try {
        if(hooks_.outstanding()!=0U) {
            if(now>=deadline_) {timedOut_=true;phase_=DrainPhase::TimedOut;}
            return;
        }
        // One bounded attempt per pump. A Stop nested inside flush makes its
        // result stale, and requires a fresh exact checkpoint on a later pump.
        const auto epoch=dirtyEpoch_;
        const bool flushed=hooks_.flush();
        if(epoch!=dirtyEpoch_) {phase_=DrainPhase::Draining;return;}
        phase_=flushed?DrainPhase::Flushed:DrainPhase::FlushFailed;
    } catch(...) { phase_=DrainPhase::FlushFailed; }
}
void WindowsRuntimeMaintenance::dirty()
{
    if(!frozen()) return;
    if(dirtyEpoch_==std::numeric_limits<std::uint64_t>::max()) {
        phase_=DrainPhase::FlushFailed;freezeSucceeded_=false;return;
    }
    ++dirtyEpoch_;
    if(phase_!=DrainPhase::TimedOut) phase_=DrainPhase::Draining;
}
}
