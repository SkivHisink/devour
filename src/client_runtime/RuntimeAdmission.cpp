#include "client_runtime/RuntimeAdmission.h"

#include <limits>
#include <mutex>
#include <utility>

namespace devour::client_runtime {

struct RuntimeAdmissionState {
    std::recursive_mutex mutex;
    std::unique_ptr<RuntimeOwnerLease> lease;
    std::uint64_t epoch{1U};
    bool active{true};
    bool closing{false};
    std::size_t mutationDepth{};

    void invalidate() noexcept
    {
        if (epoch==std::numeric_limits<std::uint64_t>::max()) active=false;
        else ++epoch;
    }
    bool held() noexcept
    {
        if (active && (!lease || !lease->held())) {
            active=false;
            invalidate();
        }
        return active;
    }
};

bool RuntimeMutationTicket::run(const std::function<void()>& mutation) const
{
    const auto state=state_.lock();
    if (!state || !mutation) return false;
    const std::lock_guard lock(state->mutex);
    if (!state->held() || state->epoch!=epoch_) return false;
    // Recursive completion/factory calls may acquire another ticket or revoke
    // this epoch. Keep the lease through the outermost admitted callback even
    // when that callback destroys its own host.
    struct Completion {
        RuntimeAdmissionState& state;
        ~Completion() {
            --state.mutationDepth;
            if (state.closing && state.mutationDepth==0U) state.lease.reset();
        }
    } completion{*state};
    ++state->mutationDepth;
    mutation();
    return state->held() && state->epoch==epoch_;
}

RuntimeAdmission::RuntimeAdmission(std::unique_ptr<RuntimeOwnerLease> lease)
    : state_(std::make_shared<RuntimeAdmissionState>())
{
    state_->lease=std::move(lease);
}

RuntimeAdmission::~RuntimeAdmission() { close(); }

RuntimeMutationTicket RuntimeAdmission::ticket() const
{
    const std::lock_guard lock(state_->mutex);
    RuntimeMutationTicket ticket;
    if (state_->held()) { ticket.state_=state_; ticket.epoch_=state_->epoch; }
    return ticket;
}

void RuntimeAdmission::revoke() noexcept
{
    const std::lock_guard lock(state_->mutex);
    state_->invalidate();
}

void RuntimeAdmission::close() noexcept
{
    const std::lock_guard lock(state_->mutex);
    state_->active=false;
    state_->closing=true;
    state_->invalidate();
    if (state_->mutationDepth==0U) state_->lease.reset();
}

RuntimeFactoryHost::RuntimeFactoryHost(std::unique_ptr<RuntimeAdmission> admission)
    : admission_(std::move(admission)) {}

RuntimeFactoryHost::~RuntimeFactoryHost()
{
    admission_->revoke();
    // Tear down workers/writers while still holding the principal lease.
    composition_.reset();
    admission_->close();
}

RuntimeHostResult RuntimeFactoryHost::create(RuntimeOwnerLeaseProvider& provider, const Factory& factory)
{
    if (!factory) return {};
    auto acquired=provider.acquire();
    if (acquired.status!=RuntimeOwnerStatus::Acquired) return {acquired.status,{}};
    if (!acquired.lease || !acquired.lease->held()) return {};
    auto host=std::unique_ptr<RuntimeFactoryHost>(new RuntimeFactoryHost(
        std::unique_ptr<RuntimeAdmission>(new RuntimeAdmission(std::move(acquired.lease)))));
    // The entire lazy composition call is serialized with lease checks/revoke.
    // It receives a ticket for nested construction and later callbacks.
    const auto ticket=host->ticket();
    const bool admitted=ticket.run([&] { host->composition_=factory(ticket); });
    if (!admitted || !host->composition_ || !ticket.run([] {})) return {};
    return {RuntimeOwnerStatus::Acquired,std::move(host)};
}

} // namespace devour::client_runtime
