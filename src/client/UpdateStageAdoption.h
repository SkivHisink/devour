#pragma once
#include <utility>
namespace devour::client {
// The native stage and fake-handle lifecycle tests share this transfer rule.
// Failure/exception closes the local candidate; target changes only after
// validation. This function performs no filesystem or Installer operation.
template<class Handle, class Path, class Validate, class Close>
bool adoptUpdateStageHandle(Handle &target, Path &targetPath, const Path &path,
    Handle candidate, Handle invalid, Validate validate, Close close)
{
    struct Held {
        Handle value, invalid; Close &close;
        ~Held(){if(value!=invalid)close(value);}
    } held{candidate,invalid,close};
    if(target!=invalid || candidate==invalid || !validate(candidate))return false;
    targetPath=path;
    target=candidate;held.value=invalid;
    return true;
}
} // namespace devour::client
