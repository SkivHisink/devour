#pragma once

namespace devour::app {

// Windows only. Resolve and pin private diagnostic storage before installing
// process-wide fatal-error handlers; capture never calls Qt or formats text.
// Qt messages still reach the previous handler before a qFatal is captured.
void installCrashCapture() noexcept;

} // namespace devour::app
