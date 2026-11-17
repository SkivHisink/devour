#pragma once
#include "app/WindowsUsersController.h"
namespace devour::app {
#ifdef _WIN32
[[nodiscard]] std::shared_ptr<IWindowsUsersRuntime> makeWindowsUsersRuntime();
#endif
}
