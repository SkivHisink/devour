#pragma once
#include <QString>
#include <functional>

class QLocalSocket;
namespace devour::app {
// Presence only asks whether an instance is there; its window stays as it is.
enum class GuiInstanceRequest { Show, Restart, Presence };
enum class GuiInstanceHealth { Ready, Starting, Recovery, Closing };
enum class GuiInstanceHandoff { Missing, Ready, Starting, Recovery, Closing, Unresponsive };
// One fixed request and a versioned ACK, bounded to 32 bytes each. The budget
// covers connect/write/read together and is capped at three seconds. Connect
// alone is never proof that another instance handled the request.
[[nodiscard]] GuiInstanceHandoff requestGuiInstanceHealth(const QString& serverName,
    GuiInstanceRequest request=GuiInstanceRequest::Show,int budgetMilliseconds=1500);
// Wait briefly for a closing instance to release its endpoint. On Windows,
// a process exiting between pipe open and ACK can first look unresponsive.
[[nodiscard]] GuiInstanceHandoff awaitGuiInstanceHandoff(const QString& serverName,
    GuiInstanceHandoff handoff, GuiInstanceRequest request=GuiInstanceRequest::Show);
// Takes responsibility for disconnect/deleteLater of this accepted peer. The
// handler may connect to peer->disconnected before returning Closing to arrange
// self-exit only after the ACK has been queued/flushed; it must not quit inline.
void serveGuiInstanceHealth(QLocalSocket* peer,
    std::function<GuiInstanceHealth(GuiInstanceRequest)> handler,int budgetMilliseconds=1500);
} // namespace devour::app
