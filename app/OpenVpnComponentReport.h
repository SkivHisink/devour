#pragma once

#include <QDateTime>
#include <QObject>
#include <QString>

namespace devour::app {

// Read-back for the "Install the component" action of the OpenVPN LAN dialog.
// The installation itself runs elevated, without a console, in
// install-devour.ps1; that script leaves install-result.json beside its
// transcript in %ProgramData%\Devour. This object reads the reason of a
// failed run from there and reports which OpenVPN the machine has now, so the
// dialog can explain a failure and warn before an existing OpenVPN is
// replaced. It never changes anything; it only opens the transcript on
// request.
class OpenVpnComponentReport final : public QObject {
    Q_OBJECT

public:
    explicit OpenVpnComponentReport(QObject* parent = nullptr);

    // Called when the user starts an installation: only a result written
    // after this moment belongs to it (a declined administrator prompt
    // writes none, and an older result must not be shown as its reason).
    Q_INVOKABLE void markInstallStarted();
    // The error line of that installation when it failed; empty when it
    // succeeded, wrote no result, or the result cannot be read.
    Q_INVOKABLE QString lastFailureReason() const;
    // Public machine-wide reason left when optional OpenVPN provisioning was
    // skipped or failed. Survives restarting the GUI; never enables a runtime.
    Q_INVOKABLE QString unavailableReason() const;
    // FileVersion of the machine-wide openvpn.exe ("2.7.5.0"); empty when
    // there is none.
    Q_INVOKABLE QString installedOpenVpnVersion() const;
    // An OpenVPN other than the pinned 2.7.5 is installed: installing the
    // component replaces it for every program on this computer.
    Q_INVOKABLE bool differentOpenVpnInstalled() const;
    // Opens the provisioning transcript in the default text viewer.
    Q_INVOKABLE bool openInstallLog() const;

private:
    QDateTime installStartedUtc_;
};

} // namespace devour::app
