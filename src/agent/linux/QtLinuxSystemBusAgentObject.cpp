#include "agent/linux/QtLinuxSystemBusAgentObject.h"

#include <openssl/crypto.h>

#include <QDBusError>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDeadlineTimer>
#include <QDebug>
#include <QString>
#include <QTimer>

#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

constexpr auto RejectedError =
    "app.devour.client.Agent1.Error.Rejected";

void clearWireBytes(LocalAgentWireBytes& bytes) noexcept
{
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
    }
}

LocalAgentWireBytes wireBytes(const QByteArray& payload)
{
    const auto* data = reinterpret_cast<const std::uint8_t*>(payload.constData());
    return LocalAgentWireBytes(data, data + payload.size());
}

QByteArray replyBytes(const LocalAgentWireBytes& bytes)
{
    return QByteArray(reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(bytes.size()));
}

} // namespace

QtLinuxSystemBusAgentObject::QtLinuxSystemBusAgentObject(
    std::shared_ptr<LinuxPrivilegedAgentService> service,
    QObject* parent,
    std::function<LinuxStartupRecoveryPhase()> startupRecoveryPhase,
    const bool previousStartupFailure)
    : QObject(parent)
    , service_(std::move(service))
    , startupRecoveryPhase_(std::move(startupRecoveryPhase))
    , previousStartupFailure_(previousStartupFailure)
{
    if (service_ == nullptr) {
        throw std::invalid_argument(
            "Linux system-bus object requires a service");
    }
    requests_.setMaxThreadCount(1);
    ownerRelease_.setMaxThreadCount(1);
}

void QtLinuxSystemBusAgentObject::drain() noexcept
{
    const QDeadlineTimer deadline(
        std::chrono::duration_cast<std::chrono::milliseconds>(LinuxOwnerHandlerGrace), Qt::PreciseTimer);
    if (!ownerRelease_.waitForDone(deadline) || !requests_.waitForDone(deadline)) {
        std::_Exit(LinuxAgentRecoveryExitCode);
    }
}

bool QtLinuxSystemBusAgentObject::watchSenderDepartures(QDBusConnection& bus)
{
    return bus.connect(QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
        QStringLiteral("org.freedesktop.DBus"), QStringLiteral("NameOwnerChanged"),
        this, SLOT(nameOwnerChanged(QString,QString,QString)));
}

void QtLinuxSystemBusAgentObject::stopWatchingSenderDepartures(QDBusConnection& bus) noexcept
{
    bus.disconnect(QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
        QStringLiteral("org.freedesktop.DBus"), QStringLiteral("NameOwnerChanged"),
        this, SLOT(nameOwnerChanged(QString,QString,QString)));
}

void QtLinuxSystemBusAgentObject::nameOwnerChanged(
    const QString& name, const QString& oldOwner, const QString& newOwner)
{
    if (!newOwner.isEmpty() || name != oldOwner || !name.startsWith(QLatin1Char(':')) ||
        !service_->markSenderDisconnected(name.toStdString())) return;
    requests_.start([service = service_] { service->pruneDisconnectedSenders(); });
}

QByteArray QtLinuxSystemBusAgentObject::Exchange(
    const QByteArray& request)
{
    return dispatch(request, false);
}

QByteArray QtLinuxSystemBusAgentObject::Acknowledge(
    const QByteArray& acknowledgement)
{
    return dispatch(acknowledgement, true);
}

QByteArray QtLinuxSystemBusAgentObject::ConnectAdmission(const QByteArray& requestId)
{
    if (!calledFromDBus() || requestId.size() != 36) return {};
    // Only the sender of the exact admitted Connect can recover its nonce,
    // even when the native Connect worker cannot send its final reply.
    return QByteArray::fromStdString(service_->connectAdmission(message().service().toStdString(),
        requestId.toStdString()));
}

QByteArray QtLinuxSystemBusAgentObject::RetryStartupRecovery(const QByteArray& request)
{
    if (!calledFromDBus() || request.isEmpty() ||
        request.size() > static_cast<qsizetype>(LinuxOwnerReleaseMaximumFrameBytes) ||
        !startupRecoveryPhase_ || startupRecoveryPhase_() != LinuxStartupRecoveryPhase::Failed ||
        recoveryRetirementQueued_) return {};
    const auto incoming = message();
    const auto bus = connection();
    const auto sender = incoming.service().toStdString();
    setDelayedReply(true);
    if (!ownerRelease_.tryStart([this, sender, incoming, bus, request] {
        bool authorized = false;
        try {
            authorized = service_->authorizeStartupRecoveryRetry(sender, wireBytes(request));
        } catch (...) {
            qWarning("Devour startup recovery retry authorization unavailable");
        }
        QMetaObject::invokeMethod(this, [this, authorized, incoming, bus] {
            if (recoveryRetirementQueued_) {
                bus.send(incoming.createErrorReply(QString::fromLatin1(RejectedError), QString()));
                return;
            }
            if (!authorized) {
                bus.send(incoming.createReply(QVariant::fromValue(QByteArray("0"))));
                return;
            }
            recoveryRetirementQueued_ = true;
            qWarning("Devour Linux startup recovery: authorized retry, retiring");
            bus.send(incoming.createReply(QVariant::fromValue(QByteArray("1"))));
            QTimer::singleShot(std::chrono::milliseconds(250), this, [] {
                std::_Exit(LinuxAgentRecoveryExitCode);
            });
        }, Qt::QueuedConnection);
    })) {
        bus.send(incoming.createErrorReply(QString::fromLatin1(RejectedError), QString()));
    }
    return {};
}

QByteArray QtLinuxSystemBusAgentObject::dispatch(
    const QByteArray& frame,
    const bool acknowledgement)
{
    if (!calledFromDBus() || frame.isEmpty() ||
        frame.size() >
            static_cast<qsizetype>(MaximumAgentRequestBytes)) {
        if (calledFromDBus()) {
            sendErrorReply(
                QString::fromLatin1(RejectedError), QString());
        }
        return {};
    }
    const auto phase = startupRecoveryPhase_ ? startupRecoveryPhase_() : LinuxStartupRecoveryPhase::Ready;
    const bool recovering = phase != LinuxStartupRecoveryPhase::Ready;
    const std::string sender = message().service().toStdString();
    if (!isCanonicalLinuxUniqueSender(sender)) {
        sendErrorReply(QString::fromLatin1(RejectedError), QString());
        return {};
    }
    if (recovering || (activeCall_ && activeCall_->busy())) {
        if (frame.size() <= static_cast<qsizetype>(LinuxOwnerReleaseMaximumFrameBytes)) {
            try {
                const auto replay = service_->replayOwnerRelease(sender, wireBytes(frame), acknowledgement);
                if (replay && replay->succeeded()) return replyBytes(*replay->frame);
            } catch (...) {
                qWarning("Devour owner-release receipt replay unavailable");
            }
        }
        if (recovering) {
            if (!acknowledgement && frame.size() <= static_cast<qsizetype>(LinuxOwnerReleaseMaximumFrameBytes)) {
                try {
                    const auto status = service_->startupRecoveryStatus(sender, wireBytes(frame), phase,
                        previousStartupFailure_);
                    if (status.succeeded()) return replyBytes(*status.frame);
                } catch (...) {
                    qWarning("Devour startup recovery status unavailable");
                }
            }
            if (phase == LinuxStartupRecoveryPhase::Failed) {
                sendErrorReply(QString::fromLatin1(RejectedError), QString());
                return {};
            }
        }
        // Startup work is retired by its own deadline. Only an existing live
        // Connect's owner may retire an ordinary stalled call.
        if (!recovering && !acknowledgement && frame.size() <= static_cast<qsizetype>(LinuxOwnerReleaseMaximumFrameBytes)) {
            static_cast<void>(ownerRelease_.tryStart(
                [service = service_, call = activeCall_, sender, frame] {
                    try {
                        if (service->retireForOwnerRelease(sender, wireBytes(frame), *call)) {
                            // systemd retires the cgroup and starts a fresh agent.
                            // No D-Bus success is sent by this generation.
                            std::_Exit(LinuxAgentRecoveryExitCode);
                        }
                    } catch (...) {
                        qWarning("Devour owner-release authorization unavailable");
                    }
                }));
        }
        sendErrorReply(QString::fromLatin1(LinuxAgentBusyError), QString());
        return {};
    }

    const auto incoming = message();
    const auto bus = connection();
    activeCall_ = std::make_shared<LinuxPrivilegedAgentCall>();
    setDelayedReply(true);
    requests_.start([service = service_, call = activeCall_, sender, incoming,
                        bus, bytes = wireBytes(frame), acknowledgement]() mutable {
        LinuxPrivilegedAgentServiceReply reply;
        try {
            reply = acknowledgement
                ? service->acknowledge(sender, std::move(bytes))
                : service->exchange(sender, std::move(bytes));
        } catch (...) {
            reply.error = LinuxPrivilegedAgentServiceError::BackendFailure;
        }
        if (call->finish()) {
            if (reply.succeeded() && reply.frame->size() <= MaximumAgentRequestBytes) {
                const QByteArray result(reinterpret_cast<const char*>(reply.frame->data()),
                    static_cast<qsizetype>(reply.frame->size()));
                bus.send(incoming.createReply(QVariant::fromValue(result)));
            } else {
                qWarning().noquote() << "Devour system-bus request rejected:"
                    << (acknowledgement ? "Acknowledge" : "Exchange")
                    << "service_error=" << static_cast<int>(reply.error);
                bus.send(incoming.createErrorReply(QString::fromLatin1(RejectedError), QString()));
            }
        }
        if (reply.frame) clearWireBytes(*reply.frame);
    });
    return {};
}

} // namespace devour::agent
