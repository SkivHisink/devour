#include "agent/linux/QtLinuxSystemBusAgentObject.h"

#include <openssl/crypto.h>

#include <QDBusError>
#include <QDBusMessage>
#include <QDebug>
#include <QString>

#include <cstdint>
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

} // namespace

QtLinuxSystemBusAgentObject::QtLinuxSystemBusAgentObject(
    std::shared_ptr<LinuxPrivilegedAgentService> service,
    QObject* parent)
    : QObject(parent)
    , service_(std::move(service))
{
    if (service_ == nullptr) {
        throw std::invalid_argument(
            "Linux system-bus object requires a service");
    }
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
    const std::string sender = message().service().toStdString();
    LocalAgentWireBytes bytes(
        reinterpret_cast<const std::uint8_t*>(frame.constData()),
        reinterpret_cast<const std::uint8_t*>(frame.constData()) +
            frame.size());
    auto reply = acknowledgement
        ? service_->acknowledge(sender, std::move(bytes))
        : service_->exchange(sender, std::move(bytes));
    // The service owns and cleanses the by-value request before returning.
    // Do not inspect the vector after its storage has been moved into it.
    if (!reply.succeeded() ||
        reply.frame->size() > MaximumAgentRequestBytes) {
        qWarning().noquote()
            << "Devour system-bus request rejected:"
            << (acknowledgement ? "Acknowledge" : "Exchange")
            << "service_error=" << static_cast<int>(reply.error);
        if (reply.frame.has_value()) {
            clearWireBytes(*reply.frame);
        }
        sendErrorReply(
            QString::fromLatin1(RejectedError), QString());
        return {};
    }
    QByteArray result(
        reinterpret_cast<const char*>(reply.frame->data()),
        static_cast<qsizetype>(reply.frame->size()));
    clearWireBytes(*reply.frame);
    return result;
}

} // namespace devour::agent
