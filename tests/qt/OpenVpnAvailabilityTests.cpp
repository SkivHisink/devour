#include "app/OpenVpnAvailability.h"

#include <QCoreApplication>

#include <iostream>
#include <stdexcept>

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    using devour::app::sanitizedOpenVpnUnavailableReason;
    try {
        if (sanitizedOpenVpnUnavailableReason(QStringLiteral("  RB_OPENVPN_UNAVAILABLE:\n driver\t failed  ")) !=
            QStringLiteral("RB_OPENVPN_UNAVAILABLE: driver failed")) {
            throw std::runtime_error("public reason whitespace was not normalized");
        }
        const QString controls = QStringLiteral("one") + QChar(0) + QChar(0x202e) + QStringLiteral("two");
        if (sanitizedOpenVpnUnavailableReason(controls) != QStringLiteral("one two")) {
            throw std::runtime_error("public reason retained a control or bidi format character");
        }
        if (sanitizedOpenVpnUnavailableReason(QString(700, QLatin1Char('x'))).size() != 600) {
            throw std::runtime_error("public reason was not bounded to 600 characters");
        }
        if (sanitizedOpenVpnUnavailableReason(QStringLiteral("<b>driver</b>")) != QStringLiteral("<b>driver</b>")) {
            throw std::runtime_error("display-only metadata was interpreted instead of retained as plain text");
        }
        std::cout << "[PASS] OpenVPN public unavailable reason normalization (no registry access)\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] " << error.what() << '\n';
        return 1;
    }
}
