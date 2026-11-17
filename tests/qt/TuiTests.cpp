#include "tests/unit/TuiPresentationTests.h"
#include "tests/unit/TuiTranslationTests.h"
#include "tests/qt/TuiRuntimeTests.h"
#include <QCoreApplication>
#include <QSettings>
#include <QString>
#include <QTemporaryDir>
#include <exception>
#include <iostream>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A11 must remain QtCore/Network only"
#endif

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir root;
    if (!root.isValid()) return 2;
    QCoreApplication::setOrganizationName("DevourA11Inert");
    QCoreApplication::setApplicationName("TuiContracts");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, root.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, root.path());
    if (argc != 2) return 2;
    const auto selector = QString::fromUtf8(argv[1]);
    try {
        if (selector == "translations") return runTuiTranslationTests();
        if (selector == "layout" || selector == "commands" || selector == "terminal-contract")
            return runTuiPresentationTests(selector);
        if (selector == "runtime-bridge" || selector == "workflows" || selector == "confirmations")
            return runTuiRuntimeTests(selector);
    } catch (const std::exception& error) {
        std::cerr << "FAIL " << selector.toStdString() << ": " << error.what() << '\n';
        return 1;
    }
    return 2;
}
