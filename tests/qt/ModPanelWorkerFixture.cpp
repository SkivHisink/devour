#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>

#include <iostream>
#include <string>

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() != 2 || args[1] != QStringLiteral("--devour-panel-v1"))
        return 1;

    const auto writeFrame = [](const QByteArray& frame) {
        std::cout << frame.constData() << '\n' << std::flush;
    };
    const auto writeValue = [&writeFrame](const QString& id, const QString& value) {
        writeFrame(QJsonDocument(QJsonObject{{"type", "state"}, {"rows",
            QJsonObject{{id, QJsonObject{{"value", value}}}}}}).toJson(QJsonDocument::Compact));
    };
    writeFrame(R"({"type":"panel","title":"Fixture panel","rows":[{"id":"status","kind":"text","label":""},)"
        R"({"id":"start","kind":"action","label":"Start"},{"id":"action_hidden","kind":"action","label":"Invisible"},)"
        R"({"id":"profile","kind":"select","label":"Profile"},{"id":"single","kind":"input","label":"Input"},)"
        R"({"id":"arguments","kind":"multiline","label":"Arguments"}]})");
    const bool malformed = QFileInfo(QCoreApplication::applicationFilePath()).fileName() ==
        QStringLiteral("malformed-worker.exe");
    if (malformed) {
        writeValue(QStringLiteral("single"), QString(4097, u'x'));
    } else {
        writeFrame(R"({"type":"state","rows":{"status":{"value":"idle"},"action_hidden":{"visible":false},"profile":{"value":"standard","options":[{"value":"standard","label":"Standard"},{"value":"alternate","label":"Alternate"}]}}})");
    }
    for (std::string line; std::getline(std::cin, line);) {
        const auto event = QJsonDocument::fromJson(QByteArray::fromStdString(line)).object();
        const auto id = event.value("id").toString();
        if (id == QStringLiteral("arguments") || id == QStringLiteral("single")) {
            writeValue(id, event.value("value").toString());
            continue;
        }
        QString value;
        if (id == QStringLiteral("start") && event.value("value").isNull()) value = QStringLiteral("started");
        else if (id == QStringLiteral("profile") && event.value("value") == QStringLiteral("alternate"))
            value = QStringLiteral("alternate");
        else return 1;
        writeValue(QStringLiteral("status"), value);
    }
    if (!malformed) {
        QFile marker(QStringLiteral("panel-closed"));
        if (!marker.open(QIODevice::WriteOnly) || marker.write("closed") != 6) return 1;
    }
    return 0;
}
