#include "app/ModPanelSession.h"

#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSet>
#include <QStringDecoder>

namespace devour::app {
namespace {

constexpr qsizetype LineLimit = 64 * 1024;
constexpr qsizetype BatchLimit = 4 * LineLimit;
constexpr qsizetype RowLimit = 32;
constexpr qsizetype OptionLimit = 100;
constexpr qsizetype LabelLimit = 120;
constexpr qsizetype ValueLimit = 4096;
constexpr qsizetype MultilineLimit = 16383;
constexpr qsizetype OptionValueLimit = 256;

qsizetype valueLimit(const QString& kind)
{
    return kind == QStringLiteral("multiline") ? MultilineLimit : ValueLimit;
}

bool safeString(const QJsonValue& value, const qsizetype limit)
{
    if (!value.isString()) return false;
    const auto text = value.toString();
    return text.size() <= limit && !text.contains(u'\0');
}

bool validOptions(const QJsonArray& options)
{
    if (options.size() > OptionLimit) return false;

    QSet<QString> values;
    for (const auto& option : options) {
        const auto item = option.toObject();
        const auto value = item.value("value");
        const auto label = item.value("label");
        if (item.size() != 2 || !safeString(value, OptionValueLimit) || !safeString(label, LabelLimit) ||
            value.toString().isEmpty() || values.contains(value.toString()))
            return false;
        values.insert(value.toString());
    }
    return true;
}

bool includesOption(const QVariantList& options, const QString& value)
{
    for (const auto& option : options) {
        if (option.toMap().value(QStringLiteral("value")).toString() == value) return true;
    }
    return false;
}

} // namespace

ModPanelSession::ModPanelSession(QObject* parent)
    : QObject(parent)
{
    startup_.setSingleShot(true);
    connect(&startup_, &QTimer::timeout, this, [this] { fail(QStringLiteral("timeout")); });
    connect(&process_, &QProcess::readyReadStandardOutput, this, &ModPanelSession::readOutput);
    connect(&process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) fail(QStringLiteral("launch"));
    });
    connect(&process_, &QProcess::finished, this, [this](int, QProcess::ExitStatus) {
        fail(QStringLiteral("exited"));
    });
}

ModPanelSession::~ModPanelSession()
{
    shutdown();
}

void ModPanelSession::shutdown()
{
    closeInput();
    if (process_.state() == QProcess::NotRunning || process_.waitForFinished(450)) return;
    process_.terminate();
    if (process_.waitForFinished(150)) return;
    process_.kill();
    process_.waitForFinished(150);
}

void ModPanelSession::start(const QString& path)
{
    process_.setProgram(path);
    process_.setWorkingDirectory(QFileInfo(path).absolutePath());
    process_.setArguments({QStringLiteral("--devour-panel-v1")});
    process_.setStandardErrorFile(QProcess::nullDevice());
#if defined(Q_OS_LINUX)
    if (path.endsWith(QStringLiteral(".AppImage"), Qt::CaseInsensitive)) {
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert(QStringLiteral("APPIMAGE_EXTRACT_AND_RUN"), QStringLiteral("1"));
        process_.setProcessEnvironment(environment);
    }
#endif
    startup_.start(30000);
    process_.start();
}

void ModPanelSession::closeInput()
{
    closing_ = true;
    startup_.stop();
    if (process_.state() != QProcess::NotRunning) process_.closeWriteChannel();
}

void ModPanelSession::sendEvent(const QString& id, const QVariant& value)
{
    if (!ready_ || closing_ || failed() || process_.state() != QProcess::Running) return;

    const auto kind = kinds_.value(id);
    const auto widget = state_.value(id).toMap();
    if (kind.isEmpty() || kind == QStringLiteral("text") ||
        !widget.value(QStringLiteral("enabled"), true).toBool() ||
        !widget.value(QStringLiteral("visible"), true).toBool()) return;

    QJsonValue argument;
    if (kind == QStringLiteral("action")) {
        if (value.isValid() && !value.isNull()) return;
    } else {
        if (value.metaType().id() != QMetaType::QString) return;
        argument = value.toString();
        if (!safeString(argument, valueLimit(kind))) return;
        if (kind == QStringLiteral("select") &&
            !includesOption(widget.value(QStringLiteral("options")).toList(), argument.toString())) return;
    }

    const auto line = QJsonDocument(QJsonObject{
        {"type", "event"}, {"id", id}, {"value", argument}
    }).toJson(QJsonDocument::Compact) + '\n';
    if (process_.bytesToWrite() + line.size() <= LineLimit) process_.write(line);
}

QVariantMap ModPanelSession::snapshot() const
{
    const auto status = failed() ? QStringLiteral("error") :
        ready_ ? QStringLiteral("ready") : QStringLiteral("starting");
    return {{"status", status}, {"title", title_}, {"rows", rows_}, {"state", state_}, {"message", error_}};
}

void ModPanelSession::readOutput()
{
    if (closing_ || failed()) {
        process_.readAllStandardOutput();
        return;
    }
    if (process_.bytesAvailable() + pending_.size() > BatchLimit) {
        process_.closeReadChannel(QProcess::StandardOutput);
        fail(QStringLiteral("protocol"));
        return;
    }

    pending_ += process_.readAllStandardOutput();
    qsizetype consumed = 0;
    for (auto lineEnd = pending_.indexOf('\n'); lineEnd >= 0; lineEnd = pending_.indexOf('\n', consumed)) {
        const auto frame = QByteArrayView(pending_).sliced(consumed, lineEnd - consumed);
        if (frame.size() > LineLimit) { fail(QStringLiteral("protocol")); return; }
        QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless);
        const QString decoded = decoder(frame);
        if (decoder.hasError()) { fail(QStringLiteral("protocol")); return; }
        const auto message = QJsonDocument::fromJson(decoded.toUtf8()).object();
        const auto type = message.value("type").toString();
        const bool ok = type == QStringLiteral("panel") ? applyLayout(message) :
            type == QStringLiteral("state") && applyState(message);
        if (!ok) { fail(QStringLiteral("protocol")); return; }
        consumed = lineEnd + 1;
    }
    pending_.remove(0, consumed);
    if (pending_.size() > LineLimit) { fail(QStringLiteral("protocol")); return; }
    if (consumed > 0) emit changed();
}

bool ModPanelSession::applyLayout(const QJsonObject& message)
{
    if (!title_.isEmpty() || message.size() != 3 || !safeString(message.value("title"), LabelLimit))
        return false;
    const auto title = message.value("title").toString();
    const auto rows = message.value("rows").toArray();
    if (title.trimmed().isEmpty() || rows.isEmpty() || rows.size() > RowLimit) return false;

    static const QRegularExpression idPattern(QStringLiteral(R"(\A[A-Za-z][A-Za-z0-9_-]{0,47}\z)"));
    static const QSet<QString> allowedKinds{
        QStringLiteral("text"), QStringLiteral("input"), QStringLiteral("multiline"),
        QStringLiteral("select"), QStringLiteral("action")
    };
    QHash<QString, QString> kinds;
    QVariantList definitions;
    for (const auto& item : rows) {
        const auto row = item.toObject();
        const auto id = row.value("id").toString();
        const auto kind = row.value("kind").toString();
        if (row.size() != 3 || !idPattern.match(id).hasMatch() || kinds.contains(id) ||
            !allowedKinds.contains(kind) || !safeString(row.value("label"), LabelLimit))
            return false;
        kinds.insert(id, kind);
        definitions.append(row.toVariantMap());
    }
    title_ = title;
    kinds_ = std::move(kinds);
    rows_ = std::move(definitions);
    return true;
}

bool ModPanelSession::applyState(const QJsonObject& message)
{
    if (kinds_.isEmpty() || message.size() != 2 || !message.value("rows").isObject()) return false;
    const auto updates = message.value("rows").toObject();
    for (auto row = updates.constBegin(); row != updates.constEnd(); ++row) {
        const auto kind = kinds_.value(row.key());
        if (kind.isEmpty() || !row.value().isObject()) return false;
        const auto fields = row.value().toObject();
        auto widget = state_.value(row.key()).toMap();
        for (auto field = fields.constBegin(); field != fields.constEnd(); ++field) {
            const auto key = field.key();
            const auto value = field.value();
            const bool valid = (key == QStringLiteral("value") && safeString(value, valueLimit(kind))) ||
                ((key == QStringLiteral("enabled") || key == QStringLiteral("visible")) && value.isBool()) ||
                (key == QStringLiteral("options") && kind == QStringLiteral("select") &&
                    value.isArray() && validOptions(value.toArray()));
            if (!valid) return false;
            widget.insert(key, value.toVariant());
        }
        state_.insert(row.key(), widget);
    }
    ready_ = true;
    startup_.stop();
    return true;
}

void ModPanelSession::fail(QString error)
{
    if (closing_ || failed()) return;

    startup_.stop();
    error_ = std::move(error);
    title_.clear();
    rows_.clear();
    state_.clear();
    kinds_.clear();
    pending_.clear();
    if (process_.state() != QProcess::NotRunning) {
        process_.closeWriteChannel();
        QTimer::singleShot(450, this, [this] {
            if (!closing_ && process_.state() != QProcess::NotRunning) process_.terminate();
        });
        QTimer::singleShot(600, this, [this] {
            if (!closing_ && process_.state() != QProcess::NotRunning) process_.kill();
        });
    }
    emit changed();
}

} // namespace devour::app
