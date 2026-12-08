#include "app/ZapretController.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSet>
#include <QSettings>
#include <QUuid>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#endif

#include <utility>

namespace devour::app {
namespace {

constexpr qint64 ProfileBytesLimit = 64 * 1024;
constexpr qsizetype CommandCharactersLimit = 16384;
constexpr qsizetype CustomProfileLimit = 32;
constexpr qsizetype ProfileNameLimit = 80;
constexpr qsizetype CheckUrlLimit = 2048;
constexpr int CheckStartupDelayMilliseconds = 750;
constexpr int CheckSampleDelayMilliseconds = 500;
constexpr int CheckIntervalMilliseconds = 60000;
constexpr int CheckTimeoutMilliseconds = 5000;
constexpr int MinimumStableSamples = 2;
#ifdef _WIN32
constexpr int ProcessPollMilliseconds = 250;
constexpr int SwitchConfirmationMilliseconds = 500;
#endif

[[nodiscard]] std::optional<QUrl> parseCheckUrl(const QString& input)
{
    const auto text = input.trimmed();
    if (text.isEmpty()) return QUrl{};
    if (text.size() > CheckUrlLimit) return std::nullopt;
    const QUrl url(text, QUrl::StrictMode);
    if (!url.isValid() || url.scheme() != "https" || url.host().isEmpty() ||
        url.authority().contains(u'@') || url.hasFragment()) {
        return std::nullopt;
    }
    return url;
}

[[nodiscard]] Qt::CaseSensitivity filesystemCase()
{
#ifdef _WIN32
    return Qt::CaseInsensitive;
#else
    return Qt::CaseSensitive;
#endif
}

[[nodiscard]] bool localPath(const QString& path, const bool directory)
{
    const QFileInfo info(path);
    if (!info.isAbsolute() || path.startsWith("//") || info.isSymLink() ||
        (directory ? !info.isDir() : !info.isFile()) ||
        info.canonicalFilePath().compare(path, filesystemCase()) != 0) {
        return false;
    }
#ifdef _WIN32
    const auto drive = QDir::toNativeSeparators(path.left(3)).toStdWString();
    const auto type = GetDriveTypeW(drive.c_str());
    if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) return false;
    const auto native = QDir::toNativeSeparators(path).toStdWString();
    const auto attributes = GetFileAttributesW(native.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
#else
    return true;
#endif
}

[[nodiscard]] bool isProfileName(const QString& name)
{
    static const QRegularExpression profileName(
        QStringLiteral(R"(\Ageneral(?: \([^\x00-\x1f<>:"/\\|?*]+\))?\.bat\z)"),
        QRegularExpression::CaseInsensitiveOption);
    return profileName.match(name).hasMatch();
}

[[nodiscard]] QStringList listProfiles(const QString& directory)
{
    if (!localPath(directory, true)) return {};
    const auto names = QDir(directory).entryList(QDir::Files | QDir::NoSymLinks,
        QDir::Name | QDir::IgnoreCase);
    QStringList profiles;
    for (const auto& name : names) {
        if (isProfileName(name) && ZapretController::readLaunchProfile(directory, name))
            profiles.append(name);
    }
    return profiles;
}

// Only the argument list of the single winws launch line is data. All other
// batch commands, including helper calls and environment changes, stay inert.
[[nodiscard]] QString profileCommand(const QString& text)
{
    static const QRegularExpression startLine(QStringLiteral(R"(\A@?start\b)"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression launch(
        QStringLiteral(R"zapret(\A@?start\s+"[^"\r\n]*"\s+(?:/min\s+)?"%BIN%winws\.exe"\s+(.+)\z)zapret"),
        QRegularExpression::CaseInsensitiveOption);
    QString command;
    bool found = false;
    bool continued = false;
    for (auto line : text.trimmed().split(u'\n')) {
        line = line.trimmed();
        if (startLine.match(line).hasMatch()) {
            if (found) return {};
            const auto match = launch.match(line);
            if (!match.hasMatch()) return {};
            found = true;
            line = match.captured(1);
        } else if (!continued) {
            continue;
        }
        if (line.isEmpty()) return {};
        continued = line.endsWith(u'^');
        if (continued) line.chop(1);
        command += line.trimmed() + u' ';
    }
    // cmd also treats the last argv line with a trailing caret at EOF as a
    // completed command. Older Flowseal bundles include one such profile.
    return found && command.size() < CommandCharactersLimit ? command.trimmed() : QString{};
}

[[nodiscard]] std::optional<QStringList> profileArguments(const QString& command, const QDir& root)
{
    if (command.size() >= CommandCharactersLimit || command.contains(QChar::Null)) return std::nullopt;
    const auto text = command.trimmed();
    static const QRegularExpression argument(
        QStringLiteral(R"zapret(\s*--([a-z0-9-]+)(?:=(?:"([^"\r\n]+)"|([^\s"]+)))?(?=\s|\z))zapret"));
    static const QRegularExpression scalar(QStringLiteral(R"(\A[A-Za-z0-9_.,+:=\-]+\z)"));
    static const QRegularExpression resource(
        QStringLiteral(R"(\A%(BIN|LISTS)%([A-Za-z0-9_][A-Za-z0-9_. -]*\.(?:bin|txt))\z)"));
    static const QRegularExpression hexData(QStringLiteral(R"(\A0x(?:[A-Fa-f0-9]{2})+\z)"));
    static const QSet<QString> scalarOptions{
        "wf-tcp", "wf-udp", "filter-l3", "filter-l7", "filter-tcp", "filter-udp",
        "dpi-desync", "dpi-desync-autottl", "dpi-desync-fake-tls-mod", "dpi-desync-fooling",
        "dpi-desync-repeats", "dpi-desync-split-pos", "dpi-desync-split-seqovl", "dpi-desync-ttl",
    };
    static const QSet<QString> binaryOptions{
        "dpi-desync-fake-quic", "dpi-desync-fake-tls", "dpi-desync-split-seqovl-pattern",
    };
    static const QSet<QString> listOptions{"hostlist", "hostlist-exclude", "ipset", "ipset-exclude"};
    QStringList arguments;
    for (qsizetype offset = 0; offset < text.size();) {
        const auto match = argument.match(text, offset, QRegularExpression::NormalMatch,
            QRegularExpression::AnchorAtOffsetMatchOption);
        if (!match.hasMatch()) return std::nullopt;
        offset = match.capturedEnd();
        const auto option = match.captured(1);
        auto value = match.captured(2).isEmpty() ? match.captured(3) : match.captured(2);
        if (scalarOptions.contains(option)) {
            if (value.isEmpty() ? option != "dpi-desync-autottl" : !scalar.match(value).hasMatch())
                return std::nullopt;
        } else if (listOptions.contains(option) || binaryOptions.contains(option)) {
            const bool binary = binaryOptions.contains(option);
            if (!(binary && hexData.match(value).hasMatch())) {
                const auto file = resource.match(value);
                if (!file.hasMatch() || file.captured(1) != (binary ? "BIN" : "LISTS"))
                    return std::nullopt;
                const auto subdir = root.filePath(binary ? "bin" : "lists");
                value = QDir(subdir).filePath(file.captured(2));
                if (!localPath(subdir, true) || !localPath(value, false)) return std::nullopt;
            }
        } else if (option != "new" || !value.isEmpty()) {
            return std::nullopt;
        }
        arguments.append(value.isEmpty() ? "--" + option : "--" + option + u'=' + value);
    }
    return arguments.isEmpty() ? std::nullopt : std::optional{arguments};
}

[[nodiscard]] QString readProfileCommand(const QString& bundle, const QString& fileName)
{
    if (!isProfileName(fileName)) return {};
    const auto path = QDir(bundle).filePath(fileName);
    if (!localPath(path, false)) return {};
    QFile profile(path);
    if (!profile.open(QIODevice::ReadOnly) || profile.size() > ProfileBytesLimit) return {};
    const auto raw = profile.read(ProfileBytesLimit + 1);
    if (raw.size() > ProfileBytesLimit || raw.contains('\0')) return {};
    return profileCommand(QString::fromUtf8(raw));
}

[[nodiscard]] std::optional<ZapretLaunchProfile> resolveArguments(const QString& directory,
    const QString& command)
{
    const QDir root(directory);
    const auto bin = root.filePath("bin");
    const auto executable = QDir(bin).filePath("winws.exe");
    if (!localPath(directory, true) || !localPath(bin, true) || !localPath(executable, false))
        return std::nullopt;
    auto arguments = profileArguments(command, root);
    if (!arguments) return std::nullopt;
    return ZapretLaunchProfile{executable, bin, std::move(*arguments)};
}

[[nodiscard]] bool isCustomProfileId(const QString& id)
{
    static const QRegularExpression format(
        QStringLiteral(R"(\Acustom:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z)"));
    return format.match(id).hasMatch();
}

[[nodiscard]] bool validCustomProfileName(const QString& name)
{
    static const QRegularExpression invalid(
        QStringLiteral(R"zapret([\p{Cc}\p{Cf}<>:"/\\|?*])zapret"));
    return !name.isEmpty() && name.size() <= ProfileNameLimit && !invalid.match(name).hasMatch();
}

#ifdef _WIN32
[[nodiscard]] bool anotherZapretRunning()
{
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (auto ok = Process32FirstW(snapshot, &entry); ok && !found; ok = Process32NextW(snapshot, &entry)) {
        const auto image = QString::fromWCharArray(entry.szExeFile);
        found = image.compare("winws.exe", Qt::CaseInsensitive) == 0 ||
            image.compare("winws2.exe", Qt::CaseInsensitive) == 0;
    }
    CloseHandle(snapshot);
    return found;
}
#endif

} // namespace

ZapretController::ZapretController(QString settingsPath, QObject* parent, QNetworkAccessManager* checkNetwork)
    : QObject(parent), settingsPath_(std::move(settingsPath)), checkNetwork_(checkNetwork)
{
    connect(&processTimer_, &QTimer::timeout, this, &ZapretController::observeProcess);
    tuningTimer_.setSingleShot(true);
    connect(&tuningTimer_, &QTimer::timeout, this, &ZapretController::continueTuning);
    checkTimer_.setSingleShot(true);
    connect(&checkTimer_, &QTimer::timeout, this, &ZapretController::checkConnection);
    if (settingsPath_.isEmpty()) return;
    QSettings settings(settingsPath_, QSettings::IniFormat);
    checkUrl_ = parseCheckUrl(settings.value("checkUrl").toString()).value_or(QUrl{});
    if (!supported()) return;
    directory_ = settings.value("bundle").toString();
    selectedProfile_ = settings.value("profile").toString();
    settings.beginGroup("customProfiles");
    for (const auto& id : settings.childGroups()) {
        if (customProfiles_.size() == CustomProfileLimit) break;
        if (!isCustomProfileId(id)) continue;
        const auto name = settings.value(id + "/name").toString().trimmed();
        const auto arguments = settings.value(id + "/arguments").toString();
        if (validCustomProfileName(name) && !arguments.trimmed().isEmpty() &&
            arguments.size() < CommandCharactersLimit && !arguments.contains(QChar::Null)) {
            customProfiles_.insert(id, CustomProfile{name, arguments});
        }
    }
    refresh();
}

ZapretController::~ZapretController()
{
    static_cast<void>(resetConnectionCheck());
#ifdef _WIN32
    if (process_) {
        if (WaitForSingleObject(process_, 0) == WAIT_TIMEOUT) TerminateProcess(process_, ERROR_CANCELLED);
        CloseHandle(process_);
    }
#endif
}

bool ZapretController::supported() const
{
#ifdef _WIN32
    return true;
#else
    return false;
#endif
}

void ZapretController::setEnabled(bool enabled)
{
    if (enabled_ == enabled) return;
    enabled_ = enabled;
    if (!enabled_) {
        switching_.reset();
        tuningTimer_.stop();
        tuning_.reset();
        tuningResult_.clear();
        cancelStart_ = starting_;
        synchronizeConnectionCheck();
        stopProcess();
    }
    emit changed();
}

bool ZapretController::tuningRequiresAdmin() const
{
#ifdef _WIN32
    return !IsUserAnAdmin();
#else
    return false;
#endif
}

bool ZapretController::canTune() const
{
    return enabled_ && supported() && !busy() && !directory_.isEmpty() && !checkUrl_.isEmpty() &&
        (!builtinProfiles_.isEmpty() || !customProfiles_.isEmpty()) && !tuningRequiresAdmin();
}

int ZapretController::tuningIndex() const
{
    return tuning_ ? int(tuning_->index + 1) : 0;
}

int ZapretController::tuningTotal() const
{
    return tuning_ ? int(tuning_->candidates.size()) : 0;
}

QString ZapretController::tuningState() const
{
    return tuning_ ? QStringLiteral("testing") : tuningResult_;
}

std::optional<ZapretLaunchProfile> ZapretController::readLaunchProfile(
    const QString& bundleDirectory, const QString& fileName)
{
    const auto directory = QDir::cleanPath(QDir::fromNativeSeparators(bundleDirectory));
    return resolveArguments(directory, readProfileCommand(directory, fileName));
}

QStringList ZapretController::profiles() const
{
    return builtinProfiles_ + customProfiles_.keys();
}

QVariantList ZapretController::profileOptions() const
{
    QVariantList options;
    for (const auto& id : builtinProfiles_)
        options.append(QVariantMap{{"id", id}, {"name", id}, {"custom", false}});
    for (auto item = customProfiles_.cbegin(); item != customProfiles_.cend(); ++item)
        options.append(QVariantMap{{"id", item.key()}, {"name", item->name}, {"custom", true}});
    return options;
}

QString ZapretController::profileArgumentsText(const QString& id) const
{
    const auto custom = customProfiles_.constFind(id);
    if (custom != customProfiles_.cend()) return custom->arguments;
    return readProfileCommand(directory_, id);
}

std::optional<ZapretLaunchProfile> ZapretController::resolveProfile(const QString& id) const
{
    return resolveArguments(directory_, profileArgumentsText(id));
}

bool ZapretController::applyPending() const
{
    if (!active_ || selectedProfile_.isEmpty()) return false;
    if (active_->id != selectedProfile_) return true;
    const auto selected = resolveProfile(selectedProfile_);
    return selected && selected->arguments != active_->launch.arguments;
}

void ZapretController::chooseDirectory(const QUrl& folder)
{
    if (!supported() || running() || busy()) return;
    const auto directory = QDir::cleanPath(QDir::fromNativeSeparators(folder.toLocalFile()));
    if (!folder.isLocalFile() || !localPath(directory, true) ||
        !localPath(QDir(directory).filePath("bin/winws.exe"), false)) {
        updateError("directory");
        return;
    }
    auto builtins = listProfiles(directory);
    const auto general = builtins.indexOf("general.bat");
    const auto profile = customProfiles_.contains(selectedProfile_) ||
        (directory == directory_ && builtins.contains(selectedProfile_)) ? selectedProfile_ :
        builtins.value(general >= 0 ? general : 0);
    if (!saveSelection(directory, profile)) { updateError("storage"); return; }
    directory_ = directory;
    builtinProfiles_ = std::move(builtins);
    selectedProfile_ = profile;
    tuningResult_.clear();
    updateError();
}

void ZapretController::refresh()
{
    if (!supported() || running() || busy()) return;
    builtinProfiles_ = listProfiles(directory_);
    if (!profiles().contains(selectedProfile_)) selectedProfile_.clear();
    updateError();
}

void ZapretController::selectProfile(const QString& id)
{
    if (!supported() || busy()) return;
    if (!profiles().contains(id)) { updateError("profile"); return; }
    if (!saveSelection(directory_, id)) { updateError("storage"); return; }
    if (selectedProfile_ != id) tuningResult_.clear();
    selectedProfile_ = id;
    updateError();
}

bool ZapretController::saveCustomProfile(const QString& id, const QString& name, const QString& argumentsText)
{
    if (!supported() || busy()) return false;
    if (!id.isEmpty() && !customProfiles_.contains(id)) { updateError("profile"); return false; }
    if (id.isEmpty() && customProfiles_.size() >= CustomProfileLimit) { updateError("profile_limit"); return false; }
    const auto label = name.trimmed();
    if (!validCustomProfileName(label) || builtinProfiles_.contains(label, Qt::CaseInsensitive)) {
        updateError("profile_name");
        return false;
    }
    for (auto item = customProfiles_.cbegin(); item != customProfiles_.cend(); ++item) {
        if (item.key() != id && item->name.compare(label, Qt::CaseInsensitive) == 0) {
            updateError("profile_name");
            return false;
        }
    }
    const auto arguments = argumentsText.trimmed();
    if (!resolveArguments(directory_, arguments)) { updateError("configuration"); return false; }
    if (settingsPath_.isEmpty()) { updateError("storage"); return false; }
    const auto profileId = id.isEmpty() ? "custom:" + QUuid::createUuid().toString(QUuid::WithoutBraces) : id;
    const auto key = "customProfiles/" + profileId;
    QSettings settings(settingsPath_, QSettings::IniFormat);
    settings.setValue(key + "/name", label);
    settings.setValue(key + "/arguments", arguments);
    settings.setValue("profile", profileId);
    settings.sync();
    if (settings.status() != QSettings::NoError) { updateError("storage"); return false; }
    customProfiles_.insert(profileId, CustomProfile{label, arguments});
    selectedProfile_ = profileId;
    tuningResult_.clear();
    updateError();
    return true;
}

void ZapretController::start()
{
    if (!supported()) { if (enabled_) updateError("unsupported"); return; }
    if (!enabled_ || running() || busy()) return;
    if (directory_.isEmpty()) { updateError("directory"); return; }
    if (selectedProfile_.isEmpty()) { updateError("profile"); return; }
    auto profile = resolveProfile(selectedProfile_);
    if (!profile) { updateError("configuration"); return; }
    tuningResult_.clear();
    startProcess(RunningProfile{selectedProfile_, std::move(*profile)});
}

void ZapretController::applyProfile()
{
    if (!enabled_ || !active_ || busy() || selectedProfile_.isEmpty()) return;
    auto profile = resolveProfile(selectedProfile_);
    if (!profile) { updateError("configuration"); return; }
    if (active_->id == selectedProfile_ && profile->arguments == active_->launch.arguments) return;
    tuningResult_.clear();
    switching_ = ProfileSwitch{RunningProfile{selectedProfile_, std::move(*profile)}, *active_};
    stopProcess();
}

void ZapretController::tuneProfiles()
{
    if (!canTune()) return;

    ProfileTuning session;
    session.previous = active_;
    const auto preferred = active_ ? active_->id : selectedProfile_;
    auto ids = profiles();
    const auto preferredIndex = ids.indexOf(preferred);
    if (preferredIndex > 0) ids.move(preferredIndex, 0);
    for (const auto& id : std::as_const(ids)) {
        if (auto profile = resolveProfile(id))
            session.candidates.append(RunningProfile{id, std::move(*profile)});
    }
    if (session.candidates.isEmpty()) {
        tuningResult_ = QStringLiteral("failed");
        updateError("configuration");
        return;
    }

    switchLaunchTimer_.invalidate();
    tuning_ = std::move(session);
    tuningTimer_.start(0);
    if (resetConnectionCheck()) emit checkChanged();
    updateError();
}

void ZapretController::cancelTuning()
{
    if (!tuning_ || tuning_->result == QStringLiteral("cancelled")) return;
    tuning_->result = QStringLiteral("cancelled");
    tuningTimer_.start(0);
    if (resetConnectionCheck()) emit checkChanged();
}

void ZapretController::continueTuning()
{
    if (!tuning_ || starting_ || stopping_) return;
    const bool testing = tuning_->result.isEmpty();
    const auto* target = testing ? &tuning_->candidates.at(tuning_->index)
        : tuning_->result == QStringLiteral("selected") ? &tuning_->candidates.at(tuning_->bestIndex)
        : tuning_->previous ? &*tuning_->previous : nullptr;

    if (running()) {
        if (target && active_->id == target->id && active_->launch.arguments == target->launch.arguments) {
#ifdef _WIN32
            if (WaitForSingleObject(process_, 0) != WAIT_TIMEOUT) {
                observeProcess();
                return;
            }
#endif
            if (testing) updateError();
            else if (!switchLaunchTimer_.isValid()) finishTuning();
        } else {
            stopProcess();
        }
    } else if (target) {
        startProcess(*target);
    } else {
        finishTuning();
    }
}

void ZapretController::advanceTuning(int successes)
{
    if (successes >= MinimumStableSamples && successes > tuning_->bestSuccesses) {
        tuning_->bestSuccesses = successes;
        tuning_->bestIndex = tuning_->index;
    }
    if (tuning_->index + 1 < tuning_->candidates.size()) {
        ++tuning_->index;
    } else {
        tuning_->result = tuning_->bestIndex >= 0 ? QStringLiteral("selected") : QStringLiteral("no_winner");
    }
    tuningTimer_.start(0);
    if (resetConnectionCheck()) emit checkChanged();
    emit changed();
}

void ZapretController::finishTuning(const QString& error)
{
    if (error.isEmpty() && tuning_->result == QStringLiteral("selected")) {
        if (!saveSelection(directory_, active_->id)) {
            tuning_->result = QStringLiteral("failed");
            switchLaunchTimer_.invalidate();
            tuningTimer_.start(0);
            return;
        }
        selectedProfile_ = active_->id;
        tuningBestSuccesses_ = tuning_->bestSuccesses;
    }
    tuningResult_ = error.isEmpty() ? tuning_->result : QStringLiteral("failed");
    tuningTimer_.stop();
    tuning_.reset();
    switchLaunchTimer_.invalidate();
    updateError(error);
}

void ZapretController::startProcess(RunningProfile profile)
{
#ifdef _WIN32
    if (anotherZapretRunning()) { handleLaunchFailure("already_running"); return; }

    // Arguments cannot contain quotes or trailing path separators. Quoting each
    // entire argument preserves spaces in both the bundle path and list names.
    QStringList quoted;
    for (const auto& argument : profile.launch.arguments)
        quoted.append(u'"' + QDir::toNativeSeparators(argument) + u'"');
    const auto parameters = quoted.join(u' ').toStdWString();
    const auto image = QDir::toNativeSeparators(profile.launch.executable).toStdWString();
    const auto workingDirectory = QDir::toNativeSeparators(profile.launch.workingDirectory).toStdWString();
    const auto heldImage = CreateFileW(image.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (heldImage == INVALID_HANDLE_VALUE) { handleLaunchFailure("launch"); return; }
    const auto closeImage = qScopeGuard([heldImage] { CloseHandle(heldImage); });
    FILE_ATTRIBUTE_TAG_INFO imageAttributes{};
    if (!GetFileInformationByHandleEx(heldImage, FileAttributeTagInfo, &imageAttributes, sizeof(imageAttributes)) ||
        (imageAttributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        handleLaunchFailure("launch");
        return;
    }
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    if (tuning_) launch.fMask |= SEE_MASK_FLAG_NO_UI;
    launch.lpVerb = IsUserAnAdmin() ? L"open" : L"runas";
    launch.lpFile = image.c_str();
    launch.lpParameters = parameters.c_str();
    launch.lpDirectory = workingDirectory.c_str();
    launch.nShow = SW_HIDE;
    cancelStart_ = false;
    starting_ = true;
    updateError();
    if (cancelStart_ || !enabled_) {
        starting_ = false;
        updateError();
        return;
    }
    const auto launched = ShellExecuteExW(&launch);
    const auto launchError = launched ? ERROR_SUCCESS : GetLastError();
    starting_ = false;
    if (!launched || !launch.hProcess) {
        if (cancelStart_ || !enabled_) updateError();
        else handleLaunchFailure(launchError == ERROR_CANCELLED ? "elevation_cancelled" : "launch");
        return;
    }
    process_ = launch.hProcess;
    active_ = std::move(profile);
    if (switching_ || (tuning_ && !tuning_->result.isEmpty())) switchLaunchTimer_.start();
    processTimer_.start(ProcessPollMilliseconds);
    if (cancelStart_ || !enabled_) stopProcess();
    else {
        if (tuning_ && tuning_->result == QStringLiteral("cancelled") &&
            (!tuning_->previous || tuning_->previous->id != active_->id ||
             tuning_->previous->launch.arguments != active_->launch.arguments)) {
            tuningTimer_.start(0);
        }
        updateError();
    }
#else
    Q_UNUSED(profile);
#endif
}

void ZapretController::handleLaunchFailure(const QString& error)
{
    if (tuning_) {
        if (error != QStringLiteral("launch")) {
            finishTuning(error);
        } else if (tuning_->result.isEmpty()) {
            advanceTuning();
        } else if (tuning_->result == QStringLiteral("selected")) {
            tuning_->result = QStringLiteral("failed");
            tuningTimer_.start(0);
        } else {
            finishTuning(error);
        }
        return;
    }
    // A cancelled elevation or a separately running process should not cause another prompt.
    if (switching_ && !switching_->restoring && enabled_ && error == "launch") {
        switching_->restoring = true;
        startProcess(switching_->previous);
        return;
    }
    const auto failure = switching_ && error == "launch" ? QStringLiteral("switch_failed") : error;
    switching_.reset();
    updateError(failure);
}

void ZapretController::stop()
{
    if (busy() || !running()) return;
    tuningResult_.clear();
    stopProcess();
}

void ZapretController::stopProcess()
{
#ifdef _WIN32
    if (!process_ || stopping_) return;
    if (WaitForSingleObject(process_, 0) != WAIT_OBJECT_0 && !TerminateProcess(process_, ERROR_CANCELLED) &&
        WaitForSingleObject(process_, 0) != WAIT_OBJECT_0) {
        if (tuning_) { finishTuning("stop"); return; }
        switching_.reset();
        updateError("stop");
        return;
    }
    stopping_ = true;
    updateError();
    if (process_) observeProcess();
#endif
}

bool ZapretController::saveSelection(const QString& directory, const QString& profile)
{
    if (settingsPath_.isEmpty()) return false;
    QSettings settings(settingsPath_, QSettings::IniFormat);
    settings.setValue("bundle", directory);
    settings.setValue("profile", profile);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

bool ZapretController::setCheckUrl(const QString& input)
{
    if (tuning_) return false;
    const auto url = parseCheckUrl(input);
    if (!url) { updateError("check_url"); return false; }
    if (*url == checkUrl_) {
        if (error_ == "check_url") updateError();
        return true;
    }
    if (settingsPath_.isEmpty()) { updateError("storage"); return false; }
    QSettings settings(settingsPath_, QSettings::IniFormat);
    settings.setValue("checkUrl", url->toString(QUrl::FullyEncoded));
    settings.sync();
    if (settings.status() != QSettings::NoError) { updateError("storage"); return false; }

    static_cast<void>(resetConnectionCheck());
    checkUrl_ = *url;
    tuningResult_.clear();
    updateError(error_ == "check_url" || error_ == "storage" ? QString{} : error_);
    emit checkChanged();
    return true;
}

bool ZapretController::shouldCheckConnection() const
{
    return enabled_ && running() && !starting_ && !stopping_ && !switching_ &&
        (!tuning_ || (tuning_->result.isEmpty() && !tuningTimer_.isActive())) && !checkUrl_.isEmpty();
}

bool ZapretController::resetConnectionCheck()
{
    checkTimer_.stop();
    if (auto* reply = std::exchange(checkReply_, nullptr)) {
        disconnect(reply, nullptr, this, nullptr);
        reply->abort();
        reply->deleteLater();
    }
    const bool statusChanged = checkState_ != "idle" || checkStatusCode_ != 0;
    checkState_ = QStringLiteral("idle");
    checkStatusCode_ = 0;
    checkSamples_ = 0;
    checkSuccesses_ = 0;
    return statusChanged;
}

void ZapretController::synchronizeConnectionCheck()
{
    if (!shouldCheckConnection()) {
        if (resetConnectionCheck()) emit checkChanged();
        return;
    }
    if (!checkReply_ && !checkTimer_.isActive()) checkTimer_.start(CheckStartupDelayMilliseconds);
}

void ZapretController::checkConnection()
{
    if (!shouldCheckConnection() || checkReply_) return;
#ifdef _WIN32
    // The timer may run just before the process monitor observes an exit.
    if (WaitForSingleObject(process_, 0) != WAIT_TIMEOUT) {
        observeProcess();
        return;
    }
#endif
    if (!checkNetwork_) checkNetwork_ = new QNetworkAccessManager(this);
    // Measure a fresh connection for each request, including when the profile changes.
    checkNetwork_->clearConnectionCache();
    QNetworkRequest request(checkUrl_);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    request.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
    auto* reply = checkNetwork_->head(request);
    checkReply_ = reply;
    connect(reply, &QNetworkReply::finished, this, [this, reply] { connectionCheckFinished(reply); });
    // This deadline also bounds a response that keeps sending small packets.
    QTimer::singleShot(CheckTimeoutMilliseconds, reply, [reply] {
        if (!reply->isFinished()) reply->abort();
    });
    if (checkState_ != QStringLiteral("checking")) {
        checkState_ = QStringLiteral("checking");
        checkStatusCode_ = 0;
        checkSamples_ = 0;
        checkSuccesses_ = 0;
    }
    emit checkChanged();
}

void ZapretController::connectionCheckFinished(QNetworkReply* reply)
{
    if (reply != checkReply_) return;
    checkReply_ = nullptr;
    reply->deleteLater();
    if (!shouldCheckConnection()) {
        if (resetConnectionCheck()) emit checkChanged();
        return;
    }
#ifdef _WIN32
    if (WaitForSingleObject(process_, 0) != WAIT_TIMEOUT) {
        observeProcess();
        return;
    }
#endif

    const auto error = reply->error();
    const auto status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool receivedResponse = error == QNetworkReply::NoError ||
        (error >= QNetworkReply::ContentAccessDenied && error <= QNetworkReply::UnknownContentError) ||
        (error >= QNetworkReply::InternalServerError && error <= QNetworkReply::UnknownServerError);
    if (error == QNetworkReply::NoError && status >= 200 && status < 300) {
        ++checkSuccesses_;
        if (checkStatusCode_ < 300) checkStatusCode_ = status;
    } else if (receivedResponse && status >= 300 && status < 600) {
        checkStatusCode_ = status;
    }
    ++checkSamples_;
    if (checkSamples_ < checkSampleTarget()) {
        checkTimer_.start(CheckSampleDelayMilliseconds);
        emit checkChanged();
        return;
    }
    checkState_ = checkSuccesses_ == checkSampleTarget() ? QStringLiteral("reachable")
        : checkSuccesses_ > 0 ? QStringLiteral("intermittent")
        : checkStatusCode_ > 0 ? QStringLiteral("http_error") : QStringLiteral("unreachable");
    if (tuning_) {
        advanceTuning(checkSuccesses_);
        return;
    }
    checkTimer_.start(CheckIntervalMilliseconds);
    emit checkChanged();
}

void ZapretController::updateError(QString error)
{
    error_ = std::move(error);
    synchronizeConnectionCheck();
    emit changed();
}

void ZapretController::observeProcess()
{
#ifdef _WIN32
    if (!process_) return;
    const auto status = WaitForSingleObject(process_, 0);
    if (status != WAIT_OBJECT_0) {
        if (status == WAIT_TIMEOUT && tuning_ && !tuning_->result.isEmpty() && !stopping_ &&
            switchLaunchTimer_.isValid() && switchLaunchTimer_.hasExpired(SwitchConfirmationMilliseconds)) {
            switchLaunchTimer_.invalidate();
            continueTuning();
        } else if (status == WAIT_TIMEOUT && switching_ && !stopping_ &&
            switchLaunchTimer_.hasExpired(SwitchConfirmationMilliseconds)) {
            const auto outcome = switching_->restoring ? QStringLiteral("switch_restored") : QString{};
            switching_.reset();
            updateError(outcome);
        }
        return;
    }
    CloseHandle(process_);
    process_ = nullptr;
    active_.reset();
    processTimer_.stop();
    switchLaunchTimer_.invalidate();
    const bool requested = std::exchange(stopping_, false);
    if (tuning_ && tuningTimer_.isActive()) return;
    if (requested) {
        if (tuning_) continueTuning();
        else if (switching_ && enabled_) startProcess(switching_->target);
        else updateError();
    } else {
        tuningResult_.clear();
        handleLaunchFailure("launch");
    }
#endif
}

} // namespace devour::app
