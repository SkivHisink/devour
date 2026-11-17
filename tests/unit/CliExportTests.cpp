#include "cli/ExportOutput.h"
#include "cli/JsonOutput.h"
#include "control/ControlProtocol.h"
#include "client/DiagnosticsContract.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#endif

namespace {
using namespace devour;
void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
QJsonObject exportEnvelope(const QString& command, const QString& status, const QString& text)
{
    QJsonObject payload{{"text", text}};
    if (command == "diagnostics.export") { payload.insert("job_id", "synthetic-job"); payload.insert("preview_revision", "1"); }
    return control::workflowResponseEnvelope("export-test", command, "boot-export-test", 1U, 2U, 3U,
        {{"status", status}, {"reason", "export_destination_pending"}, {"source", "tests/unit/CliExportTests.cpp"},
         {"revision", "2"}, {"payload", payload}}, command == "diagnostics.export" ? QStringLiteral("diagnostic-export-operation") : QString{});
}
QString logText()
{
    return QString::fromUtf8(QJsonDocument(QJsonObject{{"event", "process_started"}, {"sequence", "1"},
        {"utc_ms", "18446744073709551615"}, {"monotonic_ms", "9007199254740993"},
        {"fields", QJsonObject{{"ready", "1"}}}}).toJson(QJsonDocument::Compact)) + '\n';
}
QJsonObject workflow(const QJsonObject& envelope)
{
    QJsonObject value;
    check(control::workflowResponseFromJson(envelope, &value), "export did not return canonical typed workflow");
    return value;
}
QByteArray readOwned(const QString& path)
{
    QFile file(path); check(file.open(QIODevice::ReadOnly), "test export could not be reopened"); return file.readAll();
}
std::filesystem::path nativePath(const QString& path)
{
#ifdef _WIN32
    return std::filesystem::path(path.toStdWString());
#else
    return std::filesystem::path(path.toUtf8().constData());
#endif
}
#ifdef _WIN32
void ownerOnly(const QString& path)
{
    const auto native = QDir::toNativeSeparators(path);
    const HANDLE file = CreateFileW(reinterpret_cast<LPCWSTR>(native.utf16()), READ_CONTROL, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    check(file != INVALID_HANDLE_VALUE, "private export ACL could not be read");
    PSID owner{}; PACL acl{}; PSECURITY_DESCRIPTOR security{};
    const auto queried = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &security);
    SECURITY_DESCRIPTOR_CONTROL flags{}; DWORD revision{};
    bool valid = queried == ERROR_SUCCESS && owner && acl && acl->AceCount == 1 &&
        GetSecurityDescriptorControl(security, &flags, &revision) && (flags & SE_DACL_PROTECTED);
    if (valid) {
        void* raw{}; valid = GetAce(acl, 0, &raw) != FALSE;
        if (valid) {
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            valid = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && !(ace->Header.AceFlags & INHERITED_ACE) &&
                EqualSid(owner, const_cast<DWORD*>(&ace->SidStart));
        }
    }
    if (security) LocalFree(security);
    CloseHandle(file);
    check(valid, "export was not created with a protected owner-only ACL");
}
#endif
}

void runCliExportTests()
{
    QTemporaryDir directory;
    check(directory.isValid(), "test-owned export root unavailable");
    const auto text = logText();
    const auto pending = exportEnvelope("logs.export", "pending", text);
    check(!pending.isEmpty(), "synthetic sanitized log envelope invalid");
    const auto output = directory.filePath("sanitized.jsonl");
    const auto exported = cli::materializeSanitizedExport("logs.export", {{"output", output}}, pending);
    const auto receipt = workflow(exported);
    check(receipt.value("status") == QJsonValue("completed") && receipt.value("reason") == QJsonValue("sanitized_export_written") &&
        receipt.value("payload").toObject().value("exported") == QJsonValue(true) &&
        receipt.value("payload").toObject().value("flushed") == QJsonValue(true) &&
        receipt.value("payload").toObject().value("bytes").toString() == QString::number(text.toUtf8().size()) &&
        receipt.value("payload").toObject().value("sha256").toString() ==
            QString::fromLatin1(QCryptographicHash::hash(text.toUtf8(), QCryptographicHash::Sha256).toHex()) &&
        readOwned(output) == text.toUtf8() && cli::outputExitCode(exported) == 0,
        "completed file export lacked exact bytes, flush and SHA256 receipt");
#ifdef _WIN32
    ownerOnly(output);
#endif
    const auto original = readOwned(output);
    check(workflow(cli::materializeSanitizedExport("logs.export", {{"output", output}}, pending)).value("status") == QJsonValue("rejected") &&
        readOwned(output) == original, "NewOnly export overwrote an existing destination");
    for (const auto& path : QStringList{QStringLiteral("relative.jsonl"), QStringLiteral("\\\\server\\share\\file.jsonl"),
        QStringLiteral("W:\\must-not-be-opened.jsonl"), directory.path() + "/../escape.jsonl",
        directory.filePath("missing-parent/file.jsonl"), directory.filePath("bad\ncanary.jsonl")}) {
        const auto refused = cli::materializeSanitizedExport("logs.export", {{"output", path}}, pending);
        check(workflow(refused).value("status") == QJsonValue("rejected"), "unsafe export destination was accepted");
    }
    for (const auto& malicious : QStringList{QStringLiteral("a10-private-canary"), QString(QChar(0x1b)) + "[31m",
        QStringLiteral("{\"event\":\"process_started\",\"private_key\":\"a10-private-canary\"}\n"),
        QStringLiteral("{\"event\":\"a10-private-canary\",\"sequence\":\"1\",\"utc_ms\":\"1\",\"monotonic_ms\":\"1\",\"fields\":{}}\n")}) {
        const auto destination = directory.filePath("malicious.jsonl");
        const auto candidate = exportEnvelope("logs.export", "pending", malicious);
        const auto refused = cli::materializeSanitizedExport("logs.export", {{"output", destination}}, candidate);
        check(!QFileInfo::exists(destination) && cli::outputExitCode(refused) != 0 &&
            !QJsonDocument(refused).toJson().contains("a10-private-canary"), "malicious export text was persisted or echoed");
    }
    const auto oversizedPath = directory.filePath("oversized.jsonl");
    const auto oversized = exportEnvelope("logs.export", "pending", QString(256 * 1024 + 1, QLatin1Char('x')));
    check(cli::outputExitCode(cli::materializeSanitizedExport("logs.export", {{"output", oversizedPath}}, oversized)) != 0 &&
        !QFileInfo::exists(oversizedPath), "export exceeded its 256KiB artifact bound");
    client::DiagnosticsPackage package;
    package.platform = client::DiagnosticPlatform::Windows; package.appVersion = {0U, 4U, 43U};
    package.protocol = client::DiagnosticUploadProtocol::None;
    const auto serialized = client::serializeDiagnosticsPackage(package);
    check(serialized.accepted(), "test diagnostic package could not be serialized");
    const auto diagnostic = exportEnvelope("diagnostics.export", "pending", QString::fromStdString(*serialized.canonicalBody));
    const auto diagnosticPath = directory.filePath("diagnostic.json");
    const auto diagnosticResult = cli::materializeSanitizedExport("diagnostics.export", {{"output", diagnosticPath}}, diagnostic);
    check(workflow(diagnosticResult).value("status") == QJsonValue("completed") &&
        workflow(diagnosticResult).value("payload").toObject().value("job_id") == QJsonValue("synthetic-job") &&
        readOwned(diagnosticPath) == QByteArray::fromStdString(*serialized.canonicalBody), "strict diagnostic artifact was not exported");
    auto noArtifact = diagnostic; auto missing = workflow(noArtifact);
    missing.insert("payload", QJsonObject{{"job_id", "synthetic-job"}}); noArtifact.insert("workflow", missing);
    check(cli::materializeSanitizedExport("diagnostics.export", {{"output", directory.filePath("not-ready.json")}}, noArtifact) == noArtifact &&
        !QFileInfo::exists(directory.filePath("not-ready.json")), "pending diagnostic preview without text was called exported");
    for (const auto* status : {"unavailable", "outcome_unknown"}) {
        auto unavailable = pending; auto value = workflow(unavailable); value.insert("status", status); unavailable.insert("workflow", value);
        check(cli::materializeSanitizedExport("logs.export", {{"output", directory.filePath("unavailable.jsonl")}}, unavailable) == unavailable &&
            !QFileInfo::exists(directory.filePath("unavailable.jsonl")), "unavailable/unknown export was converted into file success");
    }
    std::error_code error;
    const auto hardlink = directory.filePath("hardlink.jsonl");
    std::filesystem::create_hard_link(nativePath(output), nativePath(hardlink), error);
    if (!error) check(workflow(cli::materializeSanitizedExport("logs.export", {{"output", hardlink}}, pending)).value("status") == QJsonValue("rejected") &&
        readOwned(output) == original, "existing hardlink export target was modified");
    else std::cout << "A12 NOT_EXECUTED: export hardlink creation unavailable in test-owned root\n";
    const auto realParent = directory.filePath("real-parent");
    check(QDir().mkpath(realParent), "test-owned export parent setup failed");
    const auto linkedParent = directory.filePath("linked-parent"); error.clear();
    std::filesystem::create_directory_symlink(nativePath(realParent), nativePath(linkedParent), error);
    if (!error) {
        check(workflow(cli::materializeSanitizedExport("logs.export", {{"output", linkedParent + "/escape.jsonl"}}, pending)).value("status") == QJsonValue("rejected") &&
            !QFileInfo::exists(realParent + "/escape.jsonl"), "export traversed a linked/reparse parent");
    } else std::cout << "A12 NOT_EXECUTED: export symbolic-link creation unavailable in test-owned root\n";
    std::cout << "CHECK sanitized NewOnly export bytes/receipt, strict content, owner ACL, overwrite/path/link refusals\n";
}
