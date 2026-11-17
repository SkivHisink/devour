#include "cli/JsonOutput.h"
#include <QCoreApplication>
#include <QJsonDocument>
#include <iostream>
#include <stdexcept>
using namespace devour::control;
using namespace devour::cli;
void expect(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
int main(int argc, char** argv)
{
    QCoreApplication core(argc, argv);
    try {
        bool exits[12]{};
        for (int i=0; i<=int(ControlError::InternalError); ++i) {
            const auto error = ControlError(i);
            auto envelope = error == ControlError::None ? localEnvelope("help", {{"text", "help"}}) : errorEnvelope("request", error, "operation");
            const auto bytes = jsonLine(envelope);
            QJsonParseError parse;
            expect(QJsonDocument::fromJson(bytes, &parse).isObject() && parse.error == QJsonParseError::NoError, "invalid JSON error");
            exits[outputExitCode(envelope)] = true;
            if (error != ControlError::None) {
                envelope.insert("raw_secret", "SYNTHETIC_CANARY");
                expect(!jsonLine(canonicalOutput(envelope)).contains("SYNTHETIC_CANARY"), "error leaked unknown field");
            }
        }
        for (bool covered : exits) expect(covered, "missing exit code");
        ClientSnapshot snapshot;
        snapshot.runtimeBootId = "fixture";
        snapshot.revision = 18446744073709551615ULL;
        snapshot.sequence = 9007199254740993ULL;
        auto envelope = snapshotResponseEnvelope("request", snapshot);
        auto raw = envelope.value("snapshot").toObject();
        raw.insert("password", "SYNTHETIC_CANARY"); envelope.insert("snapshot", raw);
        auto bytes = jsonLine(canonicalOutput(envelope));
        expect(bytes.contains("18446744073709551615") && bytes.contains("9007199254740993"), "uint64 precision lost");
        expect(!bytes.contains("SYNTHETIC_CANARY") && !bytes.contains('\x1b'), "snapshot leak");
        expect(outputExitCode(canonicalOutput({{"ok", true}})) == 1, "malformed success accepted");
        auto op = operationResponseEnvelope("request", "fixture", 1, 1, 1, {"operation", "connect", "completed"});
        expect(canonicalOutput(op).value("ok").toBool(), "operation receipt lost");
        op.insert("revision", 2.0);
        expect(outputExitCode(canonicalOutput(op)) == 1, "numeric revision accepted");
        auto malicious = operationResponseEnvelope("request", "fixture", 9007199254740993ULL,
            18446744073709551615ULL, 18446744073709551615ULL, {"operation", "connect", "outcome_unknown"});
        malicious.insert("transport_error", "SYNTHETIC_TRANSPORT_CANARY");
        auto operation = malicious.value("operation").toObject();
        operation.insert("private_input", "SYNTHETIC_NESTED_CANARY");
        malicious.insert("operation", operation);
        const auto clean = canonicalOutput(malicious);
        const auto cleanBytes = jsonLine(clean);
        expect(clean.value("ok").toBool() && !cleanBytes.contains("CANARY"), "untrusted operation metadata leaked");
        expect(clean.value("sequence").isString() && clean.value("revision").isString()
            && clean.value("owner_epoch").toString() == "18446744073709551615", "operation uint64 coordinate lost");
        malicious.insert("operation_id", "another-operation");
        expect(outputExitCode(canonicalOutput(malicious)) == 1, "operation identity mismatch accepted");
        auto inconsistent = errorEnvelope("request", ControlError::PolicyDenied);
        inconsistent.insert("exit_code", 0);
        expect(outputExitCode(canonicalOutput(inconsistent)) == 1, "inconsistent error exit accepted");
        inconsistent = snapshotResponseEnvelope("request", snapshot);
        inconsistent.insert("error_code", "policy_denied");
        expect(outputExitCode(canonicalOutput(inconsistent)) == 1, "inconsistent success code accepted");
        expect(bytes.endsWith('\n') && bytes.count('\n') == 1, "machine output is not one NDJSON envelope");
        std::cout << "CliJsonTests PASS\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
