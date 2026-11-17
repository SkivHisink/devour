#include "client/QtUpdateArtifactDownloader.h"
#include <QAbstractEventDispatcher>
#include <QBuffer>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <iostream>
#include <stdexcept>
#include <thread>
namespace { void expect(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); } }
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    try {
        using namespace devour::client;
        const QByteArray fixture(150000, 'x');
        const UpdateDownloadTarget target{"https://updates.example.com/fixture.msi", static_cast<std::uint64_t>(fixture.size()),
            QCryptographicHash::hash(fixture, QCryptographicHash::Sha256).toHex().toStdString()};
        auto run = [&](QByteArray bytes, UpdateDownloadTarget expected, std::stop_token stop = {}) {
            QBuffer input(&bytes); input.open(QIODevice::ReadOnly);
            QByteArray destination; QBuffer output(&destination); output.open(QIODevice::WriteOnly);
            quint64 observed = 0;
            const auto error = copyAndVerifyUpdateStream(input, output, expected, stop, [&](quint64 received) {
                expect(received >= observed && received <= expected.expectedSize, "bounded monotonic fake stream progress"); observed = received;
            });
            if (error == UpdateDownloadPlanError::None) expect(destination == bytes, "exact staged byte stream");
            return error;
        };
        expect(run(fixture, target) == UpdateDownloadPlanError::None, "positive multi-chunk stream");
        expect(run(fixture.left(fixture.size() - 1), target) == UpdateDownloadPlanError::SizeMismatch, "truncation rejected");
        expect(run(fixture + "x", target) == UpdateDownloadPlanError::SizeMismatch, "overrun rejected before write");
        auto corrupt = fixture; corrupt[1000] = 'y';
        expect(run(corrupt, target) == UpdateDownloadPlanError::HashMismatch, "digest mismatch rejected");
        std::stop_source cancel; cancel.request_stop();
        expect(run(fixture, target, cancel.get_token()) == UpdateDownloadPlanError::Cancelled, "cancellation rejects execution");
        auto unsafe = target; unsafe.url = "https://127.0.0.1/package.msi";
        expect(run(fixture, unsafe) == UpdateDownloadPlanError::InvalidRequest, "unsafe mirror rejected before IO");
        const UpdateDownloadPlan plan{{target}, 3, MaxUpdateArtifactBytes};
        // Both return before a file or Qt network/proxy is created.
        expect(!downloadQtUpdateArtifact(plan, {.required=true}, "C:/synthetic-cache", {}).downloaded(), "missing required capture does not fall back direct");
        expect(!downloadQtUpdateArtifact(plan, {.required=false,.directConsent=false}, "C:/synthetic-cache", {}).downloaded(), "direct route requires explicit consent");
        bool initiallyAbsent = false, dispatcherReady = false, rejected = false;
        std::jthread worker([&] {
            initiallyAbsent = QAbstractEventDispatcher::instance() == nullptr;
            // Missing capture rejects before any file, proxy or network IO.
            rejected = !downloadQtUpdateArtifact(plan, {.required=true},
                "C:/synthetic-cache", cancel.get_token()).downloaded();
            dispatcherReady = QAbstractEventDispatcher::instance() != nullptr;
        });
        worker.join();
        expect(initiallyAbsent && dispatcherReady && rejected,
            "fresh artifact worker initializes dispatcher before proxy admission");
        std::cout << "Qt update fake streams and captured route gates PASS\n"; return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
