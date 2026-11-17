#include "app/InverseSplitDraft.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSettings>
#include <QTemporaryDir>
#include <QVariant>

#include <functional>
#include <iostream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

using devour::app::InverseSplitDraft;
constexpr auto DraftKey = "splitTunnel/inverseDraftV1";

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

QString fixtureFile(QTemporaryDir& directory, const QString& name = QStringLiteral("settings.ini"))
{
    expect(directory.isValid(), "isolated inverse draft directory is unavailable");
    return directory.filePath(name);
}

QString encoded(const QJsonValue& entries, const QJsonValue& version = 1)
{
    return QString::fromUtf8(QJsonDocument(QJsonArray{version, entries}).toJson(QJsonDocument::Compact));
}

void store(const QString& file, const QVariant& value)
{
    QSettings settings(file, QSettings::IniFormat);
    settings.setValue(QString::fromLatin1(DraftKey), value);
    settings.sync();
    expect(settings.status() == QSettings::NoError, "isolated inverse fixture could not be saved");
}

QVariant stored(const QString& file)
{
    QSettings settings(file, QSettings::IniFormat);
    return settings.value(QString::fromLatin1(DraftKey));
}

void newDraftIsInactiveReadOnlyAndDefaultsToDirect()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    InverseSplitDraft draft(file);
    expect(!draft.routingAvailable() && draft.entries().isEmpty() && !draft.invalidStoredDraft(),
        "new inverse draft advertised routing or unsafe defaults");
    expect(!QFile::exists(file), "reading an absent inverse draft wrote preferences");
#ifdef _WIN32
    expect(draft.editable() && draft.previewDestination("example.test") == "direct" &&
        draft.previewDestination("8.8.8.8") == "direct" &&
        draft.previewDestination("2001:db8::1") == "direct" && !QFile::exists(file),
        "empty draft preview did not remain local with a direct default");
#else
    expect(!draft.editable() && draft.addEntry("example.test") == "unavailable" &&
        draft.removeEntry(0) == "unavailable" && draft.clear() == "unavailable" &&
        draft.previewDestination("example.test") == "unavailable" && !QFile::exists(file),
        "unsupported platform exposed a usable draft or changed preferences");
#endif
}

void canonicalEntriesRoundTripWithoutActivation()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    int changes = 0;
    QObject::connect(&draft, &InverseSplitDraft::changed, [&] { ++changes; });
    const std::vector<std::pair<QString, QString>> values{
        {"  EXAMPLE.Test.  ", "example.test"},
        {QStringLiteral("ПРИМЕР.РФ"), "xn--e1afmkfd.xn--p1ai"},
        {"HTTPS://Downloads.Example.TEST:8443/path?q=ignored#fragment", "downloads.example.test"},
        {"http://8.8.4.4:8080/ignored", "8.8.4.4"},
        {"8.8.8.19/24", "8.8.8.0/24"},
        {"9.9.9.9/32", "9.9.9.9"},
        {"2001:0DB8:0001:0002:0000:0000:0000:0003/64", "2001:db8:1:2::/64"},
        {"http://[2001:DB8:2::3]:443/ignored", "2001:db8:2::3"},
        {"2001:DB8::1/128", "2001:db8::1"},
        {"10.99.12.34/8", "10.0.0.0/8"},
        {"192.168.50.51/16", "192.168.0.0/16"},
        {"fd12:3456:789a:ffff::1/48", "fd12:3456:789a::/48"},
        {"intranet", "intranet"}};
    QStringList expected;
    for (const auto& [input, canonical] : values) {
        expect(draft.addEntry(input).isEmpty(), "valid destination was rejected");
        expected.append(canonical);
        expect(draft.entries() == expected, "destination canonical form was incorrect");
    }
    expect(changes == static_cast<int>(values.size()) && !draft.routingAvailable(),
        "successful draft mutations emitted incorrect signals or advertised routing");
    expect(draft.addEntry("example.TEST") == "duplicate" &&
        draft.addEntry(QStringLiteral("https://пример.рф/path")) == "duplicate" &&
        draft.addEntry("8.8.8.99/24") == "duplicate" &&
        draft.addEntry("2001:db8:1:2::ffff/64") == "duplicate" &&
        draft.addEntry("9.9.9.9") == "duplicate" && changes == static_cast<int>(values.size()),
        "canonical duplicate changed the draft");
    InverseSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.entries() == expected && !reloaded.routingAvailable(),
        "canonical inverse draft did not round trip");
    const auto array = QJsonDocument::fromJson(stored(file).toString().toUtf8()).array();
    expect(array.size() == 2 && array[0] == 1 && array[1].isArray() &&
        array[1].toArray() == QJsonArray::fromStringList(expected),
        "inverse storage acquired fields outside the inactive versioned array schema");
}

void ambiguousAndUnsafeInputsAreRejectedWithoutWrites()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    QStringList invalid{
        "", " ", "*.example.test", "example.*", "example..test", ".example.test", "example.test..",
        "-example.test", "example-.test", "_service.example.test", "example.123", "123", "2130706433",
        "127.1", "8.8.8", "8.8.8.256", "08.8.8.8", "8.08.8.8", "8.8.8.08", "8.8.8.8.",
        "0x08080808", "0x08.0x08.0x08.0x08", "example.0x12", "8.8.8.8/0", "8.8.8.8/33",
        "8.8.8.8/+24", "8.8.8.8/-24", "8.8.8.8/024", "8.8.8.8/24x", "8.8.8.8/24/1",
        "8.8.8.8/", "example.test/24", "example.test/path", "example.test?query", "example.test#fragment",
        "example.test:443", "http:/example.test", "https:example.test", "ftp://example.test/path",
        "file:///example.test/path", "javascript://example.test", "https://", "https:///example.test",
        "http://user@example.test/", "https://user:password@example.test/", "https://@example.test/",
        "https://example.test:/", "https://example.test:-1/", "https://example.test:65536/",
        "https://example.test:port/", "https://example.test:443:80/", "https://127.1/",
        "https://08.8.8.8/", "https://0x08080808/", "https://%65xample.test/",
        "https://[8.8.8.8]/", "https://[2001:db8::1", "https://2001:db8::1/",
        "2001:db8::1/0", "2001:db8::1/129", "2001:db8::1/0128", "2001:db8::1/+64",
        "2001:db8:::1", "2001:db8::1::2", "[2001:db8::1]", "fe80::1%1", "2001:db8::1%eth0",
        "2001:db8::8.8.8.8", "https://[2001:db8::1%25eth0]/", "ex ample.test",
        "example.test\\path", "https://example.test\\evil.test/", "example\ntest", "example\ttest"};
    for (const auto character : {char16_t(0), char16_t(0x0085), char16_t(0x200b), char16_t(0x202e),
        char16_t(0x2066), char16_t(0x2069), char16_t(0x2028), char16_t(0x2029), char16_t(0xd800), char16_t(0xdc00)})
        invalid.append(QStringLiteral("example") + QChar(character) + QStringLiteral(".test"));
    invalid.append(QStringLiteral("example") + QChar(0xd83d) + QChar(0xde00) + QStringLiteral(".test"));
    int changes = 0;
    QObject::connect(&draft, &InverseSplitDraft::changed, [&] { ++changes; });
    for (const auto& input : invalid) {
        if (draft.addEntry(input) != "invalid")
            throw std::runtime_error((QStringLiteral("unsafe input was accepted: ") + input).toStdString());
    }
    expect(draft.entries().isEmpty() && changes == 0 && !QFile::exists(file),
        "invalid input changed memory, emitted a signal or wrote preferences");
}

void reservedAddressRangesAndOverlappingNetworksAreRejected()
{
    QTemporaryDir directory;
    InverseSplitDraft draft(fixtureFile(directory));
    if (!draft.editable()) return;
    const QStringList rejected{
        "0.0.0.0", "0.255.255.255", "127.0.0.1", "127.255.255.255", "169.254.0.1", "169.254.255.255",
        "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255", "1.0.0.0/7",
        "126.0.0.1/7", "169.255.0.1/15", "223.1.1.1/2", "8.8.8.8/1", "128.0.0.0/1",
        "::", "::1", "::ffff", "::abcd:1234", "::ffff:8.8.8.8", "::ffff:808:808",
        "::8.8.8.8", "fe80::1", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ff00::1", "ffff::1",
        "::1:0:0/95", "::fffe:0:0/95", "fe00::1/8", "2001:db8::1/1", "8000::1/1"};
    for (const auto& input : rejected) {
        if (draft.addEntry(input) != "invalid")
            throw std::runtime_error((QStringLiteral("reserved destination or overlapping prefix was accepted: ") + input).toStdString());
    }
    for (const auto* input : {"1.0.0.0", "126.255.255.255", "128.0.0.0", "169.253.255.255",
        "169.255.0.0", "223.255.255.255", "223.1.1.1/3", "10.1.2.3", "172.16.1.2", "192.168.1.2",
        "::1:0:0", "fe7f::1", "fec0::1", "fd00::1"}) {
        if (!draft.addEntry(QString::fromLatin1(input)).isEmpty())
            throw std::runtime_error(std::string("allowed boundary or explicit private draft was rejected: ") + input);
    }
    expect(draft.entries().contains(QStringLiteral("192.0.0.0/3")),
        "allowed network ending before multicast did not clear its host bits");
    expect(!draft.routingAvailable(), "private draft addresses became a routing capability");
}

void previewUsesDomainBoundariesAndAddressFamiliesWithoutDns()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    for (const auto& input : QStringList{"example.test", "www.only.test", QStringLiteral("пример.рф"),
        "8.8.8.0/24", "9.9.9.9", "2001:db8:abcd::/48", "2001:db8:1::1", "192.168.0.0/16", "fd12::/16"})
        expect(draft.addEntry(input).isEmpty(), "preview fixture was rejected");
    const QVariant before = stored(file);
    int changes = 0;
    QObject::connect(&draft, &InverseSplitDraft::changed, [&] { ++changes; });
    for (const auto& input : QStringList{"example.test", "a.example.test", "A.B.EXAMPLE.TEST.",
        "https://a.example.test:8443/path?q=secret#ignored", "www.only.test", "a.www.only.test",
        QStringLiteral("пример.рф"), QStringLiteral("поддомен.пример.рф"),
        "8.8.8.0", "8.8.8.255", "http://8.8.8.12/path", "9.9.9.9",
        "2001:db8:abcd::", "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff", "https://[2001:db8:1::1]:443/path",
        "192.168.255.255", "fd12:ffff::1"})
        expect(draft.previewDestination(input) == "vpn", "matching destination missed its hypothetical VPN rule");
    for (const auto* input : {"other.test", "notexample.test", "example.test.evil.test", "only.test",
        "8.8.7.255", "8.8.9.0", "9.9.9.8", "2001:db8:abcc:ffff::1", "2001:db8:abce::1",
        "2001:db8:1::2", "192.169.0.0", "fd13::1", "8.8.8.8.example.test.evil.test"})
        expect(draft.previewDestination(QString::fromLatin1(input)) == "direct", "unmatched destination crossed a boundary");
    for (const auto* input : {"8.8.8.8/32", "8.8.8.0/24", "2001:db8::1/128", "example.test/24", "", "127.0.0.1"})
        expect(draft.previewDestination(QString::fromLatin1(input)) == "invalid", "preview accepted a network or invalid destination");
    expect(changes == 0 && stored(file) == before && !draft.routingAvailable(),
        "offline preview changed persistence, signalled a policy change or advertised routing");

    InverseSplitDraft nameOnly(directory.filePath("name-only.ini"));
    expect(nameOnly.addEntry("dns.google").isEmpty() && nameOnly.previewDestination("8.8.8.8") == "direct",
        "domain preview inferred DNS addresses");
    InverseSplitDraft addressOnly(directory.filePath("address-only.ini"));
    expect(addressOnly.addEntry("8.8.8.8").isEmpty() && addressOnly.previewDestination("dns.google") == "direct",
        "address preview inferred DNS names");
}

void limitsApplyBeforeMutationAndRemovalFreesCapacity()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    const QString longest = (QString(63, QLatin1Char('a')) + QLatin1Char('.')).repeated(3) +
        QString(61, QLatin1Char('b'));
    expect(longest.size() == InverseSplitDraft::MaximumHostLength && draft.addEntry(longest).isEmpty(),
        "maximum canonical host length was rejected");
    expect(draft.addEntry(longest + QLatin1Char('b')) == "invalid" &&
        draft.addEntry(QString(64, QLatin1Char('a')) + QStringLiteral(".test")) == "invalid",
        "oversize host or label was admitted");
    const QString urlStart = QStringLiteral("https://long-url.test/");
    const QString longestUrl = urlStart + QString(InverseSplitDraft::MaximumInputLength - urlStart.size(), QLatin1Char('x'));
    expect(draft.addEntry(longestUrl).isEmpty() && draft.entries().back() == "long-url.test" &&
        draft.addEntry(longestUrl + QLatin1Char('x')) == "invalid" &&
        draft.previewDestination(longestUrl) == "vpn" && draft.previewDestination(longestUrl + QLatin1Char('x')) == "invalid",
        "input length bound or URL data stripping was incorrect");
    for (int index = 2; index < InverseSplitDraft::MaximumEntries; ++index)
        expect(draft.addEntry(QStringLiteral("host%1.test").arg(index)).isEmpty(), "list filled before its documented limit");
    expect(draft.entries().size() == InverseSplitDraft::MaximumEntries && draft.addEntry("overflow.test") == "limit" &&
        draft.addEntry("HOST2.TEST") == "duplicate", "entry limit or duplicate precedence was incorrect");
    InverseSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.entries() == draft.entries(), "maximum list did not round trip");
    expect(draft.removeEntry(-1) == "index" && draft.removeEntry(InverseSplitDraft::MaximumEntries) == "index" &&
        draft.removeEntry(0).isEmpty() && draft.addEntry("replacement.test").isEmpty(),
        "removal indexes or recovered list capacity were incorrect");
}

void removalAndClearLeaveOtherSettingsIntact()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    {
        QSettings settings(file, QSettings::IniFormat);
        settings.setValue("splitTunnel/enabled", true);
        settings.setValue("splitTunnel/entries", QStringList{"8.8.8.8", "example.test"});
        settings.setValue("splitTunnel/applicationDraftV1", "other draft");
        settings.setValue("other/preference", "unchanged");
        settings.sync();
    }
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    int changes = 0;
    QObject::connect(&draft, &InverseSplitDraft::changed, [&] { ++changes; });
    expect(draft.removeEntry(0) == "index" && changes == 0 && !stored(file).isValid(),
        "invalid removal persisted an absent draft");
    expect(draft.addEntry("first.test").isEmpty() && draft.addEntry("second.test").isEmpty() &&
        draft.removeEntry(0).isEmpty() && draft.entries() == QStringList{"second.test"} && changes == 3,
        "successful removal targeted the wrong entry or emitted incorrect signals");
    expect(draft.clear().isEmpty() && draft.entries().isEmpty() && !draft.invalidStoredDraft() && changes == 4 &&
        draft.previewDestination("second.test") == "direct" && draft.clear().isEmpty() && changes == 4,
        "explicit clear did not restore a stable empty inverse draft");
    InverseSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.entries().isEmpty(), "cleared draft did not persist");
    QSettings settings(file, QSettings::IniFormat);
    expect(settings.value("splitTunnel/enabled").toBool() &&
        settings.value("splitTunnel/entries").toStringList() == QStringList{"8.8.8.8", "example.test"} &&
        settings.value("splitTunnel/applicationDraftV1").toString() == "other draft" &&
        settings.value("other/preference").toString() == "unchanged",
        "inverse draft edits changed active exclusions, application draft or unrelated preferences");
}

void malformedStorageIsRejectedAsAWholeAndPreservedUntilClear()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "isolated malformed inverse directory is unavailable");
    QJsonArray tooMany;
    for (int index = 0; index <= InverseSplitDraft::MaximumEntries; ++index)
        tooMany.append(QStringLiteral("host%1.test").arg(index));
    const std::vector<QVariant> malformed{
        QVariant(1), QVariant(true), QVariant(QByteArray("[1,[]]")), QVariant(QStringList{"example.test"}),
        QString(), QStringLiteral("[broken"), QStringLiteral("[]"), QStringLiteral("null"), QStringLiteral("{}"),
        QStringLiteral("[1]"), QStringLiteral("[1,[],false]"), encoded(QJsonArray{}, 2),
        encoded(QJsonArray{}, "1"), encoded(QJsonArray{}, true), encoded(QJsonArray{}, 1.5),
        encoded("example.test"), encoded(QJsonValue::Null), encoded(QJsonArray{1}),
        encoded(QJsonArray{"good.test", "127.0.0.1"}), encoded(QJsonArray{"good.test", "bad..test"}),
        encoded(QJsonArray{"good.test", "good.test"}), encoded(QJsonArray{"EXAMPLE.test"}),
        encoded(QJsonArray{"https://example.test/path"}), encoded(QJsonArray{QStringLiteral("пример.рф")}),
        encoded(QJsonArray{"8.8.8.9/24"}), encoded(QJsonArray{"9.9.9.9/32"}),
        encoded(QJsonArray{"2001:DB8::1"}), encoded(tooMany),
        QStringLiteral("[1,[\"example\\ud800.test\"]]"),
        QStringLiteral("[1,[\"example\\ud83d\\ude00.test\"]]"),
        QStringLiteral("{\"version\":1,\"entries\":[]}"),
        QStringLiteral("[1,{\"entries\":[],\"entries\":[\"good.test\"]}]"),
        QString(64 * 1024 + 1, QLatin1Char(' '))};
    int index = 0;
    for (const auto& value : malformed) {
        const auto file = directory.filePath(QStringLiteral("malformed-%1.ini").arg(index++));
        store(file, value);
        const QVariant before = stored(file);
        InverseSplitDraft draft(file);
        expect(draft.invalidStoredDraft() && draft.entries().isEmpty() && !draft.routingAvailable(),
            "malformed or unknown stored draft was partially admitted");
        int changes = 0;
        QObject::connect(&draft, &InverseSplitDraft::changed, [&] { ++changes; });
        if (draft.editable()) {
            expect(draft.addEntry("example.test") == "corrupt" && draft.removeEntry(0) == "corrupt" &&
                draft.previewDestination("example.test") == "corrupt" && changes == 0,
                "corrupt draft was editable or provided a misleading preview");
        }
        expect(stored(file) == before, "reading or rejected editing rewrote malformed storage");
        if (draft.editable()) {
            expect(draft.clear().isEmpty() && !draft.invalidStoredDraft() && draft.entries().isEmpty() && changes == 1 &&
                draft.previewDestination("example.test") == "direct", "explicit clear failed to repair malformed storage");
            InverseSplitDraft reloaded(file);
            expect(!reloaded.invalidStoredDraft() && reloaded.entries().isEmpty(), "explicit repair failed to persist");
        }
    }
}

void failedWritesPreserveMemoryAndRetryCannotPublishFailedCandidate()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "isolated failed-write inverse directory is unavailable");
    const auto parent = directory.filePath("storage-parent");
    expect(QDir().mkdir(parent), "isolated inverse storage parent could not be created");
    const auto file = parent + "/settings.ini";
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    expect(draft.addEntry("original.test").isEmpty(), "initial inverse storage fixture was not saved");
    QFile original(file);
    expect(original.open(QIODevice::ReadOnly), "isolated original settings could not be read");
    const QByteArray originalBytes = original.readAll();
    original.close();
    expect(QFile::remove(file) && QDir().rmdir(parent), "isolated storage parent could not be replaced");
    QFile blocker(parent);
    expect(blocker.open(QIODevice::WriteOnly), "isolated non-directory storage blocker could not be created");
    blocker.write("fixture");
    blocker.close();
    int changes = 0;
    QObject::connect(&draft, &InverseSplitDraft::changed, [&] { ++changes; });
    expect(draft.addEntry("candidate.test") == "storage" && draft.removeEntry(0) == "storage" &&
        draft.clear() == "storage", "unwritable inverse storage reported successful edits");
    expect(changes == 0 && draft.entries() == QStringList{"original.test"} && !draft.invalidStoredDraft() &&
        draft.previewDestination("original.test") == "vpn" && draft.previewDestination("candidate.test") == "direct" &&
        !draft.routingAvailable(), "failed persistence published candidate memory or preview state");
    expect(QFile::remove(parent) && QDir().mkdir(parent), "isolated settings parent could not be restored");
    QFile restored(file);
    expect(restored.open(QIODevice::WriteOnly) && restored.write(originalBytes) == originalBytes.size(),
        "isolated original settings bytes could not be restored");
    restored.close();
    expect(draft.addEntry("retry.test").isEmpty() && changes == 1, "storage error prevented successful retry");
    InverseSplitDraft reloaded(file);
    expect(!reloaded.invalidStoredDraft() && reloaded.entries() == QStringList{"original.test", "retry.test"},
        "failed candidate escaped through a later settings sync");
}

void publicationRejectsReentrantEditsUntilPersistenceCompletes()
{
    QTemporaryDir directory;
    const auto file = fixtureFile(directory);
    InverseSplitDraft draft(file);
    if (!draft.editable()) return;
    int pendingChanges = 0;
    bool pendingAtPublication = false;
    QString nestedAdd, nestedRemove, nestedClear;
    QObject::connect(&draft, &InverseSplitDraft::mutationPendingChanged, [&] { ++pendingChanges; });
    QObject::connect(&draft, &InverseSplitDraft::changed, [&] {
        pendingAtPublication = draft.mutationPending();
        nestedAdd = draft.addEntry("other.test");
        nestedRemove = draft.removeEntry(0);
        nestedClear = draft.clear();
    });
    expect(draft.addEntry("original.test").isEmpty() && pendingAtPublication &&
        nestedAdd == "busy" && nestedRemove == "busy" && nestedClear == "busy" &&
        !draft.mutationPending() && pendingChanges == 2,
        "inverse publication admitted a competing mutation before its transaction completed");
    InverseSplitDraft reloaded(file);
    expect(reloaded.entries() == QStringList{"original.test"} && reloaded.entries() == draft.entries(),
        "reentrant publication changed the persisted or visible inverse candidate");
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"new draft is inactive and empty preview defaults direct", newDraftIsInactiveReadOnlyAndDefaultsToDirect},
        {"canonical entries persist without activation", canonicalEntriesRoundTripWithoutActivation},
        {"ambiguous syntax is rejected without writes", ambiguousAndUnsafeInputsAreRejectedWithoutWrites},
        {"reserved ranges and overlapping networks are rejected", reservedAddressRangesAndOverlappingNetworksAreRejected},
        {"offline preview respects domain boundaries and address families", previewUsesDomainBoundariesAndAddressFamiliesWithoutDns},
        {"host input and entry limits", limitsApplyBeforeMutationAndRemovalFreesCapacity},
        {"removal and clear preserve other settings", removalAndClearLeaveOtherSettingsIntact},
        {"malformed storage remains untouched until clear", malformedStorageIsRejectedAsAWholeAndPreservedUntilClear},
        {"failed writes preserve state and can retry", failedWritesPreserveMemoryAndRetryCannotPublishFailedCandidate},
        {"publication holds the inverse mutation gate", publicationRejectsReentrantEditsUntilPersistenceCompletes},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
