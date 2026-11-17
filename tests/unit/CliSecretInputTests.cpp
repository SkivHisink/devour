#include "cli/SecretInput.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include <iostream>
#include <stdexcept>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {
using namespace devour::cli;
using devour::control::ControlError;
constexpr qsizetype Maximum = devour::control::MaximumSecretInputBytes;
int assertions = 0;

void expect(bool condition, const char* message)
{
    ++assertions;
    if (!condition) throw std::runtime_error(message);
}

SecretInputResult readBytes(QByteArray bytes)
{
    QBuffer stream(&bytes);
    stream.open(QIODevice::ReadOnly);
    return readSecretStream(stream);
}

class BrokenDevice final : public QIODevice {
public:
    BrokenDevice() { open(QIODevice::ReadOnly); }
    bool isSequential() const override { return true; }
protected:
    qint64 readData(char*, qint64) override { return -1; }
    qint64 writeData(const char*, qint64) override { return -1; }
};

#ifdef _WIN32
QString currentUserSid()
{
    HANDLE token = nullptr;
    expect(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token), "synthetic file owner token unavailable");
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    QByteArray data(static_cast<qsizetype>(needed), '\0');
    const BOOL queried = GetTokenInformation(token, TokenUser, data.data(), needed, &needed);
    CloseHandle(token);
    expect(queried, "synthetic file owner unavailable");
    LPWSTR text = nullptr;
    expect(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid, &text),
        "synthetic owner conversion failed");
    const QString result = QString::fromWCharArray(text);
    LocalFree(text);
    return result;
}

void writeFixture(const QString& path, const QByteArray& data, const QString& dacl)
{
    const QString owner = currentUserSid();
    const QString sddl = QStringLiteral("O:") + owner
        + (dacl.contains(QStringLiteral("%1")) ? dacl.arg(owner) : dacl);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(reinterpret_cast<LPCWSTR>(sddl.utf16()),
        SDDL_REVISION_1, &descriptor, nullptr), "synthetic descriptor failed");
    PACL requestedAcl = nullptr;
    BOOL aclPresent = FALSE;
    BOOL aclDefaulted = FALSE;
    SECURITY_DESCRIPTOR_CONTROL requestedControl{};
    DWORD descriptorRevision = 0;
    expect(GetSecurityDescriptorDacl(descriptor, &aclPresent, &requestedAcl, &aclDefaulted) && aclPresent
        && GetSecurityDescriptorControl(descriptor, &requestedControl, &descriptorRevision),
        "synthetic descriptor DACL unavailable");
    // Object creation may resolve security inheritance. Apply the intended
    // protection state explicitly, then inspect the actual created handle.
    // Keep a NULL DACL protected so inheritance cannot turn it into a real ACL.
    const bool requestedNull = requestedAcl == nullptr;
    const bool protectedAcl = (requestedControl & SE_DACL_PROTECTED) || requestedNull;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const HANDLE file = CreateFileW(reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(path).utf16()),
        GENERIC_WRITE | WRITE_DAC | READ_CONTROL, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(file != INVALID_HANDLE_VALUE, "synthetic fixture create failed");
    const DWORD securityResult = SetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION
        | (protectedAcl ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION),
        nullptr, nullptr, requestedAcl, nullptr);
    LocalFree(descriptor);
    expect(securityResult == ERROR_SUCCESS, "synthetic fixture protection state apply failed");
    PSECURITY_DESCRIPTOR actualDescriptor = nullptr;
    PACL actualAcl = nullptr;
    expect(GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
        &actualAcl, nullptr, &actualDescriptor) == ERROR_SUCCESS, "synthetic fixture DACL query failed");
    SECURITY_DESCRIPTOR_CONTROL actualControl{};
    const bool queriedControl = GetSecurityDescriptorControl(actualDescriptor, &actualControl, &descriptorRevision);
    const bool actualProtected = (actualControl & SE_DACL_PROTECTED) != 0;
    const bool actualNull = actualAcl == nullptr;
    LocalFree(actualDescriptor);
    expect(queriedControl && actualProtected == protectedAcl,
        "synthetic fixture did not establish requested DACL protection state");
    expect(actualNull == requestedNull, "synthetic fixture did not establish requested NULL DACL state");
    DWORD count = 0;
    const BOOL written = WriteFile(file, data.constData(), static_cast<DWORD>(data.size()), &count, nullptr);
    CloseHandle(file);
    expect(written && count == static_cast<DWORD>(data.size()), "synthetic fixture write failed");
}

void writePrivateFixture(const QString& path, const QByteArray& bytes)
{
    writeFixture(path, bytes, QStringLiteral("D:P(A;;FA;;;%1)(A;;FA;;;SY)(A;;FA;;;BA)"));
}

class StdinFixture {
public:
    explicit StdinFixture(const QByteArray& bytes) : original_(GetStdHandle(STD_INPUT_HANDLE))
    {
        HANDLE writer = nullptr;
        expect(CreatePipe(&reader_, &writer, nullptr, 0), "synthetic stdin pipe failed");
        DWORD written = 0;
        const BOOL okay = WriteFile(writer, bytes.constData(), static_cast<DWORD>(bytes.size()), &written, nullptr);
        CloseHandle(writer);
        expect(okay && written == static_cast<DWORD>(bytes.size()), "synthetic stdin write failed");
        expect(SetStdHandle(STD_INPUT_HANDLE, reader_), "synthetic stdin selection failed");
    }
    ~StdinFixture() { SetStdHandle(STD_INPUT_HANDLE, original_); CloseHandle(reader_); }
    DWORD available() const
    {
        DWORD available = 0;
        expect(PeekNamedPipe(reader_, nullptr, 0, nullptr, &available, nullptr), "synthetic stdin peek failed");
        return available;
    }
private:
    HANDLE original_;
    HANDLE reader_{INVALID_HANDLE_VALUE};
};
#else
void writePrivateFixture(const QString& path, const QByteArray& bytes)
{
    const QByteArray name = QFile::encodeName(path);
    const int file = open(name.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    expect(file >= 0, "synthetic fixture create failed");
    const auto count = write(file, bytes.constData(), static_cast<size_t>(bytes.size()));
    close(file);
    expect(count == bytes.size(), "synthetic fixture write failed");
}

class StdinFixture {
public:
    explicit StdinFixture(const QByteArray& bytes)
    {
        original_ = dup(STDIN_FILENO);
        int pipeDescriptors[2]{};
        expect(original_ >= 0 && pipe(pipeDescriptors) == 0, "synthetic stdin pipe failed");
        const auto written = write(pipeDescriptors[1], bytes.constData(), static_cast<size_t>(bytes.size()));
        close(pipeDescriptors[1]);
        expect(written == bytes.size(), "synthetic stdin write failed");
        expect(dup2(pipeDescriptors[0], STDIN_FILENO) >= 0, "synthetic stdin selection failed");
        close(pipeDescriptors[0]);
    }
    ~StdinFixture() { dup2(original_, STDIN_FILENO); close(original_); }
private:
    int original_{-1};
};
#endif

void streamTests()
{
    const QByteArray canary("fixture-only-canary-71");
    auto input = readBytes(canary);
    expect(input.ok() && input.input.bytes() == canary && input.errorId.isEmpty(), "bounded input changed synthetic bytes");
    auto moved = std::move(input.input);
    expect(input.input.empty() && moved.bytes() == canary, "private input move did not transfer ownership");
    moved.clear();
    expect(moved.empty(), "private input clear retained accessible bytes");
    expect(readBytes({}).error == ControlError::InvalidRequest, "empty input accepted");
    expect(readBytes(QByteArray(Maximum, 'x')).ok(), "exact 64 KiB bound refused");
    QByteArray large(Maximum + 100, 'x');
    QBuffer stream(&large);
    stream.open(QIODevice::ReadOnly);
    auto overflow = readSecretStream(stream);
    expect(overflow.error == ControlError::InvalidRequest && overflow.input.empty()
        && overflow.errorId == QStringLiteral("secret_input_too_large"), "oversized input was accepted or exposed");
    expect(stream.pos() == Maximum + 1, "oversized stream read exceeded detection bound");
    expect(!readBytes(QByteArray("a\0b", 3)).ok(), "NUL input accepted");
    expect(!readBytes(QByteArray::fromHex("c080")).ok(), "overlong UTF-8 accepted");
    expect(!readBytes(QByteArray::fromHex("eda080")).ok(), "UTF-8 surrogate accepted");
    expect(!readBytes(QByteArray::fromHex("f4908080")).ok(), "UTF-8 above Unicode maximum accepted");
    expect(!readBytes(QByteArray::fromHex("e282")).ok(), "truncated UTF-8 accepted");
    const auto unicode = QString::fromUtf8("Синтетический ввод 😀\nвторая строка\n").toUtf8();
    expect(readBytes(unicode).input.bytes() == unicode, "valid Unicode or multiline input changed");
    QBuffer closed;
    expect(!readSecretStream(closed).ok(), "closed device accepted");
    BrokenDevice broken;
    const auto failed = readSecretStream(broken);
    expect(failed.error == ControlError::OperationalFailure && failed.input.empty()
        && !failed.errorId.contains(QString::fromLatin1(canary)), "read error exposed synthetic bytes");
}

void sourceTests(const QString& directory)
{
    const QByteArray canary("fixture-only-canary-92");
    const QString safe = directory + QStringLiteral("/input-a.dat");
    writePrivateFixture(safe, canary);
    auto readFile = [&](const QString& path) {
        return readSecretInput({SecretInputSource::ProtectedFile, path, {}});
    };
    const auto allowed = readFile(safe);
    expect(allowed.ok() && allowed.input.bytes() == canary, "protected synthetic file refused or changed");
    expect(readFile(directory).error == ControlError::PolicyDenied, "directory input accepted");
    expect(readFile(directory + QStringLiteral("/missing.dat")).error == ControlError::PolicyDenied,
        "missing file did not fail closed");
    expect(readFile(QStringLiteral("x") + QChar::Null + QStringLiteral("y")).error == ControlError::InvalidRequest,
        "embedded path NUL accepted");
    const QString tooLarge = directory + QStringLiteral("/input-large.dat");
    writePrivateFixture(tooLarge, QByteArray(Maximum + 1, 'x'));
    expect(readFile(tooLarge).errorId == QStringLiteral("secret_input_too_large"), "oversized protected file accepted");
    const QString broad = directory + QStringLiteral("/input-wide.dat");
#ifdef _WIN32
    writeFixture(broad, canary, QStringLiteral("D:P(A;;FA;;;%1)(A;;FR;;;WD)"));
    const HANDLE concurrentWriter = CreateFileW(reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(safe).utf16()),
        GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(concurrentWriter != INVALID_HANDLE_VALUE, "synthetic writer open failed");
    const auto contested = readFile(safe);
    CloseHandle(concurrentWriter);
    expect(contested.error == ControlError::PolicyDenied && contested.input.empty(),
        "concurrent writer was allowed during protected read");
    const QString inherited = directory + QStringLiteral("/input-inherited.dat");
    writeFixture(inherited, canary, QStringLiteral("D:(A;;FA;;;%1)"));
    expect(readFile(inherited).error == ControlError::PolicyDenied, "unprotected DACL accepted");
    const QString nullAcl = directory + QStringLiteral("/input-null.dat");
    writeFixture(nullAcl, canary, QStringLiteral("D:NO_ACCESS_CONTROL"));
    expect(readFile(nullAcl).error == ControlError::PolicyDenied, "NULL DACL accepted");
    const QString hardLink = directory + QStringLiteral("/input-link.dat");
    expect(CreateHardLinkW(reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(hardLink).utf16()),
        reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(safe).utf16()), nullptr), "synthetic hardlink failed");
    expect(readFile(safe).error == ControlError::PolicyDenied && readFile(hardLink).error == ControlError::PolicyDenied,
        "multiply-linked input accepted");
    const QString symbolic = directory + QStringLiteral("/input-symbolic.dat");
    if (CreateSymbolicLinkW(reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(symbolic).utf16()),
            reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(broad).utf16()), 0x2)) {
        expect(readFile(symbolic).error == ControlError::PolicyDenied, "reparse-point input accepted");
    } else {
        std::cout << "CliSecretInputTests: symlink creation NOT_EXECUTED (host privilege/developer-mode policy)\n";
    }
#else
    writePrivateFixture(broad, canary);
    expect(chmod(QFile::encodeName(broad).constData(), 0644) == 0, "synthetic permissions change failed");
    const QString fifo = directory + QStringLiteral("/input-fifo.dat");
    expect(mkfifo(QFile::encodeName(fifo).constData(), 0600) == 0, "synthetic FIFO create failed");
    expect(readFile(fifo).error == ControlError::PolicyDenied, "FIFO input accepted or blocked");
    const QString hardLink = directory + QStringLiteral("/input-link.dat");
    expect(link(QFile::encodeName(safe).constData(), QFile::encodeName(hardLink).constData()) == 0,
        "synthetic hardlink failed");
    expect(readFile(safe).error == ControlError::PolicyDenied, "multiply-linked input accepted");
    const QString symbolic = directory + QStringLiteral("/input-symbolic.dat");
    expect(symlink(QFile::encodeName(broad).constData(), QFile::encodeName(symbolic).constData()) == 0,
        "synthetic symbolic link failed");
    expect(readFile(symbolic).error == ControlError::PolicyDenied, "symbolic input accepted");
#endif
    const auto unsafe = readFile(broad);
    expect(unsafe.error == ControlError::PolicyDenied && unsafe.input.empty()
        && unsafe.errorId == QStringLiteral("secret_input_unsafe_file"), "world-readable file accepted or disclosed");
    if (terminalInputAvailable()) {
        const auto terminalStdin = readSecretInput({SecretInputSource::Stdin, {}, {}});
        expect(terminalStdin.error == ControlError::InvalidRequest && terminalStdin.input.empty()
            && terminalStdin.errorId == QStringLiteral("secret_input_stdin_requires_pipe"),
            "explicit stdin bypassed private terminal prompt");
    } else {
        std::cout << "CliSecretInputTests: terminal stdin refusal NOT_EXECUTED (redirected runner)\n";
    }
    {
        StdinFixture redirected(canary);
        expect(!terminalInputAvailable(), "redirected stdin treated as a terminal");
        const auto refused = readSecretInput({SecretInputSource::Prompt, {}, QStringLiteral("Must not be printed")});
        expect(refused.errorId == QStringLiteral("secret_input_requires_terminal") && refused.input.empty(),
            "noninteractive prompt was attempted");
#ifdef _WIN32
        expect(redirected.available() == static_cast<DWORD>(canary.size()), "refused prompt consumed stdin");
#endif
        const auto explicitStdin = readSecretInput({SecretInputSource::Stdin, {}, {}});
        expect(explicitStdin.ok() && explicitStdin.input.bytes() == canary,
            "explicit stdin failed or refused prompt consumed input");
    }
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    try {
        // Synthetic input files use the caller's test-owned TEMP/TMP root.
        QTemporaryDir directory(QDir::tempPath() + QStringLiteral("/cli-input-tests-XXXXXX"));
        expect(directory.isValid(), "build-local synthetic fixture directory unavailable");
        streamTests();
        sourceTests(directory.path());
        std::cout << "CliSecretInputTests: PASS (" << assertions << " assertions; synthetic input only)\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "CliSecretInputTests: FAIL: " << error.what() << '\n';
        return 1;
    }
}
