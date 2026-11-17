#include "cli/SecretInput.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QIODevice>
#include <QStringList>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <memory>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace devour::cli {
namespace {
using control::ControlError;
constexpr qsizetype Maximum = control::MaximumSecretInputBytes;

void scrub(char* bytes, qsizetype size)
{
    volatile char* destination = bytes;
    while (size-- > 0) *destination++ = 0;
}

SecretInputResult failure(ControlError error, const char* id)
{
    return {{}, error, QString::fromLatin1(id)};
}

// Validate UTF-8 without converting private input into a second string buffer.
bool strictUtf8(const QByteArray& bytes)
{
    const auto* data = reinterpret_cast<const unsigned char*>(bytes.constData());
    for (qsizetype index = 0; index < bytes.size();) {
        const unsigned char lead = data[index++];
        if (lead == 0) return false;
        if (lead < 0x80) continue;
        unsigned int code = 0;
        int continuation = 0;
        unsigned int minimum = 0;
        if (lead >= 0xc2 && lead <= 0xdf) { code = lead & 0x1f; continuation = 1; minimum = 0x80; }
        else if (lead >= 0xe0 && lead <= 0xef) { code = lead & 0x0f; continuation = 2; minimum = 0x800; }
        else if (lead >= 0xf0 && lead <= 0xf4) { code = lead & 0x07; continuation = 3; minimum = 0x10000; }
        else return false;
        if (bytes.size() - index < continuation) return false;
        while (continuation-- > 0) {
            const auto next = data[index++];
            if ((next & 0xc0) != 0x80) return false;
            code = (code << 6) | (next & 0x3f);
        }
        if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false;
    }
    return true;
}

SecretInputResult validate(control::SensitiveInput input)
{
    if (input.empty()) return failure(ControlError::InvalidRequest, "secret_input_empty");
    if (input.bytes().size() > Maximum) return failure(ControlError::InvalidRequest, "secret_input_too_large");
    if (!strictUtf8(input.bytes())) return failure(ControlError::InvalidRequest, "secret_input_invalid_utf8");
    return {std::move(input), ControlError::None, {}};
}

template<typename Reader>
SecretInputResult readBounded(Reader&& read)
{
    // Allocate once. Failures scrub the complete allocation, including the byte
    // used to detect overflow. No grow/reallocation retains an earlier copy.
    QByteArray bytes(Maximum + 1, '\0');
    qsizetype used = 0;
    while (used <= Maximum) {
        const auto count = read(bytes.data() + used, Maximum + 1 - used);
        if (count < 0 || count > Maximum + 1 - used) {
            scrub(bytes.data(), bytes.size());
            return failure(ControlError::OperationalFailure, "secret_input_read_failed");
        }
        if (count == 0) break;
        used += count;
    }
    if (used > Maximum) {
        scrub(bytes.data(), bytes.size());
        return failure(ControlError::InvalidRequest, "secret_input_too_large");
    }
    bytes.resize(used);
    return validate(control::SensitiveInput(std::move(bytes)));
}

bool writePrompt(const QString& prompt)
{
    // The prompt is UI text, never private input. Keep it out of stdout/JSON.
    const QByteArray bytes = prompt.toUtf8();
    return std::fwrite(bytes.constData(), 1, static_cast<size_t>(bytes.size()), stderr)
        == static_cast<size_t>(bytes.size()) && std::fflush(stderr) == 0;
}

#ifdef _WIN32
class Handle {
public:
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) : value_(value) {}
    ~Handle() { if (valid()) CloseHandle(value_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept
    {
        if (this != &other) { if (valid()) CloseHandle(value_); value_ = std::exchange(other.value_, INVALID_HANDLE_VALUE); }
        return *this;
    }
    HANDLE get() const { return value_; }
    bool valid() const { return value_ != INVALID_HANDLE_VALUE && value_ != nullptr; }
private:
    HANDLE value_;
};

struct SecurityDeleter { void operator()(void* value) const { if (value) LocalFree(value); } };

bool safeHandle(HANDLE handle, bool directory)
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &info)
        && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        && ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory
        && (directory || info.nNumberOfLinks == 1);
}

bool privateAcl(HANDLE handle)
{
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) return false;
    const Handle token(rawToken);
    DWORD required = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &required);
    if (required == 0 || required > 65536) return false;
    std::vector<unsigned char> tokenBytes(required);
    if (!GetTokenInformation(token.get(), TokenUser, tokenBytes.data(), required, &required)) return false;
    PSID currentSid = reinterpret_cast<const TOKEN_USER*>(tokenBytes.data())->User.Sid;
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &acl, nullptr, &raw) != ERROR_SUCCESS) return false;
    const std::unique_ptr<void, SecurityDeleter> security(raw);
    if (!owner || !IsValidSid(owner) || !EqualSid(owner, currentSid) || !acl || !IsValidAcl(acl)
        || acl->AceCount == 0) return false;
    SECURITY_DESCRIPTOR_CONTROL flags{};
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(raw, &flags, &revision) || !(flags & SE_DACL_PROTECTED)) return false;
    for (DWORD index = 0; index < acl->AceCount; ++index) {
        void* rawAce = nullptr;
        if (!GetAce(acl, index, &rawAce)) return false;
        const auto* header = static_cast<const ACE_HEADER*>(rawAce);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERITED_ACE)) return false;
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
        PSID trustee = const_cast<DWORD*>(&ace->SidStart);
        if (!IsValidSid(trustee) || (!EqualSid(trustee, currentSid)
            && !IsWellKnownSid(trustee, WinLocalSystemSid)
            && !IsWellKnownSid(trustee, WinBuiltinAdministratorsSid))) return false;
    }
    return true;
}

SecretInputResult readProtectedFile(const QString& suppliedPath)
{
    if (suppliedPath.isEmpty() || suppliedPath.contains(QChar::Null))
        return failure(ControlError::InvalidRequest, "secret_input_invalid_path");
    const QString path = QDir::toNativeSeparators(QDir::cleanPath(QFileInfo(suppliedPath).absoluteFilePath()));
    // Local drive paths only: reject UNC/devices/alternate data streams.
    if (path.size() < 4 || !path[0].isLetter() || path[1] != QLatin1Char(':') || path[2] != QLatin1Char('\\')
        || path.indexOf(QLatin1Char(':'), 2) >= 0)
        return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    const QString root = path.left(3);
    if (GetDriveTypeW(reinterpret_cast<LPCWSTR>(root.utf16())) != DRIVE_FIXED)
        return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    std::vector<Handle> ancestors;
    auto holdDirectory = [&](const QString& directory) {
        Handle handle(CreateFileW(reinterpret_cast<LPCWSTR>(directory.utf16()), FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!handle.valid() || !safeHandle(handle.get(), true)) return false;
        ancestors.push_back(std::move(handle));
        return true;
    };
    if (!holdDirectory(root)) return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    for (qsizetype separator = path.indexOf(QLatin1Char('\\'), 3); separator >= 0;
         separator = path.indexOf(QLatin1Char('\\'), separator + 1)) {
        if (!holdDirectory(path.left(separator))) return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    }
    // No write/delete sharing: validation and reads cannot race another writer.
    const Handle file(CreateFileW(reinterpret_cast<LPCWSTR>(path.utf16()), GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file.valid() || !safeHandle(file.get(), false) || !privateAcl(file.get()))
        return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size) || size.QuadPart < 0)
        return failure(ControlError::OperationalFailure, "secret_input_read_failed");
    if (size.QuadPart > Maximum) return failure(ControlError::InvalidRequest, "secret_input_too_large");
    return readBounded([&](char* destination, qsizetype available) -> qint64 {
        DWORD count = 0;
        if (!ReadFile(file.get(), destination, static_cast<DWORD>(available), &count, nullptr)) return -1;
        return count;
    });
}

class PrivateTerminal {
public:
    PrivateTerminal() : input_(GetStdHandle(STD_INPUT_HANDLE))
    {
        if (!GetConsoleMode(input_, &saved_)) return;
        // Receive Ctrl+C immediately as input so cancellation passes through
        // the RAII restore. Native editing is replaced by bounded local editing.
        const DWORD mode = saved_ & ~(ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT
            | ENABLE_LINE_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
        active_ = SetConsoleMode(input_, mode) != FALSE;
    }
    ~PrivateTerminal() { if (active_) { FlushConsoleInputBuffer(input_); SetConsoleMode(input_, saved_); } }
    bool active() const { return active_; }
    bool restore()
    {
        if (!active_) return false;
        FlushConsoleInputBuffer(input_);
        if (!SetConsoleMode(input_, saved_)) return false;
        active_ = false;
        return true;
    }
    HANDLE input() const { return input_; }
private:
    HANDLE input_;
    DWORD saved_{};
    bool active_{false};
};

SecretInputResult readPrompt(const QString& prompt)
{
    if (!terminalInputAvailable()) return failure(ControlError::InvalidRequest, "secret_input_requires_terminal");
    PrivateTerminal terminal;
    if (!terminal.active()) return failure(ControlError::PolicyDenied, "secret_input_echo_off_failed");
    if (!writePrompt(prompt)) return failure(ControlError::OperationalFailure, "secret_input_prompt_failed");
    struct WideBuffer {
        std::array<wchar_t, static_cast<size_t>(Maximum) + 2> data{};
        ~WideBuffer() { SecureZeroMemory(data.data(), data.size() * sizeof(wchar_t)); }
    } buffer;
    size_t used = 0;
    bool complete = false;
    while (used <= static_cast<size_t>(Maximum) && !complete) {
        DWORD count = 0;
        if (!ReadConsoleW(terminal.input(), buffer.data.data() + used, 1, &count, nullptr) || count != 1)
            return failure(ControlError::InvalidRequest, "secret_input_cancelled");
        const auto character = buffer.data[used];
        if (character == 3 || character == 4 || character == 26)
            return failure(ControlError::InvalidRequest, "secret_input_cancelled");
        if (character == L'\n' || character == L'\r') {
            buffer.data[used] = 0;
            complete = true;
        } else if (character == L'\b' || character == 0x7f) {
            buffer.data[used] = 0;
            if (used > 0) {
                const auto removed = buffer.data[--used];
                buffer.data[used] = 0;
                if (removed >= 0xdc00 && removed <= 0xdfff && used > 0
                    && buffer.data[used - 1] >= 0xd800 && buffer.data[used - 1] <= 0xdbff) {
                    buffer.data[--used] = 0;
                }
            }
        } else ++used;
    }
    if (!terminal.restore()) return failure(ControlError::PolicyDenied, "secret_input_restore_failed");
    std::fputc('\n', stderr);
    if (!complete || used > static_cast<size_t>(Maximum))
        return failure(ControlError::InvalidRequest, "secret_input_too_large");
    if (used == 0) return failure(ControlError::InvalidRequest, "secret_input_empty");
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, buffer.data.data(),
        static_cast<int>(used), nullptr, 0, nullptr, nullptr);
    if (required <= 0 || required > Maximum)
        return failure(ControlError::InvalidRequest, required > Maximum ? "secret_input_too_large" : "secret_input_invalid_utf8");
    QByteArray bytes(required, '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, buffer.data.data(), static_cast<int>(used),
            bytes.data(), required, nullptr, nullptr) != required) {
        scrub(bytes.data(), bytes.size());
        return failure(ControlError::InvalidRequest, "secret_input_invalid_utf8");
    }
    return validate(control::SensitiveInput(std::move(bytes)));
}
#else
class Descriptor {
public:
    explicit Descriptor(int value = -1) : value_(value) {}
    ~Descriptor() { if (value_ >= 0) close(value_); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    int get() const { return value_; }
private:
    int value_;
};

SecretInputResult readProtectedFile(const QString& suppliedPath)
{
    if (suppliedPath.isEmpty() || suppliedPath.contains(QChar::Null))
        return failure(ControlError::InvalidRequest, "secret_input_invalid_path");
    const QString path = QDir::cleanPath(QFileInfo(suppliedPath).absoluteFilePath());
    const QStringList components = path.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (components.isEmpty()) return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    std::vector<Descriptor> ancestors;
    ancestors.emplace_back(open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (ancestors.back().get() < 0) return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    for (qsizetype index = 0; index + 1 < components.size(); ++index) {
        const QByteArray name = QFile::encodeName(components[index]);
        const int next = openat(ancestors.back().get(), name.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
        ancestors.emplace_back(next);
    }
    const QByteArray name = QFile::encodeName(components.back());
    const Descriptor file(openat(ancestors.back().get(), name.constData(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    struct stat before{};
    if (file.get() < 0 || fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode)
        || before.st_uid != geteuid() || before.st_nlink != 1 || (before.st_mode & 0077) != 0)
        return failure(ControlError::PolicyDenied, "secret_input_unsafe_file");
    if (before.st_size < 0 || before.st_size > Maximum)
        return failure(ControlError::InvalidRequest, "secret_input_too_large");
    auto result = readBounded([&](char* destination, qsizetype available) -> qint64 {
        ssize_t count;
        do { count = read(file.get(), destination, static_cast<size_t>(available)); } while (count < 0 && errno == EINTR);
        return count;
    });
    struct stat after{};
    if (fstat(file.get(), &after) != 0 || after.st_uid != before.st_uid || after.st_mode != before.st_mode
        || after.st_nlink != 1 || after.st_size != before.st_size || after.st_mtime != before.st_mtime
        || after.st_ctime != before.st_ctime)
        return failure(ControlError::PolicyDenied, "secret_input_file_changed");
    return result;
}

class PrivateTerminal {
public:
    PrivateTerminal()
    {
        if (tcgetattr(STDIN_FILENO, &saved_) != 0) return;
        termios mode = saved_;
        // Noncanonical mode avoids the kernel's much smaller canonical line
        // limit silently truncating a pasted value before our 64 KiB bound.
        mode.c_lflag &= ~(ECHO | ECHONL | ISIG | ICANON | IEXTEN);
        mode.c_iflag &= ~IXON;
        mode.c_cc[VMIN] = 1;
        mode.c_cc[VTIME] = 0;
        active_ = tcsetattr(STDIN_FILENO, TCSANOW, &mode) == 0;
    }
    ~PrivateTerminal() { if (active_) tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_); }
    bool active() const { return active_; }
    bool restore()
    {
        if (!active_ || tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_) != 0) return false;
        active_ = false;
        return true;
    }
private:
    termios saved_{};
    bool active_{false};
};

SecretInputResult readPrompt(const QString& prompt)
{
    if (!terminalInputAvailable()) return failure(ControlError::InvalidRequest, "secret_input_requires_terminal");
    PrivateTerminal terminal;
    if (!terminal.active()) return failure(ControlError::PolicyDenied, "secret_input_echo_off_failed");
    if (!writePrompt(prompt)) return failure(ControlError::OperationalFailure, "secret_input_prompt_failed");
    QByteArray bytes(Maximum + 1, '\0');
    qsizetype used = 0;
    bool complete = false;
    while (used <= Maximum && !complete) {
        char character = 0;
        const ssize_t count = read(STDIN_FILENO, &character, 1);
        if (count < 0 && errno == EINTR) continue;
        if (count != 1 || character == 3 || character == 4) {
            scrub(&character, 1);
            scrub(bytes.data(), bytes.size());
            return failure(ControlError::InvalidRequest, "secret_input_cancelled");
        }
        if (character == '\n' || character == '\r') complete = true;
        else if (character == '\x7f' || character == '\b') {
            // Remove one UTF-8 code point, clearing its old bytes as we go.
            if (used > 0) {
                do {
                    const auto removed = static_cast<unsigned char>(bytes[--used]);
                    bytes[used] = '\0';
                    if ((removed & 0xc0) != 0x80) break;
                } while (used > 0);
            }
        } else bytes[used++] = character;
        scrub(&character, 1);
    }
    if (!terminal.restore()) {
        scrub(bytes.data(), bytes.size());
        return failure(ControlError::PolicyDenied, "secret_input_restore_failed");
    }
    std::fputc('\n', stderr);
    if (!complete || used > Maximum) {
        scrub(bytes.data(), bytes.size());
        return failure(ControlError::InvalidRequest, "secret_input_too_large");
    }
    bytes.resize(used);
    return validate(control::SensitiveInput(std::move(bytes)));
}
#endif
} // namespace

bool terminalInputAvailable()
{
#ifdef _WIN32
    DWORD mode = 0;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != FALSE;
#else
    termios mode{};
    return isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &mode) == 0;
#endif
}

SecretInputResult readSecretStream(QIODevice& device)
{
    if (!device.isOpen() || !device.isReadable())
        return failure(ControlError::InvalidRequest, "secret_input_unreadable");
    return readBounded([&](char* destination, qsizetype available) -> qint64 {
        const qint64 count = device.read(destination, available);
        if (count == 0 && !device.atEnd()) return -1;
        return count;
    });
}

SecretInputResult readSecretInput(const SecretInputOptions& options)
{
    switch (options.source) {
    case SecretInputSource::Prompt:
        return readPrompt(options.prompt);
    case SecretInputSource::ProtectedFile:
        return readProtectedFile(options.path);
    case SecretInputSource::Stdin:
        // Explicit stdin is a pipe/file source. A terminal must use the
        // echo-off prompt path; never read private bytes with ambient echo.
        if (terminalInputAvailable())
            return failure(ControlError::InvalidRequest, "secret_input_stdin_requires_pipe");
#ifdef _WIN32
        return readBounded([](char* destination, qsizetype available) -> qint64 {
            DWORD count = 0;
            if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), destination, static_cast<DWORD>(available), &count, nullptr)) {
                if (GetLastError() == ERROR_BROKEN_PIPE) return 0;
                return -1;
            }
            return count;
        });
#else
        return readBounded([](char* destination, qsizetype available) -> qint64 {
            ssize_t count;
            do { count = read(STDIN_FILENO, destination, static_cast<size_t>(available)); } while (count < 0 && errno == EINTR);
            return count;
        });
#endif
    }
    return failure(ControlError::InvalidRequest, "secret_input_invalid_source");
}

} // namespace devour::cli
