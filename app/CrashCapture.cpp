#include "app/CrashCapture.h"

#include "app/DesktopDiagnostics.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticLogPathPolicy.h"

#include <QDir>
#include <QtLogging>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <DbgHelp.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <string>
#include <vector>

namespace devour::app {
namespace {

enum class CrashKind : std::uint64_t {
    Terminate = 1, UnhandledException, PureCall, InvalidParameter, Abort, QtFatal
};
constexpr std::uint64_t CrashOperation = 740U;
constexpr DWORD FatalApplicationExit = 0x40000015U;
constexpr DWORD InvalidParameter = 0xC000000DU;
constexpr MINIDUMP_TYPE DumpType = static_cast<MINIDUMP_TYPE>(
    MiniDumpWithFullMemoryInfo | MiniDumpWithThreadInfo | MiniDumpWithIndirectlyReferencedMemory);

// Retained until process exit, including after normal diagnostic logging stops.
// Path storage, ACL construction and ancestor traversal happen only at startup.
struct CrashStorage {
    std::array<std::array<wchar_t, MAX_PATH>, 3> paths{};
    std::array<HANDLE, 128> directories{};
    std::size_t directoryCount{0U};
    PSECURITY_DESCRIPTOR security{nullptr};
    HANDLE completed{nullptr};
    volatile LONG owner{0};
    bool ready{false};
};
CrashStorage storage;

bool privateDirectory(HANDLE handle, PSID user) noexcept
{
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR security = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &acl, nullptr, &security) != ERROR_SUCCESS) return false;
    bool valid = owner && EqualSid(owner, user) && acl && acl->AceCount != 0U;
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0U;
    valid = valid && GetSecurityDescriptorControl(security, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0U;
    for (DWORD index = 0U; valid && index < acl->AceCount; ++index) {
        void* raw = nullptr;
        valid = GetAce(acl, index, &raw) != FALSE;
        if (!valid) break;
        const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        PSID trustee = const_cast<DWORD*>(&ace->SidStart);
        valid = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && IsValidSid(trustee) &&
            (EqualSid(trustee, user) || IsWellKnownSid(trustee, WinLocalSystemSid) ||
                IsWellKnownSid(trustee, WinBuiltinAdministratorsSid));
    }
    LocalFree(security);
    return valid;
}

constexpr std::array<const wchar_t*, 3> CrashFileNames{L"crash-current.dmp", L"crash-1.dmp", L"crash-2.dmp"};

bool prepareStorage()
{
    const auto location = diagnosticsDirectoryPath();
    if (location.isEmpty()) return false;
    const std::filesystem::path directory(location.toStdWString());
    if (!diagnostics::path_policy::safeDirectorySyntax(directory) ||
        GetDriveTypeW(directory.root_path().c_str()) != DRIVE_FIXED) return false;
    if (!QDir().mkpath(QString::fromStdWString(directory.parent_path().native()))) return false;

    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD bytes = 0U;
    GetTokenInformation(token, TokenUser, nullptr, 0U, &bytes);
    std::vector<unsigned char> user(bytes);
    const bool obtained = bytes != 0U &&
        GetTokenInformation(token, TokenUser, user.data(), bytes, &bytes);
    CloseHandle(token);
    if (!obtained) return false;
    PSID sid = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(sid, &text)) return false;
    const std::wstring descriptor = L"O:" + std::wstring(text) + L"D:P(A;OICI;FA;;;" +
        text + L")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    LocalFree(text);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.c_str(), SDDL_REVISION_1, &storage.security, nullptr)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), storage.security, FALSE};

    auto hold = [&](const std::filesystem::path& path, bool leaf) {
        const HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION info{};
        const bool valid = GetFileInformationByHandle(handle, &info) &&
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U &&
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U &&
            (!leaf || privateDirectory(handle, sid));
        if (!valid) { CloseHandle(handle); return false; }
        if (storage.directoryCount == storage.directories.size()) { CloseHandle(handle); return false; }
        storage.directories[storage.directoryCount++] = handle;
        return true;
    };
    auto path = directory.root_path();
    if (!hold(path, false)) return false;
    for (const auto& component : directory.relative_path()) {
        path /= component;
        const bool leaf = path == directory;
        if (leaf && !CreateDirectoryW(path.c_str(), &attributes) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
        if (!hold(path, leaf)) return false;
    }
    for (std::size_t index = 0U; index < CrashFileNames.size(); ++index) {
        const auto name = (directory / CrashFileNames[index]).native();
        if (name.size() >= storage.paths[index].size()) return false;
        std::copy(name.begin(), name.end(), storage.paths[index].begin());
    }
    storage.completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    return storage.completed != nullptr;
}

void writeDump(EXCEPTION_POINTERS* exception) noexcept
{
    if (!storage.ready) return;
    // Rotate only our three fixed names. CREATE_NEW never truncates or follows
    // an existing file; the private directory chain stays pinned for life.
    if (!DeleteFileW(storage.paths[2].data()) && GetLastError() != ERROR_FILE_NOT_FOUND) return;
    for (std::size_t index = 2U; index > 0U; --index) {
        if (!MoveFileExW(storage.paths[index - 1U].data(), storage.paths[index].data(),
                MOVEFILE_WRITE_THROUGH) && GetLastError() != ERROR_FILE_NOT_FOUND) return;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), storage.security, FALSE};
    const HANDLE file = CreateFileW(storage.paths[0].data(), GENERIC_WRITE, 0U, &attributes,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    MINIDUMP_EXCEPTION_INFORMATION information{GetCurrentThreadId(), exception, FALSE};
    const BOOL written = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file,
        DumpType, exception ? &information : nullptr, nullptr, nullptr);
    if (written) (void)FlushFileBuffers(file);
    CloseHandle(file);
    if (!written) (void)DeleteFileW(storage.paths[0].data());
}

[[noreturn]] void captureAndTerminate(CrashKind kind, DWORD code, EXCEPTION_POINTERS* exception) noexcept
{
    const auto thread = static_cast<LONG>(GetCurrentThreadId());
    const LONG owner = InterlockedCompareExchange(&storage.owner, thread, 0);
    if (owner == 0) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, CrashOperation},
            {diagnostics::Field::Error, static_cast<std::uint64_t>(kind)},
            {diagnostics::Field::SystemError, code},
        });
        writeDump(exception);
        (void)diagnostics::flushForCrash();
        if (storage.completed) SetEvent(storage.completed);
    } else if (owner != thread && storage.completed) {
        // A simultaneous fatal error must not terminate the first dump writer.
        (void)WaitForSingleObject(storage.completed, INFINITE);
    }
    TerminateProcess(GetCurrentProcess(), code);
    std::_Exit(EXIT_FAILURE);
}

[[noreturn]] void captureRuntimeFailure(CrashKind kind, DWORD code) noexcept
{
    CONTEXT context{};
    RtlCaptureContext(&context);
    EXCEPTION_RECORD record{};
    record.ExceptionCode = code;
    record.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
#if defined(_M_X64)
    record.ExceptionAddress = reinterpret_cast<void*>(context.Rip);
#elif defined(_M_ARM64)
    record.ExceptionAddress = reinterpret_cast<void*>(context.Pc);
#elif defined(_M_IX86)
    record.ExceptionAddress = reinterpret_cast<void*>(context.Eip);
#endif
    EXCEPTION_POINTERS exception{&record, &context};
    captureAndTerminate(kind, code, &exception);
}

LONG WINAPI unhandledException(EXCEPTION_POINTERS* exception) noexcept
{
    const DWORD code = exception && exception->ExceptionRecord
        ? exception->ExceptionRecord->ExceptionCode : FatalApplicationExit;
    captureAndTerminate(CrashKind::UnhandledException, code, exception);
}

void __cdecl pureCall() { captureRuntimeFailure(CrashKind::PureCall, FatalApplicationExit); }
void __cdecl invalidParameter(const wchar_t*, const wchar_t*, const wchar_t*, unsigned int, std::uintptr_t)
{ captureRuntimeFailure(CrashKind::InvalidParameter, InvalidParameter); }

// The CRT keeps set_terminate per thread; a terminate on any other thread
// reaches abort(), whose SIGABRT handler is process-wide. The CRT resets it to
// SIG_DFL before the call; re-arm so a second abort waits for the dump owner.
void __cdecl abortSignal(int signal)
{
    (void)std::signal(signal, abortSignal);
    captureRuntimeFailure(CrashKind::Abort, FatalApplicationExit);
}

// Qt on Windows ends qFatal with __fastfail (TerminateProcess as fallback),
// which no in-process handler above sees. The message stays in the dump only.
QtMessageHandler previousMessageHandler = nullptr;
void qtMessage(QtMsgType type, const QMessageLogContext& context, const QString& message)
{
    if (previousMessageHandler) previousMessageHandler(type, context, message);
    if (type == QtFatalMsg) captureRuntimeFailure(CrashKind::QtFatal, FatalApplicationExit);
}

} // namespace

void installCrashCapture() noexcept
{
    try { storage.ready = prepareStorage(); } catch (...) { storage.ready = false; }
    std::set_terminate([] { captureRuntimeFailure(CrashKind::Terminate, FatalApplicationExit); });
    (void)std::signal(SIGABRT, abortSignal);
    SetUnhandledExceptionFilter(unhandledException);
    _set_purecall_handler(pureCall);
    _set_invalid_parameter_handler(invalidParameter);
    previousMessageHandler = qInstallMessageHandler(qtMessage);
}

bool eraseCrashFiles() noexcept
{
    try {
        const std::filesystem::path directory(diagnosticsDirectoryPath().toStdWString());
        if (directory.empty()) return true;
        bool erased = true;
        for (const auto* name : CrashFileNames) {
            if (DeleteFileW((directory / name).c_str())) continue;
            const auto error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) erased = false;
        }
        return erased;
    } catch (...) { return false; }
}

} // namespace devour::app
