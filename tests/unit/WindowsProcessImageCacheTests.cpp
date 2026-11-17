// A genuine compiled inert EXE with a PE overlay is padded to 73 MiB. Only
// this test-owned process/file is observed; installed product state is untouched.
#include "agent/windows/WindowsProcessIdentity.h"
#define NOMINMAX
#include <windows.h>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace devour::agent;
using namespace std::chrono_literals;
constexpr std::uint64_t ImageSize=73ULL*1024ULL*1024ULL;
void expect(bool value,const char* reason){if(!value)throw std::runtime_error(std::string(reason)+"; win32="+std::to_string(GetLastError()));}
struct Handle {
    HANDLE value{};
    explicit Handle(HANDLE h=nullptr):value(h){}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
struct Fixture {
    std::filesystem::path root,image;
    Fixture(const std::filesystem::path& stub){
        std::array<wchar_t,32768U> temporary{};const auto n=GetTempPathW(static_cast<DWORD>(temporary.size()),temporary.data());
        expect(n&&n<temporary.size(),"scratch parent resolves");
        root=std::filesystem::path(temporary.data())/(L"DevourImageCacheFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
        expect(root.is_absolute()&&_wcsicmp(root.root_name().c_str(),L"W:")!=0&&!root.native().starts_with(L"\\\\"),"scratch is local outside W drive");
        expect(CreateDirectoryW(root.c_str(),nullptr)!=FALSE,"exclusive fresh scratch directory creates");
        image=root/L"valid-73MiB-stub.exe";
        copy(stub);
    }
    void copy(const std::filesystem::path& stub){
        expect(std::filesystem::file_size(stub)<ImageSize,"compiled stub fits genuine 73 MiB fixture");
        expect(CopyFileW(stub.c_str(),image.c_str(),TRUE)!=FALSE,"compiled PE stub copies exclusively");
        std::filesystem::resize_file(image,ImageSize);
        expect(std::filesystem::file_size(image)==ImageSize,"genuine executable overlay reaches exactly 73 MiB");
    }
    ~Fixture(){DeleteFileW(image.c_str());RemoveDirectoryW(root.c_str());}
};
struct Process {
    Handle ready,stop,process;
    DWORD pid{};
    explicit Process(const std::filesystem::path& image)
    {
        static unsigned sequence{};const auto suffix=std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(++sequence);
        const auto readyName=L"Local\\DevourImageReadyExact-"+suffix,stopName=L"Local\\DevourImageStopExact-"+suffix;
        ready.value=CreateEventW(nullptr,TRUE,FALSE,readyName.c_str());stop.value=CreateEventW(nullptr,TRUE,FALSE,stopName.c_str());
        expect(ready.value&&stop.value,"exact fixture events create");
        const auto text=L"\""+image.wstring()+L"\" \""+readyName+L"\" \""+stopName+L"\"";
        std::vector<wchar_t> command(text.begin(),text.end());command.push_back(L'\0');
        STARTUPINFOW startup{sizeof(startup)};PROCESS_INFORMATION child{};
        expect(CreateProcessW(image.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,
            image.parent_path().c_str(),&startup,&child)!=FALSE,"actual valid 73 MiB PE starts");
        process.value=child.hProcess;pid=child.dwProcessId;CloseHandle(child.hThread);
        if(WaitForSingleObject(ready.value,5000U)!=WAIT_OBJECT_0){
            SetEvent(stop.value);if(WaitForSingleObject(process.value,3000U)!=WAIT_OBJECT_0)TerminateProcess(process.value,ERROR_PROCESS_ABORTED);
            expect(false,"compiled fixture signals readiness");
        }
    }
    void finish(){
        expect(SetEvent(stop.value)!=FALSE&&WaitForSingleObject(process.value,5000U)==WAIT_OBJECT_0,"owned stub exits normally");
    }
    ~Process(){if(process.value&&WaitForSingleObject(process.value,0U)==WAIT_TIMEOUT){SetEvent(stop.value);if(WaitForSingleObject(process.value,3000U)!=WAIT_OBJECT_0)TerminateProcess(process.value,ERROR_PROCESS_ABORTED);}}
};
}
int wmain(int argc,wchar_t** argv)
{
    try{
        expect(argc==2,"expected compiled inert fixture path");
        Fixture fixture(argv[1]);
        const auto sid=currentProcessUserSid();const auto hash=fileSha256(fixture.image);
        expect(sid&&hash,"only own fixture SID and image hash are readable");
        const auto before=windowsProcessImageHashStatistics();
        Process child(fixture.image);
        WindowsProcessImageHashObservation firstObservation;
        {
            const WindowsProcessImageHashObservationScope observe(firstObservation);
            expect(processIdentityMatches(child.pid,*sid,*hash),"first exact process image verifies");
        }
        expect(firstObservation.bytesRead==ImageSize && firstObservation.hashes==1U && firstObservation.cacheHits==0U &&
            processImageHashObservation==nullptr,"first request hash counters were not exact or escaped their TLS scope");
        const auto warmed=windowsProcessImageHashStatistics();
        expect(warmed.hashes==before.hashes+1U&&warmed.bytesRead==before.bytesRead+ImageSize,"first admission reads exactly 73 MiB once");
        auto changedPin=*hash;changedPin.front()=changedPin.front()=='0'?'1':'0';
        expect(!processIdentityMatches(child.pid,*sid,changedPin),"changed expected pin cannot reuse cached approval");
        const auto wrongSid=*sid==L"S-1-5-18"?L"S-1-5-32-544":L"S-1-5-18";
        WindowsProcessImageHashObservation cachedObservation;
        {
            const WindowsProcessImageHashObservationScope observe(cachedObservation);
            expect(processIdentityMatches(child.pid,*sid,*hash),"exact cached process identity verifies");
        }
        expect(cachedObservation.bytesRead==0U && cachedObservation.hashes==0U && cachedObservation.cacheHits==1U &&
            firstObservation.bytesRead==ImageSize,"request-local cache hit counters inherited a different admission's hash");
        expect(!processIdentityMatches(child.pid,wrongSid,*hash),"fresh token SID controls every admission");
        expect(!processIdentityMatchesBeforeDeadline(child.pid,*sid,*hash,std::chrono::steady_clock::now()-1ms),"expired request never uses cache");
        {
            Handle writer(CreateFileW(fixture.image.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,0U,nullptr));
            expect(writer.value==INVALID_HANDLE_VALUE,"retained image rejects mutation while process is admitted");
        }
        const auto started=std::chrono::steady_clock::now();unsigned observations{};
        while(std::chrono::steady_clock::now()-started<60s){
            expect(processIdentityMatches(child.pid,*sid,*hash),"cached ordinary admission remains valid");
            expect(processIdentityMatchesBeforeDeadline(child.pid,*sid,*hash,std::chrono::steady_clock::now()+2s),"cached deadline admission remains valid");
            const auto actor=captureAuthenticatedDiagnosticActor(child.pid,*sid,*hash,1U);
            expect(actor&&actor->alive(),"cached actor capture still derives fresh held process/token authority");
            ++observations;std::this_thread::sleep_for(200ms);
        }
        const auto idle=windowsProcessImageHashStatistics();
        expect(idle.hashes==warmed.hashes&&idle.bytesRead==warmed.bytesRead&&idle.cacheHits>warmed.cacheHits&&observations>=200U,
            "60-second actual 73 MiB idle poll reread image contents after first admission");
        std::cout<<"[PASS] actual 73 MiB valid PE: initial_bytes="<<ImageSize<<" idle_60s_bytes="<<(idle.bytesRead-warmed.bytesRead)<<" observations="<<observations<<'\n';
        {
            // Attribute-only opens are not data writers. A metadata change
            // must invalidate the old proof even while data writes are pinned.
            Handle metadata(CreateFileW(fixture.image.c_str(),FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0U,nullptr));
            expect(metadata.value!=INVALID_HANDLE_VALUE,"own fixture timestamp is writable without data mutation");
            FILETIME modified{};expect(GetFileTime(metadata.value,nullptr,nullptr,&modified)!=FALSE,"own fixture timestamp reads");
            ULARGE_INTEGER next{};next.LowPart=modified.dwLowDateTime;next.HighPart=modified.dwHighDateTime;next.QuadPart+=10000000ULL;
            modified.dwLowDateTime=next.LowPart;modified.dwHighDateTime=next.HighPart;
            expect(SetFileTime(metadata.value,nullptr,nullptr,&modified)!=FALSE,"only own fixture timestamp changes");
        }
        expect(processIdentityMatches(child.pid,*sid,*hash),"metadata change is revalidated using the unchanged exact content pin");
        const auto metadataChanged=windowsProcessImageHashStatistics();
        expect(metadataChanged.hashes==idle.hashes+1U&&metadataChanged.bytesRead==idle.bytesRead+ImageSize,
            "mtime/change-time invalidates cached hash and performs one fresh retained-handle read");
        child.finish();
        // No further identity call runs here. The exit wait callback alone must
        // release the image, otherwise a subsequent update could be blocked.
        bool released=false;const auto releaseDeadline=std::chrono::steady_clock::now()+3s;
        do{
            Handle writer(CreateFileW(fixture.image.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,0U,nullptr));
            if(writer.value!=INVALID_HANDLE_VALUE){released=true;break;}
            std::this_thread::sleep_for(10ms);
        }while(std::chrono::steady_clock::now()<releaseDeadline);
        expect(released,"process exit callback releases image without another IPC request");
        expect(!processIdentityMatches(child.pid,*sid,*hash),"exited PID cannot reuse cached identity");
        expect(DeleteFileW(fixture.image.c_str())!=FALSE,"retired image is removable after exit callback");
        fixture.copy(argv[1]);
        {std::fstream changed(fixture.image,std::ios::binary|std::ios::in|std::ios::out);changed.seekp(-1,std::ios::end);changed.put('\x01');expect(static_cast<bool>(changed),"own fixture overlay mutates after retirement");}
        const auto replacementHash=fileSha256(fixture.image);expect(replacementHash&&*replacementHash!=*hash,"replacement has distinct content pin");
        Process replacement(fixture.image);
        expect(!processIdentityMatches(replacement.pid,*sid,*hash)&&processIdentityMatches(replacement.pid,*sid,*replacementHash),
            "new process creation and actual replacement file identity invalidate old pin approval");
        const auto replaced=windowsProcessImageHashStatistics();
        expect(replaced.hashes==metadataChanged.hashes+1U&&replaced.bytesRead==metadataChanged.bytesRead+ImageSize&&replaced.entries<=64U,
            "replacement image is rehashed once within bounded cache capacity");
        replacement.finish();
        bool replacementReleased=false;const auto replacementDeadline=std::chrono::steady_clock::now()+3s;
        do{
            Handle writer(CreateFileW(fixture.image.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                nullptr,OPEN_EXISTING,0U,nullptr));
            if(writer.value!=INVALID_HANDLE_VALUE){replacementReleased=true;break;}
            std::this_thread::sleep_for(10ms);
        }while(std::chrono::steady_clock::now()<replacementDeadline);
        expect(replacementReleased,"replacement callback releases scratch image for exact cleanup");
        std::cout<<"[PASS] fresh SID/pin/deadline, exit callback release, retired PID and replacement image invalidation\n";
        return 0;
    }catch(const std::exception& error){std::cerr<<"[FAIL] "<<error.what()<<'\n';return 1;}
}
