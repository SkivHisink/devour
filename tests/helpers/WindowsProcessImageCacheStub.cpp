#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

int wmain(int argc,wchar_t** argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if(argc!=3)return ERROR_INVALID_PARAMETER;
    const HANDLE ready=OpenEventW(EVENT_MODIFY_STATE,FALSE,argv[1]);
    const HANDLE stop=OpenEventW(SYNCHRONIZE,FALSE,argv[2]);
    if(!ready||!stop){if(ready)CloseHandle(ready);if(stop)CloseHandle(stop);return ERROR_INVALID_HANDLE;}
    const bool signalled=SetEvent(ready)!=FALSE;
    const auto wait=signalled?WaitForSingleObject(stop,90000U):WAIT_FAILED;
    CloseHandle(stop);CloseHandle(ready);
    return wait==WAIT_OBJECT_0?ERROR_SUCCESS:ERROR_TIMEOUT;
}
