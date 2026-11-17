#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <string>
int wmain(int argc,wchar_t** argv){
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 if(argc==3&&std::wstring(argv[1])==L"--child"){
  const auto event=OpenEventW(SYNCHRONIZE,FALSE,argv[2]);if(!event)return 5;const auto result=WaitForSingleObject(event,3000);CloseHandle(event);if(result!=WAIT_OBJECT_0)return 6;Sleep(200);return 0;
 }
 if(argc!=3||std::wstring(argv[1])!=L"--parent")return 2;
 wchar_t path[32768]{};const auto size=GetModuleFileNameW(nullptr,path,32768);if(!size||size>=32768)return 3;
 std::wstring command=L"\""+std::wstring(path,size)+L"\" --child \""+argv[2]+L"\"";STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION child{};
 if(!CreateProcessW(path,command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&startup,&child))return 4;
 CloseHandle(child.hThread);CloseHandle(child.hProcess);return 0;
}
