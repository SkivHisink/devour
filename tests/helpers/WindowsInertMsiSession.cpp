// Dedicated inert-MSI test driver, never part of the product/package.
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <string>
#include <iostream>
int CALLBACK message(void*,UINT type,MSIHANDLE record){wchar_t text[4096]{};DWORD count=4096;MsiFormatRecordW(0,record,text,&count);if((type&0xFF000000)==INSTALLMESSAGE_ERROR)std::wcout<<L"MSI_ERROR: "<<text<<L'\n';return IDOK;}
int wmain(int argc,wchar_t**argv){if(argc!=5)return 64;std::wstring path=argv[1];if(path.find(L"inert-msi-")==path.npos)return 65;
 const auto level=std::wstring(argv[2])==L"full"?INSTALLUILEVEL_FULL:INSTALLUILEVEL_BASIC;
 MsiSetInternalUI(level,nullptr);INSTALLUI_HANDLER_RECORD old{};MsiSetExternalUIRecord(message,INSTALLLOGMODE_ERROR|INSTALLLOGMODE_WARNING|INSTALLLOGMODE_USER|INSTALLLOGMODE_INFO|INSTALLLOGMODE_ACTIONSTART|INSTALLLOGMODE_ACTIONDATA|INSTALLLOGMODE_PROGRESS,nullptr,&old);
 MsiEnableLogW(INSTALLLOGMODE_VERBOSE,argv[4],INSTALLLOGATTRIBUTES_FLUSHEACHLINE);
 const auto code=MsiInstallProductW(path.c_str(),argv[3]);std::wcout<<L"MSI_RESULT: "<<code<<L'\n';return static_cast<int>(code);
}
