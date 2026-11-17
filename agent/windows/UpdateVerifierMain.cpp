#include "agent/windows/WindowsUpdateVerifier.h"
#include "client/UpdateProductionTrustConfiguration.h"
#include <iostream>
#include <string>
#include <vector>
int wmain(int argc,wchar_t** argv) {
    std::vector<std::string> storage;
    for(int i=1;i<argc;++i){std::string text;for(const wchar_t c:std::wstring_view(argv[i])){if(c>127)return 2;text.push_back(static_cast<char>(c));}storage.push_back(std::move(text));}
    std::vector<std::string_view> arguments;for(const auto& s:storage)arguments.push_back(s);
    const auto operation=devour::client::parseUpdateVerifierOperationArguments(arguments);
    if(!operation)return 2;
    const int result=devour::agent::runWindowsUpdateVerifier(*operation);
    // Stable code only: no machine paths, keys, tokens or log data are printed.
    std::cout<<"UPDATE_RESULT="<<result<<'\n';return result;
}
