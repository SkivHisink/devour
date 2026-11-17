#include "client/UpdateProductionTrustConfiguration.h"
#include <array>
#include <iostream>
#include <stdexcept>
int main() {
    try {
        using namespace devour::client;
        constexpr std::string_view operation="11111111-1111-4111-8111-111111111111";
        const std::array<std::string_view,2> good{"--operation-id",operation};
        if(!parseUpdateVerifierOperationArguments(good) || productionUpdateReleaseKeysConfigured() || !compiledUpdateReleaseKeys().empty())
            throw std::runtime_error("W1 fixed verifier must have no fixture production authority");
        for(const auto& args : std::array<std::array<std::string_view,2>,4>{{
            {"--msi-path","C:/user/download.msi"},{"--operation-id","../operation"},
            {"--operation-id","11111111-1111-4111-8111-111111111111 /qn"},{"--public-key",operation}}})
            if(parseUpdateVerifierOperationArguments(args)) throw std::runtime_error("untrusted privileged CLI authority");
        const std::array<std::string_view,3> extra{"--operation-id",operation,"/qn"};
        if(parseUpdateVerifierOperationArguments(extra)) throw std::runtime_error("extra elevated arguments rejected");
        std::cout<<"update verifier command contract PASS\n";return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
