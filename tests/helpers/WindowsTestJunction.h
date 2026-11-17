#pragma once

#include <windows.h>
#include <winioctl.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace devour::tests {

// Fixture-only lexical boundary check. No target directory is opened or read.
inline bool windowsTestPathWithin(const std::filesystem::path& path,
    const std::filesystem::path& root)
{
    if(path.empty()||root.empty()||!path.is_absolute()||!root.is_absolute()||
        path.lexically_normal()!=path||root.lexically_normal()!=root)return false;
    auto child=path;auto parent=root;child.make_preferred();parent.make_preferred();
    const auto& c=child.native();const auto& r=parent.native();
    return c.size()>r.size()&&_wcsnicmp(c.c_str(),r.c_str(),r.size())==0&&
        (r.back()==L'\\'||c[r.size()]==L'\\');
}

// Create only the junction entry beneath the isolated fixture root. Unlike
// mklink /J this starts no console/child process. The target may intentionally
// be a nonexistent machine namespace for a refusal test; never inspect/create
// it. This is the native mount-point shape used by controller-lease fixtures.
inline bool createWindowsTestDirectoryJunction(const std::filesystem::path& fixtureRoot,
    const std::filesystem::path& junction,const std::filesystem::path& target)
{
    if(!windowsTestPathWithin(junction,fixtureRoot)||!target.is_absolute()||
        target.lexically_normal()!=target){SetLastError(ERROR_INVALID_NAME);return false;}
    auto link=junction;auto destination=target;link.make_preferred();destination.make_preferred();
    const auto printName=destination.wstring();
    std::wstring substituteName;
    if(printName.starts_with(L"\\\\?\\"))substituteName=L"\\??\\"+printName.substr(4U);
    else if(printName.starts_with(L"\\\\"))substituteName=L"\\??\\UNC\\"+printName.substr(2U);
    else substituteName=L"\\??\\"+printName;

    struct MountPointData {
        DWORD tag;
        WORD dataLength;
        WORD reserved;
        WORD substituteOffset;
        WORD substituteLength;
        WORD printOffset;
        WORD printLength;
        wchar_t pathBuffer[1];
    };
    const auto substituteBytes=substituteName.size()*sizeof(wchar_t);
    const auto printBytes=printName.size()*sizeof(wchar_t);
    const auto totalBytes=offsetof(MountPointData,pathBuffer)+substituteBytes+printBytes+2U*sizeof(wchar_t);
    if(totalBytes>MAXIMUM_REPARSE_DATA_BUFFER_SIZE){SetLastError(ERROR_FILENAME_EXCED_RANGE);return false;}
    std::vector<std::uint8_t> buffer(totalBytes,0U);
    auto* data=reinterpret_cast<MountPointData*>(buffer.data());
    data->tag=IO_REPARSE_TAG_MOUNT_POINT;
    constexpr std::size_t headerSize=sizeof(DWORD)+2U*sizeof(WORD);
    data->dataLength=static_cast<WORD>(totalBytes-headerSize);
    data->substituteOffset=0U;
    data->substituteLength=static_cast<WORD>(substituteBytes);
    data->printOffset=static_cast<WORD>(substituteBytes+sizeof(wchar_t));
    data->printLength=static_cast<WORD>(printBytes);
    std::memcpy(data->pathBuffer,substituteName.data(),substituteBytes);
    std::memcpy(reinterpret_cast<std::uint8_t*>(data->pathBuffer)+data->printOffset,printName.data(),printBytes);

    if(!CreateDirectoryW(link.c_str(),nullptr))return false;
    const auto handle=CreateFileW(link.c_str(),GENERIC_WRITE|FILE_READ_ATTRIBUTES,0U,nullptr,
        OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(handle==INVALID_HANDLE_VALUE){const auto error=GetLastError();RemoveDirectoryW(link.c_str());SetLastError(error);return false;}
    FILE_ATTRIBUTE_TAG_INFO tag{};
    DWORD error=ERROR_SUCCESS;
    if(!GetFileInformationByHandleEx(handle,FileAttributeTagInfo,&tag,sizeof(tag)))error=GetLastError();
    else if(!(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))error=ERROR_INVALID_DATA;
    DWORD returned{};
    if(error==ERROR_SUCCESS&&!DeviceIoControl(handle,FSCTL_SET_REPARSE_POINT,data,
        static_cast<DWORD>(totalBytes),nullptr,0U,&returned,nullptr))error=GetLastError();
    if(error==ERROR_SUCCESS){
        if(!GetFileInformationByHandleEx(handle,FileAttributeTagInfo,&tag,sizeof(tag)))error=GetLastError();
        else if(!(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||
            tag.ReparseTag!=IO_REPARSE_TAG_MOUNT_POINT)error=ERROR_INVALID_DATA;
    }
    CloseHandle(handle);
    if(error!=ERROR_SUCCESS)RemoveDirectoryW(link.c_str());
    SetLastError(error);
    return error==ERROR_SUCCESS;
}
}
