#include "process_lookup.h"

#include <tlhelp32.h>
#include <cwctype>

std::vector<DWORD> findProcessIdsByName(const std::wstring& imageName)
{
    std::vector<DWORD> processIds;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return processIds;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    for (BOOL found = Process32FirstW(snapshot, &entry); found; found = Process32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szExeFile, imageName.c_str()) == 0) {
            processIds.push_back(entry.th32ProcessID);
        }
    }

    CloseHandle(snapshot);
    return processIds;
}

std::optional<DWORD> parseProcessId(const std::wstring& text)
{
    if (text.empty() || text.size() > 10) {
        return std::nullopt;
    }

    unsigned long long value = 0;
    for (wchar_t character : text) {
        if (!std::iswdigit(character)) {
            return std::nullopt;
        }
        value = value * 10 + static_cast<unsigned>(character - L'0');
    }

    if (value == 0 || value > MAXDWORD) {
        return std::nullopt;
    }
    return static_cast<DWORD>(value);
}

std::vector<DWORD> resolveProcessTarget(const std::wstring& target)
{
    if (auto processId = parseProcessId(target)) {
        return { *processId };
    }
    return findProcessIdsByName(target);
}
