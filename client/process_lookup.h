#pragma once

#include <windows.h>

#include <optional>
#include <string>
#include <vector>

std::vector<DWORD> findProcessIdsByName(const std::wstring& imageName);
std::optional<DWORD> parseProcessId(const std::wstring& text);
std::vector<DWORD> resolveProcessTarget(const std::wstring& target);
