#pragma once

#include <string>

#include "driver_client.h"

std::wstring formatEventType(unsigned long type);
std::wstring formatSeverity(unsigned long severity);
std::wstring formatTimestamp(unsigned long long fileTime);
std::wstring formatEventLine(const QAC_EVENT& event);
std::wstring formatEventJson(const QAC_EVENT& event);
