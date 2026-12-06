#include "event_formatter.h"

#include <cwchar>
#include <sstream>
#include <iomanip>

std::wstring formatEventType(unsigned long type)
{
    switch (type) {
    case QacEventUnbackedSystemThread:    return L"unbacked-system-thread";
    case QacEventPeImageInBigPool:        return L"pe-image-in-pool";
    case QacEventProcessHandleStripped:   return L"process-handle-stripped";
    case QacEventThreadHandleStripped:    return L"thread-handle-stripped";
    case QacEventIdtHandlerOutsideKernel: return L"idt-handler-outside-kernel";
    case QacEventSyscallEntryRelocated:   return L"syscall-entry-relocated";
    case QacEventDispatchRoutineHijacked: return L"dispatch-routine-hijacked";
    case QacEventHypervisorReported:      return L"hypervisor-reported";
    case QacEventCpuidTimingAnomaly:      return L"cpuid-timing-anomaly";
    case QacEventKernelTextModified:      return L"kernel-text-modified";
    default:                              return L"unknown";
    }
}

std::wstring formatSeverity(unsigned long severity)
{
    switch (severity) {
    case QacSeverityInfo:     return L"info";
    case QacSeverityWarning:  return L"warning";
    case QacSeverityCritical: return L"critical";
    default:                  return L"unknown";
    }
}

std::wstring formatTimestamp(unsigned long long fileTime)
{
    FILETIME utc{ static_cast<DWORD>(fileTime), static_cast<DWORD>(fileTime >> 32) };
    FILETIME local{};
    SYSTEMTIME time{};
    if (!FileTimeToLocalFileTime(&utc, &local) || !FileTimeToSystemTime(&local, &time)) {
        return L"invalid-time";
    }

    wchar_t buffer[32];
    swprintf(buffer, 32, L"%04u-%02u-%02u %02u:%02u:%02u.%03u",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond, time.wMilliseconds);
    return buffer;
}

static std::wstring detailOf(const QAC_EVENT& event)
{
    return std::wstring(event.Detail, wcsnlen(event.Detail, QAC_EVENT_DETAIL_LENGTH));
}

std::wstring formatEventLine(const QAC_EVENT& event)
{
    std::wostringstream line;
    line << formatTimestamp(event.Timestamp)
         << L"  " << std::left << std::setw(8) << formatSeverity(event.Severity)
         << L"  " << std::setw(27) << formatEventType(event.Type);

    if (event.SourceProcessId != 0 || event.TargetProcessId != 0) {
        line << L"  pid " << event.SourceProcessId << L" -> " << event.TargetProcessId;
    }
    if (event.Address != 0) {
        line << L"  at 0x" << std::hex << std::setw(16) << std::setfill(L'0') << std::right << event.Address
             << std::dec << std::setfill(L' ');
    }

    line << L"  " << detailOf(event);
    return line.str();
}

static std::wstring escapeJson(const std::wstring& text)
{
    std::wstring escaped;
    escaped.reserve(text.size());
    for (wchar_t character : text) {
        switch (character) {
        case L'"':  escaped += L"\\\""; break;
        case L'\\': escaped += L"\\\\"; break;
        case L'\n': escaped += L"\\n"; break;
        case L'\r': escaped += L"\\r"; break;
        case L'\t': escaped += L"\\t"; break;
        default:
            if (character < 0x20) {
                wchar_t code[8];
                swprintf(code, 8, L"\\u%04x", static_cast<unsigned>(character));
                escaped += code;
            } else {
                escaped += character;
            }
        }
    }
    return escaped;
}

std::wstring formatEventJson(const QAC_EVENT& event)
{
    std::wostringstream json;
    json << L"{\"time\":\"" << formatTimestamp(event.Timestamp)
         << L"\",\"type\":\"" << formatEventType(event.Type)
         << L"\",\"severity\":\"" << formatSeverity(event.Severity)
         << L"\",\"source_pid\":" << event.SourceProcessId
         << L",\"target_pid\":" << event.TargetProcessId
         << L",\"address\":\"0x" << std::hex << event.Address
         << L"\",\"value\":\"0x" << event.Value << std::dec
         << L"\",\"detail\":\"" << escapeJson(detailOf(event)) << L"\"}";
    return json.str();
}
