#include <fcntl.h>
#include <io.h>

#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

#include "driver_client.h"
#include "event_formatter.h"
#include "process_lookup.h"

namespace {

constexpr DWORD kDefaultWatchIntervalMs = 1000;

volatile bool g_stopRequested = false;

BOOL WINAPI handleConsoleSignal(DWORD signal)
{
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT) {
        g_stopRequested = true;
        return TRUE;
    }
    return FALSE;
}

void printUsage()
{
    fwprintf(stdout,
        L"usage: quattro <command> [arguments]\n"
        L"\n"
        L"  status                     driver state and protected processes\n"
        L"  protect <pid|image.exe>    strip dangerous handle rights to the process\n"
        L"  unprotect <pid|image.exe>  remove the process from the protected set\n"
        L"  scan                       run every detection pass now\n"
        L"  events [--json]            print and drain buffered events\n"
        L"  watch [--json] [ms]        stream events until Ctrl+C\n");
}

void printDriverError(const wchar_t* action, DWORD error)
{
    fwprintf(stderr, L"%ls failed: error %lu\n", action, error);
}

int printStatus(DriverClient& client)
{
    auto status = client.queryStatus();
    if (!status) {
        printDriverError(L"status query", client.lastError());
        return 1;
    }

    fwprintf(stdout, L"driver version        %lu.%lu\n", status->DriverVersion >> 16, status->DriverVersion & 0xFFFF);
    fwprintf(stdout, L"handle protection     %ls\n", status->ObCallbacksActive ? L"active" : L"unavailable");
    fwprintf(stdout, L"kernel text baseline  %ls\n", status->KernelTextBaselineReady ? L"captured" : L"missing");
    fwprintf(stdout, L"completed scans       %llu\n", status->CompletedScans);
    fwprintf(stdout, L"events total/dropped  %llu / %llu\n", status->TotalEvents, status->DroppedEvents);
    fwprintf(stdout, L"protected processes  ");
    if (status->ProtectedProcessCount == 0) {
        fwprintf(stdout, L" none");
    }
    for (ULONG index = 0; index < status->ProtectedProcessCount; index++) {
        fwprintf(stdout, L" %lu", status->ProtectedProcessIds[index]);
    }
    fwprintf(stdout, L"\n");
    return 0;
}

int changeProtection(DriverClient& client, const std::wstring& target, bool protect)
{
    std::vector<DWORD> processIds = resolveProcessTarget(target);
    if (processIds.empty()) {
        fwprintf(stderr, L"no process matches '%ls'\n", target.c_str());
        return 1;
    }

    int exitCode = 0;
    for (DWORD processId : processIds) {
        bool succeeded = protect ? client.protectProcess(processId) : client.unprotectProcess(processId);
        if (succeeded) {
            fwprintf(stdout, L"%ls %lu\n", protect ? L"protected" : L"unprotected", processId);
        } else {
            printDriverError(protect ? L"protect" : L"unprotect", client.lastError());
            exitCode = 1;
        }
    }
    return exitCode;
}

void printEvents(const std::vector<QAC_EVENT>& events, bool asJson)
{
    for (const QAC_EVENT& event : events) {
        fwprintf(stdout, L"%ls\n", (asJson ? formatEventJson(event) : formatEventLine(event)).c_str());
    }
    fflush(stdout);
}

int watchEvents(DriverClient& client, bool asJson, DWORD intervalMs)
{
    SetConsoleCtrlHandler(handleConsoleSignal, TRUE);
    while (!g_stopRequested) {
        printEvents(client.readEvents(), asJson);
        Sleep(intervalMs);
    }
    return 0;
}

}

int wmain(int argc, wchar_t** argv)
{
    _setmode(_fileno(stdout), _O_U16TEXT);
    _setmode(_fileno(stderr), _O_U16TEXT);

    if (argc < 2) {
        printUsage();
        return 1;
    }

    std::wstring command = argv[1];
    std::vector<std::wstring> arguments(argv + 2, argv + argc);

    if (command == L"help" || command == L"--help" || command == L"-h") {
        printUsage();
        return 0;
    }

    DriverClient client;
    if (!client.isConnected()) {
        fwprintf(stderr, L"cannot open %ls (error %lu). Is the driver loaded and are you running as administrator?\n",
            QAC_USER_DEVICE_PATH, client.lastError());
        return 2;
    }

    bool asJson = false;
    DWORD intervalMs = kDefaultWatchIntervalMs;
    for (const std::wstring& argument : arguments) {
        if (argument == L"--json") {
            asJson = true;
        } else if (DWORD parsed = std::wcstoul(argument.c_str(), nullptr, 10); parsed > 0) {
            intervalMs = parsed;
        }
    }

    if (command == L"status") {
        return printStatus(client);
    }
    if ((command == L"protect" || command == L"unprotect") && !arguments.empty()) {
        return changeProtection(client, arguments[0], command == L"protect");
    }
    if (command == L"scan") {
        if (!client.runFullScan()) {
            printDriverError(L"scan", client.lastError());
            return 1;
        }
        printEvents(client.readEvents(), asJson);
        return 0;
    }
    if (command == L"events") {
        printEvents(client.readEvents(), asJson);
        return 0;
    }
    if (command == L"watch") {
        return watchEvents(client, asJson, intervalMs);
    }

    printUsage();
    return 1;
}
