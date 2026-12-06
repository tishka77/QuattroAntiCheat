#pragma once

#include <windows.h>
#include <winioctl.h>

#include <optional>
#include <vector>

#include "quattro_protocol.h"

class DriverClient {
public:
    DriverClient();
    ~DriverClient();

    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    bool isConnected() const;
    DWORD lastError() const;

    bool protectProcess(DWORD processId);
    bool unprotectProcess(DWORD processId);
    bool runFullScan();
    std::optional<QAC_STATUS> queryStatus();
    std::vector<QAC_EVENT> readEvents();

private:
    bool sendControl(DWORD controlCode, const void* input, DWORD inputSize, void* output, DWORD outputSize, DWORD* bytesReturned);

    HANDLE device_;
    DWORD lastError_;
};
