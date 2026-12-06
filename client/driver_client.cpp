#include "driver_client.h"

namespace {
constexpr DWORD kEventBatchSize = 64;
}

DriverClient::DriverClient()
    : device_(CreateFileW(QAC_USER_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr))
    , lastError_(device_ == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS)
{
}

DriverClient::~DriverClient()
{
    if (device_ != INVALID_HANDLE_VALUE) {
        CloseHandle(device_);
    }
}

bool DriverClient::isConnected() const
{
    return device_ != INVALID_HANDLE_VALUE;
}

DWORD DriverClient::lastError() const
{
    return lastError_;
}

bool DriverClient::sendControl(DWORD controlCode, const void* input, DWORD inputSize, void* output, DWORD outputSize, DWORD* bytesReturned)
{
    DWORD returned = 0;
    BOOL succeeded = DeviceIoControl(device_, controlCode, const_cast<void*>(input), inputSize, output, outputSize, &returned, nullptr);
    lastError_ = succeeded ? ERROR_SUCCESS : GetLastError();
    if (bytesReturned != nullptr) {
        *bytesReturned = returned;
    }
    return succeeded != FALSE;
}

bool DriverClient::protectProcess(DWORD processId)
{
    QAC_PROCESS_REQUEST request{ processId };
    return sendControl(IOCTL_QAC_PROTECT_PROCESS, &request, sizeof(request), nullptr, 0, nullptr);
}

bool DriverClient::unprotectProcess(DWORD processId)
{
    QAC_PROCESS_REQUEST request{ processId };
    return sendControl(IOCTL_QAC_UNPROTECT_PROCESS, &request, sizeof(request), nullptr, 0, nullptr);
}

bool DriverClient::runFullScan()
{
    return sendControl(IOCTL_QAC_RUN_FULL_SCAN, nullptr, 0, nullptr, 0, nullptr);
}

std::optional<QAC_STATUS> DriverClient::queryStatus()
{
    QAC_STATUS status{};
    DWORD returned = 0;
    if (!sendControl(IOCTL_QAC_QUERY_STATUS, nullptr, 0, &status, sizeof(status), &returned) || returned != sizeof(status)) {
        return std::nullopt;
    }
    return status;
}

std::vector<QAC_EVENT> DriverClient::readEvents()
{
    std::vector<QAC_EVENT> collected;
    std::vector<QAC_EVENT> batch(kEventBatchSize);

    for (;;) {
        DWORD returned = 0;
        DWORD batchBytes = static_cast<DWORD>(batch.size() * sizeof(QAC_EVENT));
        if (!sendControl(IOCTL_QAC_READ_EVENTS, nullptr, 0, batch.data(), batchBytes, &returned)) {
            break;
        }

        size_t count = returned / sizeof(QAC_EVENT);
        collected.insert(collected.end(), batch.begin(), batch.begin() + static_cast<std::ptrdiff_t>(count));
        if (count < batch.size()) {
            break;
        }
    }

    return collected;
}
