#include "quattro.h"

#define QAC_SYSTEM_PROCESS_ID 4
#define QAC_QUERY_RETRY_LIMIT 4

static PVOID QacQuerySystemInformationBuffer(_In_ ULONG InformationClass)
{
    ULONG bufferSize = 0x20000;

    for (ULONG attempt = 0; attempt < QAC_QUERY_RETRY_LIMIT; attempt++) {
        PVOID buffer = ExAllocatePool2(POOL_FLAG_PAGED, bufferSize, QAC_POOL_TAG);
        if (buffer == NULL) {
            return NULL;
        }

        ULONG requiredSize = 0;
        NTSTATUS status = ZwQuerySystemInformation(InformationClass, buffer, bufferSize, &requiredSize);
        if (NT_SUCCESS(status)) {
            return buffer;
        }

        ExFreePoolWithTag(buffer, QAC_POOL_TAG);

        if (status != STATUS_INFO_LENGTH_MISMATCH) {
            return NULL;
        }

        bufferSize = requiredSize > bufferSize ? requiredSize + 0x10000 : bufferSize * 2;
    }

    return NULL;
}

static VOID QacInspectSystemThread(_In_ const QAC_SYSTEM_THREAD_INFORMATION* Thread)
{
    ULONG_PTR startAddress = (ULONG_PTR)Thread->StartAddress;
    if (startAddress < (ULONG_PTR)MmSystemRangeStart) {
        return;
    }

    if (QacFindModuleByAddress(startAddress) != NULL) {
        return;
    }

    QacReportEvent(
        QacEventUnbackedSystemThread,
        QacSeverityCritical,
        QAC_SYSTEM_PROCESS_ID,
        QAC_SYSTEM_PROCESS_ID,
        startAddress,
        HandleToULong(Thread->ClientId.UniqueThread),
        L"system thread %lu starts outside any loaded module",
        HandleToULong(Thread->ClientId.UniqueThread));
}

VOID QacScanSystemThreadStartAddresses(VOID)
{
    QAC_SYSTEM_PROCESS_INFORMATION* processes =
        (QAC_SYSTEM_PROCESS_INFORMATION*)QacQuerySystemInformationBuffer(QAC_SYSTEM_PROCESS_INFORMATION_CLASS);
    if (processes == NULL) {
        return;
    }

    QAC_SYSTEM_PROCESS_INFORMATION* current = processes;
    for (;;) {
        if (HandleToULong(current->UniqueProcessId) == QAC_SYSTEM_PROCESS_ID) {
            for (ULONG index = 0; index < current->NumberOfThreads; index++) {
                QacInspectSystemThread(&current->Threads[index]);
            }
            break;
        }

        if (current->NextEntryOffset == 0) {
            break;
        }
        current = (QAC_SYSTEM_PROCESS_INFORMATION*)((PUCHAR)current + current->NextEntryOffset);
    }

    ExFreePoolWithTag(processes, QAC_POOL_TAG);
}

static BOOLEAN QacCopyKernelMemory(_In_ ULONG_PTR Source, _Out_writes_bytes_(Length) PVOID Destination, _In_ SIZE_T Length)
{
    MM_COPY_ADDRESS address;
    address.VirtualAddress = (PVOID)Source;

    SIZE_T copied = 0;
    NTSTATUS status = MmCopyMemory(Destination, address, Length, MM_COPY_MEMORY_VIRTUAL, &copied);
    return NT_SUCCESS(status) && copied == Length;
}

static BOOLEAN QacLooksLikePeImage(_In_ ULONG_PTR Base, _In_ SIZE_T RegionSize, _Out_ PULONG ImageSize)
{
    *ImageSize = 0;

    IMAGE_DOS_HEADER dosHeader;
    if (!QacCopyKernelMemory(Base, &dosHeader, sizeof(dosHeader))) {
        return FALSE;
    }

    if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE || dosHeader.e_lfanew <= 0 ||
        (SIZE_T)dosHeader.e_lfanew + sizeof(IMAGE_NT_HEADERS64) > RegionSize) {
        return FALSE;
    }

    IMAGE_NT_HEADERS64 ntHeaders;
    if (!QacCopyKernelMemory(Base + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders))) {
        return FALSE;
    }

    if (ntHeaders.Signature != IMAGE_NT_SIGNATURE ||
        ntHeaders.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return FALSE;
    }

    *ImageSize = ntHeaders.OptionalHeader.SizeOfImage;
    return TRUE;
}

static VOID QacInspectBigPoolEntry(_In_ const QAC_SYSTEM_BIGPOOL_ENTRY* Entry)
{
    BOOLEAN isNonPaged = (Entry->VirtualAddressAndFlags & 1) != 0;
    ULONG_PTR base = Entry->VirtualAddressAndFlags & ~(ULONG_PTR)1;

    if (!isNonPaged || base == 0 || Entry->SizeInBytes < PAGE_SIZE) {
        return;
    }

    if (QacFindModuleByAddress(base) != NULL) {
        return;
    }

    ULONG imageSize;
    if (!QacLooksLikePeImage(base, Entry->SizeInBytes, &imageSize)) {
        return;
    }

    CHAR tag[5];
    RtlCopyMemory(tag, Entry->Tag, 4);
    tag[4] = '\0';
    for (ULONG index = 0; index < 4; index++) {
        if (tag[index] < 0x20 || tag[index] > 0x7E) {
            tag[index] = '?';
        }
    }

    QacReportEvent(
        QacEventPeImageInBigPool,
        QacSeverityCritical,
        0,
        0,
        base,
        Entry->SizeInBytes,
        L"PE image (SizeOfImage 0x%X) in nonpaged pool, tag '%hs'",
        imageSize,
        tag);
}

VOID QacScanBigPoolForPeImages(VOID)
{
    QAC_SYSTEM_BIGPOOL_INFORMATION* bigPool =
        (QAC_SYSTEM_BIGPOOL_INFORMATION*)QacQuerySystemInformationBuffer(QAC_SYSTEM_BIGPOOL_INFORMATION_CLASS);
    if (bigPool == NULL) {
        return;
    }

    for (ULONG index = 0; index < bigPool->Count; index++) {
        QacInspectBigPoolEntry(&bigPool->Entries[index]);
    }

    ExFreePoolWithTag(bigPool, QAC_POOL_TAG);
}
