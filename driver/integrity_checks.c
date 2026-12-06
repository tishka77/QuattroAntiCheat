#include "quattro.h"

#define QAC_MAX_TEXT_SECTIONS 16
#define QAC_DIRECTORY_BUFFER_SIZE 0x1000
#define QAC_DRIVER_PATH_LENGTH 256

typedef struct _QAC_SECTION_BASELINE {
    ULONG_PTR Start;
    SIZE_T Size;
    ULONG64 Hash;
    CHAR Name[IMAGE_SIZEOF_SHORT_NAME + 1];
} QAC_SECTION_BASELINE;

typedef struct _QAC_TEXT_BASELINE {
    BOOLEAN Ready;
    ULONG SectionCount;
    QAC_SECTION_BASELINE Sections[QAC_MAX_TEXT_SECTIONS];
} QAC_TEXT_BASELINE;

static QAC_TEXT_BASELINE g_KernelTextBaseline;

static BOOLEAN QacIsKernelCoreAddress(_In_ ULONG_PTR Address)
{
    if (QacIsAddressInModule(QacGetKernelImage(), Address)) {
        return TRUE;
    }
    return QacIsAddressInModule(QacFindModuleByName("hal.dll"), Address);
}

static ULONG_PTR QacGetIdtHandlerAddress(_In_ const QAC_IDT_ENTRY* Entry)
{
    return (ULONG_PTR)Entry->OffsetLow |
        ((ULONG_PTR)Entry->OffsetMiddle << 16) |
        ((ULONG_PTR)Entry->OffsetHigh << 32);
}

static VOID QacInspectCurrentProcessorTables(_In_ ULONG ProcessorIndex)
{
    QAC_DESCRIPTOR_TABLE_REGISTER idtr;
    __sidt(&idtr);

    ULONG entryCount = ((ULONG)idtr.Limit + 1) / sizeof(QAC_IDT_ENTRY);
    const QAC_IDT_ENTRY* entries = (const QAC_IDT_ENTRY*)idtr.Base;

    for (ULONG vector = 0; vector < entryCount; vector++) {
        if (!entries[vector].Present) {
            continue;
        }

        ULONG_PTR handler = QacGetIdtHandlerAddress(&entries[vector]);
        if (QacIsKernelCoreAddress(handler)) {
            continue;
        }

        const QAC_KERNEL_MODULE* owner = QacFindModuleByAddress(handler);
        QacReportEvent(
            QacEventIdtHandlerOutsideKernel,
            owner != NULL ? QacSeverityWarning : QacSeverityCritical,
            0,
            0,
            handler,
            vector,
            L"cpu %lu vector 0x%02X handler in %hs",
            ProcessorIndex,
            vector,
            owner != NULL ? owner->Name : "unbacked memory");
    }

    ULONG_PTR syscallEntry = (ULONG_PTR)__readmsr(QAC_MSR_LSTAR);
    if (!QacIsAddressInModule(QacGetKernelImage(), syscallEntry)) {
        const QAC_KERNEL_MODULE* owner = QacFindModuleByAddress(syscallEntry);
        QacReportEvent(
            QacEventSyscallEntryRelocated,
            QacSeverityCritical,
            0,
            0,
            syscallEntry,
            ProcessorIndex,
            L"cpu %lu LSTAR points to %hs",
            ProcessorIndex,
            owner != NULL ? owner->Name : "unbacked memory");
    }
}

VOID QacCheckInterruptAndSyscallEntries(VOID)
{
    ULONG processorCount = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

    for (ULONG processorIndex = 0; processorIndex < processorCount; processorIndex++) {
        PROCESSOR_NUMBER processorNumber;
        if (!NT_SUCCESS(KeGetProcessorNumberFromIndex(processorIndex, &processorNumber))) {
            continue;
        }

        GROUP_AFFINITY affinity;
        RtlZeroMemory(&affinity, sizeof(affinity));
        affinity.Group = processorNumber.Group;
        affinity.Mask = (KAFFINITY)1 << processorNumber.Number;

        GROUP_AFFINITY previousAffinity;
        KeSetSystemGroupAffinityThread(&affinity, &previousAffinity);
        QacInspectCurrentProcessorTables(processorIndex);
        KeRevertToUserGroupAffinityThread(&previousAffinity);
    }
}

static VOID QacInspectDriverObject(_In_ PDRIVER_OBJECT DriverObject)
{
    ULONG_PTR driverStart = (ULONG_PTR)DriverObject->DriverStart;
    const QAC_KERNEL_MODULE* owner = QacFindModuleByAddress(driverStart);

    if (driverStart != 0 && owner == NULL) {
        QacReportEvent(
            QacEventDispatchRoutineHijacked,
            QacSeverityCritical,
            0,
            0,
            driverStart,
            0,
            L"%wZ image base is not a loaded module",
            &DriverObject->DriverName);
    }

    for (ULONG majorFunction = 0; majorFunction <= IRP_MJ_MAXIMUM_FUNCTION; majorFunction++) {
        ULONG_PTR routine = (ULONG_PTR)DriverObject->MajorFunction[majorFunction];
        if (routine == 0 || QacFindModuleByAddress(routine) != NULL) {
            continue;
        }

        QacReportEvent(
            QacEventDispatchRoutineHijacked,
            QacSeverityCritical,
            0,
            0,
            routine,
            majorFunction,
            L"%wZ IRP_MJ 0x%02X routed to unbacked memory",
            &DriverObject->DriverName,
            majorFunction);
    }
}

static VOID QacInspectDriverByName(_In_ PCUNICODE_STRING DriverName)
{
    WCHAR pathBuffer[QAC_DRIVER_PATH_LENGTH];
    UNICODE_STRING driverPath;
    RtlInitEmptyUnicodeString(&driverPath, pathBuffer, sizeof(pathBuffer));

    if (!NT_SUCCESS(RtlAppendUnicodeToString(&driverPath, L"\\Driver\\")) ||
        !NT_SUCCESS(RtlAppendUnicodeStringToString(&driverPath, DriverName))) {
        return;
    }

    PDRIVER_OBJECT driverObject = NULL;
    NTSTATUS status = ObReferenceObjectByName(
        &driverPath, OBJ_CASE_INSENSITIVE, NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&driverObject);
    if (!NT_SUCCESS(status)) {
        return;
    }

    QacInspectDriverObject(driverObject);
    ObDereferenceObject(driverObject);
}

VOID QacCheckDriverObjects(VOID)
{
    UNICODE_STRING directoryName = RTL_CONSTANT_STRING(L"\\Driver");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &directoryName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE directory;
    if (!NT_SUCCESS(ZwOpenDirectoryObject(&directory, QAC_DIRECTORY_QUERY, &attributes))) {
        return;
    }

    PVOID buffer = ExAllocatePool2(POOL_FLAG_PAGED, QAC_DIRECTORY_BUFFER_SIZE, QAC_POOL_TAG);
    if (buffer != NULL) {
        ULONG context = 0;
        BOOLEAN restartScan = TRUE;

        for (;;) {
            NTSTATUS status = ZwQueryDirectoryObject(
                directory, buffer, QAC_DIRECTORY_BUFFER_SIZE, TRUE, restartScan, &context, NULL);
            if (!NT_SUCCESS(status) || status == STATUS_NO_MORE_ENTRIES) {
                break;
            }
            restartScan = FALSE;

            const QAC_OBJECT_DIRECTORY_INFORMATION* entry = (const QAC_OBJECT_DIRECTORY_INFORMATION*)buffer;
            QacInspectDriverByName(&entry->Name);
        }

        ExFreePoolWithTag(buffer, QAC_POOL_TAG);
    }

    ZwClose(directory);
}

static ULONG64 QacHashMemory(_In_ ULONG_PTR Start, _In_ SIZE_T Size)
{
    ULONG64 hash = 0xCBF29CE484222325ULL;
    const UCHAR* bytes = (const UCHAR*)Start;

    for (SIZE_T offset = 0; offset < Size; offset++) {
        hash ^= bytes[offset];
        hash *= 0x100000001B3ULL;
    }
    return hash;
}

static BOOLEAN QacIsVerifiableCodeSection(_In_ const IMAGE_SECTION_HEADER* Section)
{
    ULONG characteristics = Section->Characteristics;
    if ((characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
        (characteristics & IMAGE_SCN_MEM_WRITE) != 0 ||
        (characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
        return FALSE;
    }

    return RtlCompareMemory(Section->Name, "INIT", 4) != 4;
}

static NTSTATUS QacCollectKernelCodeSections(_Out_ QAC_TEXT_BASELINE* Baseline)
{
    RtlZeroMemory(Baseline, sizeof(*Baseline));

    const QAC_KERNEL_MODULE* kernel = QacGetKernelImage();
    if (kernel == NULL) {
        return STATUS_NOT_FOUND;
    }

    const IMAGE_DOS_HEADER* dosHeader = (const IMAGE_DOS_HEADER*)kernel->Base;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    const IMAGE_NT_HEADERS64* ntHeaders = (const IMAGE_NT_HEADERS64*)(kernel->Base + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(ntHeaders);
    for (USHORT index = 0; index < ntHeaders->FileHeader.NumberOfSections; index++) {
        const IMAGE_SECTION_HEADER* section = &sections[index];
        if (!QacIsVerifiableCodeSection(section) || Baseline->SectionCount == QAC_MAX_TEXT_SECTIONS) {
            continue;
        }

        QAC_SECTION_BASELINE* target = &Baseline->Sections[Baseline->SectionCount++];
        target->Start = kernel->Base + section->VirtualAddress;
        target->Size = section->Misc.VirtualSize;
        RtlCopyMemory(target->Name, section->Name, IMAGE_SIZEOF_SHORT_NAME);
    }

    return Baseline->SectionCount > 0 ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

NTSTATUS QacCaptureKernelTextBaseline(VOID)
{
    QAC_TEXT_BASELINE baseline;
    NTSTATUS status = QacCollectKernelCodeSections(&baseline);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    __try {
        for (ULONG index = 0; index < baseline.SectionCount; index++) {
            QAC_SECTION_BASELINE* section = &baseline.Sections[index];
            section->Hash = QacHashMemory(section->Start, section->Size);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    baseline.Ready = TRUE;
    g_KernelTextBaseline = baseline;
    return STATUS_SUCCESS;
}

VOID QacVerifyKernelText(VOID)
{
    if (!g_KernelTextBaseline.Ready) {
        return;
    }

    for (ULONG index = 0; index < g_KernelTextBaseline.SectionCount; index++) {
        QAC_SECTION_BASELINE* section = &g_KernelTextBaseline.Sections[index];

        ULONG64 currentHash;
        __try {
            currentHash = QacHashMemory(section->Start, section->Size);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            continue;
        }

        if (currentHash == section->Hash) {
            continue;
        }

        QacReportEvent(
            QacEventKernelTextModified,
            QacSeverityCritical,
            0,
            0,
            section->Start,
            currentHash,
            L"ntoskrnl section %hs changed after baseline",
            section->Name);

        section->Hash = currentHash;
    }
}

BOOLEAN QacIsKernelTextBaselineReady(VOID)
{
    return g_KernelTextBaseline.Ready;
}
