#include "quattro.h"

static QAC_MODULE_SNAPSHOT* g_ModuleSnapshot;

NTSTATUS QacInitializeModuleTracking(VOID)
{
    NTSTATUS status = AuxKlibInitialize();
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_ModuleSnapshot = (QAC_MODULE_SNAPSHOT*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(QAC_MODULE_SNAPSHOT), QAC_POOL_TAG);
    if (g_ModuleSnapshot == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    return QacRefreshModuleSnapshot();
}

VOID QacReleaseModuleTracking(VOID)
{
    if (g_ModuleSnapshot != NULL) {
        ExFreePoolWithTag(g_ModuleSnapshot, QAC_POOL_TAG);
        g_ModuleSnapshot = NULL;
    }
}

NTSTATUS QacRefreshModuleSnapshot(VOID)
{
    ULONG bufferSize = 0;
    NTSTATUS status = AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
    if (!NT_SUCCESS(status) || bufferSize == 0) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    bufferSize += 16 * sizeof(AUX_MODULE_EXTENDED_INFO);
    AUX_MODULE_EXTENDED_INFO* modules = (AUX_MODULE_EXTENDED_INFO*)ExAllocatePool2(
        POOL_FLAG_PAGED, bufferSize, QAC_POOL_TAG);
    if (modules == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), modules);
    if (NT_SUCCESS(status)) {
        ULONG moduleCount = bufferSize / sizeof(AUX_MODULE_EXTENDED_INFO);
        if (moduleCount > QAC_MAX_KERNEL_MODULES) {
            moduleCount = QAC_MAX_KERNEL_MODULES;
        }

        for (ULONG index = 0; index < moduleCount; index++) {
            QAC_KERNEL_MODULE* target = &g_ModuleSnapshot->Modules[index];
            const AUX_MODULE_EXTENDED_INFO* source = &modules[index];

            target->Base = (ULONG_PTR)source->BasicInfo.ImageBase;
            target->Size = source->ImageSize;

            PCSTR fileName = (PCSTR)&source->FullPathName[source->FileNameOffset];
            RtlStringCchCopyA(target->Name, QAC_MODULE_NAME_LENGTH, fileName);
        }

        g_ModuleSnapshot->Count = moduleCount;
    }

    ExFreePoolWithTag(modules, QAC_POOL_TAG);
    return status;
}

BOOLEAN QacIsAddressInModule(_In_ const QAC_KERNEL_MODULE* Module, _In_ ULONG_PTR Address)
{
    return Module != NULL && Address >= Module->Base && Address < Module->Base + Module->Size;
}

const QAC_KERNEL_MODULE* QacFindModuleByAddress(_In_ ULONG_PTR Address)
{
    for (ULONG index = 0; index < g_ModuleSnapshot->Count; index++) {
        const QAC_KERNEL_MODULE* module = &g_ModuleSnapshot->Modules[index];
        if (QacIsAddressInModule(module, Address)) {
            return module;
        }
    }
    return NULL;
}

const QAC_KERNEL_MODULE* QacFindModuleByName(_In_z_ PCSTR Name)
{
    ANSI_STRING expected;
    RtlInitAnsiString(&expected, Name);

    for (ULONG index = 0; index < g_ModuleSnapshot->Count; index++) {
        ANSI_STRING candidate;
        RtlInitAnsiString(&candidate, g_ModuleSnapshot->Modules[index].Name);
        if (RtlEqualString(&expected, &candidate, TRUE)) {
            return &g_ModuleSnapshot->Modules[index];
        }
    }
    return NULL;
}

const QAC_KERNEL_MODULE* QacGetKernelImage(VOID)
{
    return g_ModuleSnapshot->Count > 0 ? &g_ModuleSnapshot->Modules[0] : NULL;
}
