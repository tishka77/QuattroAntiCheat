#include "quattro.h"

#define QAC_CALLBACK_ALTITUDE L"385201.7"
#define QAC_DUPLICATE_REPORT_WINDOW_100NS (10 * 1000 * 1000)

#define QAC_PROCESS_RIGHTS_TO_STRIP ( \
    QAC_PROCESS_CREATE_THREAD | QAC_PROCESS_VM_OPERATION | QAC_PROCESS_VM_READ | \
    QAC_PROCESS_VM_WRITE | QAC_PROCESS_DUP_HANDLE | QAC_PROCESS_SUSPEND_RESUME)

#define QAC_THREAD_RIGHTS_TO_STRIP ( \
    QAC_THREAD_SUSPEND_RESUME | QAC_THREAD_GET_CONTEXT | \
    QAC_THREAD_SET_CONTEXT | QAC_THREAD_SET_INFORMATION)

typedef struct _QAC_LAST_STRIP_REPORT {
    ULONG SourceProcessId;
    ULONG TargetProcessId;
    ACCESS_MASK StrippedRights;
    ULONG64 Timestamp;
} QAC_LAST_STRIP_REPORT;

static KSPIN_LOCK g_ProtectionLock;
static ULONG g_ProtectedProcessIds[QAC_MAX_PROTECTED_PROCESSES];
static QAC_LAST_STRIP_REPORT g_LastStripReport;
static PVOID g_ObCallbackHandle;
static BOOLEAN g_ProcessNotifyRegistered;

static BOOLEAN QacIsProtectedProcessId(_In_ ULONG ProcessId)
{
    if (ProcessId == 0) {
        return FALSE;
    }

    BOOLEAN found = FALSE;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProtectionLock, &oldIrql);
    for (ULONG index = 0; index < QAC_MAX_PROTECTED_PROCESSES; index++) {
        if (g_ProtectedProcessIds[index] == ProcessId) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_ProtectionLock, oldIrql);
    return found;
}

static BOOLEAN QacShouldReportStrip(
    _In_ ULONG SourceProcessId,
    _In_ ULONG TargetProcessId,
    _In_ ACCESS_MASK StrippedRights)
{
    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    BOOLEAN shouldReport = TRUE;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProtectionLock, &oldIrql);

    if (g_LastStripReport.SourceProcessId == SourceProcessId &&
        g_LastStripReport.TargetProcessId == TargetProcessId &&
        g_LastStripReport.StrippedRights == StrippedRights &&
        (ULONG64)now.QuadPart - g_LastStripReport.Timestamp < QAC_DUPLICATE_REPORT_WINDOW_100NS) {
        shouldReport = FALSE;
    } else {
        g_LastStripReport.SourceProcessId = SourceProcessId;
        g_LastStripReport.TargetProcessId = TargetProcessId;
        g_LastStripReport.StrippedRights = StrippedRights;
        g_LastStripReport.Timestamp = (ULONG64)now.QuadPart;
    }

    KeReleaseSpinLock(&g_ProtectionLock, oldIrql);
    return shouldReport;
}

static PACCESS_MASK QacGetDesiredAccessField(_In_ POB_PRE_OPERATION_INFORMATION Information)
{
    if (Information->Operation == OB_OPERATION_HANDLE_CREATE) {
        return &Information->Parameters->CreateHandleInformation.DesiredAccess;
    }
    return &Information->Parameters->DuplicateHandleInformation.DesiredAccess;
}

static OB_PREOP_CALLBACK_STATUS QacFilterHandleRequest(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION Information)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (Information->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    BOOLEAN isProcessHandle = Information->ObjectType == *PsProcessType;
    PEPROCESS targetProcess = isProcessHandle
        ? (PEPROCESS)Information->Object
        : IoThreadToProcess((PETHREAD)Information->Object);

    ULONG targetProcessId = HandleToULong(PsGetProcessId(targetProcess));
    ULONG sourceProcessId = HandleToULong(PsGetCurrentProcessId());

    if (sourceProcessId == targetProcessId || !QacIsProtectedProcessId(targetProcessId)) {
        return OB_PREOP_SUCCESS;
    }

    if (QacIsProtectedProcessId(sourceProcessId)) {
        return OB_PREOP_SUCCESS;
    }

    PACCESS_MASK desiredAccess = QacGetDesiredAccessField(Information);
    ACCESS_MASK rightsToStrip = isProcessHandle ? QAC_PROCESS_RIGHTS_TO_STRIP : QAC_THREAD_RIGHTS_TO_STRIP;
    ACCESS_MASK strippedRights = *desiredAccess & rightsToStrip;

    if (strippedRights == 0) {
        return OB_PREOP_SUCCESS;
    }

    *desiredAccess &= ~rightsToStrip;

    if (QacShouldReportStrip(sourceProcessId, targetProcessId, strippedRights)) {
        QacReportEvent(
            isProcessHandle ? QacEventProcessHandleStripped : QacEventThreadHandleStripped,
            QacSeverityWarning,
            sourceProcessId,
            targetProcessId,
            0,
            strippedRights,
            L"%ws handle %ws stripped 0x%08X",
            isProcessHandle ? L"process" : L"thread",
            Information->Operation == OB_OPERATION_HANDLE_CREATE ? L"open" : L"duplicate",
            strippedRights);
    }

    return OB_PREOP_SUCCESS;
}

static VOID QacOnProcessLifecycle(_In_ HANDLE ParentId, _In_ HANDLE ProcessId, _In_ BOOLEAN Create)
{
    UNREFERENCED_PARAMETER(ParentId);

    if (!Create) {
        QacUnprotectProcess(HandleToULong(ProcessId));
    }
}

NTSTATUS QacStartHandleProtection(VOID)
{
    KeInitializeSpinLock(&g_ProtectionLock);
    RtlZeroMemory(g_ProtectedProcessIds, sizeof(g_ProtectedProcessIds));
    RtlZeroMemory(&g_LastStripReport, sizeof(g_LastStripReport));

    OB_OPERATION_REGISTRATION operations[2];
    RtlZeroMemory(operations, sizeof(operations));

    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = QacFilterHandleRequest;

    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = QacFilterHandleRequest;

    OB_CALLBACK_REGISTRATION registration;
    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = ARRAYSIZE(operations);
    registration.OperationRegistration = operations;
    RtlInitUnicodeString(&registration.Altitude, QAC_CALLBACK_ALTITUDE);

    NTSTATUS status = ObRegisterCallbacks(&registration, &g_ObCallbackHandle);
    if (!NT_SUCCESS(status)) {
        g_ObCallbackHandle = NULL;
        return status;
    }

    status = PsSetCreateProcessNotifyRoutine(QacOnProcessLifecycle, FALSE);
    if (!NT_SUCCESS(status)) {
        ObUnRegisterCallbacks(g_ObCallbackHandle);
        g_ObCallbackHandle = NULL;
        return status;
    }

    g_ProcessNotifyRegistered = TRUE;
    return STATUS_SUCCESS;
}

VOID QacStopHandleProtection(VOID)
{
    if (g_ProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutine(QacOnProcessLifecycle, TRUE);
        g_ProcessNotifyRegistered = FALSE;
    }

    if (g_ObCallbackHandle != NULL) {
        ObUnRegisterCallbacks(g_ObCallbackHandle);
        g_ObCallbackHandle = NULL;
    }
}

NTSTATUS QacProtectProcess(_In_ ULONG ProcessId)
{
    if (ProcessId == 0 || ProcessId == 4) {
        return STATUS_INVALID_PARAMETER;
    }

    PEPROCESS process;
    NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(ProcessId), &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    ObDereferenceObject(process);

    status = STATUS_QUOTA_EXCEEDED;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProtectionLock, &oldIrql);

    for (ULONG index = 0; index < QAC_MAX_PROTECTED_PROCESSES; index++) {
        if (g_ProtectedProcessIds[index] == ProcessId) {
            status = STATUS_SUCCESS;
            break;
        }
    }

    if (status != STATUS_SUCCESS) {
        for (ULONG index = 0; index < QAC_MAX_PROTECTED_PROCESSES; index++) {
            if (g_ProtectedProcessIds[index] == 0) {
                g_ProtectedProcessIds[index] = ProcessId;
                status = STATUS_SUCCESS;
                break;
            }
        }
    }

    KeReleaseSpinLock(&g_ProtectionLock, oldIrql);
    return status;
}

NTSTATUS QacUnprotectProcess(_In_ ULONG ProcessId)
{
    NTSTATUS status = STATUS_NOT_FOUND;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProtectionLock, &oldIrql);

    for (ULONG index = 0; index < QAC_MAX_PROTECTED_PROCESSES; index++) {
        if (g_ProtectedProcessIds[index] == ProcessId && ProcessId != 0) {
            g_ProtectedProcessIds[index] = 0;
            status = STATUS_SUCCESS;
        }
    }

    KeReleaseSpinLock(&g_ProtectionLock, oldIrql);
    return status;
}

ULONG QacCopyProtectedProcessIds(_Out_writes_(Capacity) PULONG Buffer, _In_ ULONG Capacity)
{
    ULONG copied = 0;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProtectionLock, &oldIrql);

    for (ULONG index = 0; index < QAC_MAX_PROTECTED_PROCESSES && copied < Capacity; index++) {
        if (g_ProtectedProcessIds[index] != 0) {
            Buffer[copied++] = g_ProtectedProcessIds[index];
        }
    }

    KeReleaseSpinLock(&g_ProtectionLock, oldIrql);
    return copied;
}

BOOLEAN QacAreObCallbacksActive(VOID)
{
    return g_ObCallbackHandle != NULL;
}
