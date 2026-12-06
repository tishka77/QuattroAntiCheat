#include "quattro.h"
#include <wdmsec.h>

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD QacDriverUnload;
static DRIVER_DISPATCH QacDispatchCreateClose;
static DRIVER_DISPATCH QacDispatchDeviceControl;

static PDEVICE_OBJECT g_DeviceObject;
static BOOLEAN g_SymbolicLinkCreated;
static BOOLEAN g_SchedulerStarted;

static const GUID QacDeviceClassGuid =
    { 0x6d2c0b8a, 0x41f3, 0x4c57, { 0x9a, 0x1e, 0x3f, 0x52, 0x8c, 0x7d, 0x04, 0xb9 } };

static NTSTATUS QacCompleteRequest(_In_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS QacDispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return QacCompleteRequest(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS QacHandleProcessRequest(_In_ PIRP Irp, _In_ ULONG InputLength, _In_ BOOLEAN Protect)
{
    if (InputLength < sizeof(QAC_PROCESS_REQUEST)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const QAC_PROCESS_REQUEST* request = (const QAC_PROCESS_REQUEST*)Irp->AssociatedIrp.SystemBuffer;
    return Protect ? QacProtectProcess(request->ProcessId) : QacUnprotectProcess(request->ProcessId);
}

static NTSTATUS QacHandleReadEvents(_In_ PIRP Irp, _In_ ULONG OutputLength, _Out_ PULONG_PTR BytesWritten)
{
    *BytesWritten = 0;

    ULONG capacity = OutputLength / sizeof(QAC_EVENT);
    if (capacity == 0) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    ULONG copied = QacDrainEvents((QAC_EVENT*)Irp->AssociatedIrp.SystemBuffer, capacity);
    *BytesWritten = (ULONG_PTR)copied * sizeof(QAC_EVENT);
    return STATUS_SUCCESS;
}

static NTSTATUS QacHandleQueryStatus(_In_ PIRP Irp, _In_ ULONG OutputLength, _Out_ PULONG_PTR BytesWritten)
{
    *BytesWritten = 0;

    if (OutputLength < sizeof(QAC_STATUS)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    QAC_STATUS* status = (QAC_STATUS*)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(status, sizeof(*status));

    status->DriverVersion = QAC_DRIVER_VERSION;
    status->ProtectedProcessCount = QacCopyProtectedProcessIds(status->ProtectedProcessIds, QAC_MAX_PROTECTED_PROCESSES);
    status->CompletedScans = QacGetCompletedScanCount();
    QacGetEventCounters(&status->TotalEvents, &status->DroppedEvents);
    status->ObCallbacksActive = QacAreObCallbacksActive();
    status->KernelTextBaselineReady = QacIsKernelTextBaselineReady();

    *BytesWritten = sizeof(QAC_STATUS);
    return STATUS_SUCCESS;
}

static NTSTATUS QacDispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG controlCode = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;

    NTSTATUS status;
    ULONG_PTR bytesWritten = 0;

    switch (controlCode) {
    case IOCTL_QAC_PROTECT_PROCESS:
        status = QacHandleProcessRequest(Irp, inputLength, TRUE);
        break;
    case IOCTL_QAC_UNPROTECT_PROCESS:
        status = QacHandleProcessRequest(Irp, inputLength, FALSE);
        break;
    case IOCTL_QAC_RUN_FULL_SCAN:
        QacRunFullScan();
        status = STATUS_SUCCESS;
        break;
    case IOCTL_QAC_READ_EVENTS:
        status = QacHandleReadEvents(Irp, outputLength, &bytesWritten);
        break;
    case IOCTL_QAC_QUERY_STATUS:
        status = QacHandleQueryStatus(Irp, outputLength, &bytesWritten);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    return QacCompleteRequest(Irp, status, bytesWritten);
}

static VOID QacReleaseResources(VOID)
{
    if (g_SchedulerStarted) {
        QacStopScanScheduler();
        g_SchedulerStarted = FALSE;
    }

    QacStopHandleProtection();

    QacReleaseModuleTracking();

    if (g_SymbolicLinkCreated) {
        UNICODE_STRING symbolicLink = RTL_CONSTANT_STRING(QAC_SYMLINK_NAME);
        IoDeleteSymbolicLink(&symbolicLink);
        g_SymbolicLinkCreated = FALSE;
    }

    if (g_DeviceObject != NULL) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

static VOID QacDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    QacReleaseResources();
}

static NTSTATUS QacCreateControlDevice(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING deviceName = RTL_CONSTANT_STRING(QAC_DEVICE_NAME);
    UNICODE_STRING symbolicLink = RTL_CONSTANT_STRING(QAC_SYMLINK_NAME);

    NTSTATUS status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        QAC_DEVICE_TYPE,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
        &QacDeviceClassGuid,
        &g_DeviceObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&symbolicLink, &deviceName);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    g_SymbolicLinkCreated = TRUE;

    g_DeviceObject->Flags |= DO_BUFFERED_IO;
    g_DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    QacInitializeEventLog();

    DriverObject->DriverUnload = QacDriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = QacDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = QacDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = QacDispatchDeviceControl;

    NTSTATUS status = QacInitializeModuleTracking();
    if (!NT_SUCCESS(status)) {
        QacReleaseResources();
        return status;
    }

    QacCaptureKernelTextBaseline();

    status = QacStartHandleProtection();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[QuattroAntiCheat] handle protection unavailable: 0x%08X\n", status);
    }

    status = QacStartScanScheduler();
    if (!NT_SUCCESS(status)) {
        QacReleaseResources();
        return status;
    }
    g_SchedulerStarted = TRUE;

    status = QacCreateControlDevice(DriverObject);
    if (!NT_SUCCESS(status)) {
        QacReleaseResources();
        return status;
    }

    return STATUS_SUCCESS;
}
