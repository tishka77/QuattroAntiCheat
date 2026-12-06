#include "quattro.h"

static KEVENT g_StopEvent;
static PETHREAD g_SchedulerThread;
static KEVENT g_ScanGate;
static volatile LONG64 g_CompletedScans;

VOID QacRunFullScan(VOID)
{
    KeEnterCriticalRegion();
    KeWaitForSingleObject(&g_ScanGate, Executive, KernelMode, FALSE, NULL);

    if (NT_SUCCESS(QacRefreshModuleSnapshot())) {
        QacScanSystemThreadStartAddresses();
        QacScanBigPoolForPeImages();
        QacCheckInterruptAndSyscallEntries();
        QacCheckDriverObjects();
        QacVerifyKernelText();
        QacCheckHypervisorPresence();
        InterlockedIncrement64(&g_CompletedScans);
    }

    KeSetEvent(&g_ScanGate, IO_NO_INCREMENT, FALSE);
    KeLeaveCriticalRegion();
}

ULONG64 QacGetCompletedScanCount(VOID)
{
    return (ULONG64)InterlockedCompareExchange64(&g_CompletedScans, 0, 0);
}

static VOID QacSchedulerLoop(_In_ PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);

    LARGE_INTEGER interval;
    interval.QuadPart = -(LONGLONG)QAC_SCAN_INTERVAL_SECONDS * 10 * 1000 * 1000;

    for (;;) {
        QacRunFullScan();

        NTSTATUS waitStatus = KeWaitForSingleObject(&g_StopEvent, Executive, KernelMode, FALSE, &interval);
        if (waitStatus == STATUS_SUCCESS) {
            break;
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS QacStartScanScheduler(VOID)
{
    KeInitializeEvent(&g_ScanGate, SynchronizationEvent, TRUE);
    KeInitializeEvent(&g_StopEvent, NotificationEvent, FALSE);

    HANDLE threadHandle;
    NTSTATUS status = PsCreateSystemThread(
        &threadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL, QacSchedulerLoop, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ObReferenceObjectByHandle(
        threadHandle, SYNCHRONIZE, *PsThreadType, KernelMode, (PVOID*)&g_SchedulerThread, NULL);
    ZwClose(threadHandle);

    if (!NT_SUCCESS(status)) {
        KeSetEvent(&g_StopEvent, IO_NO_INCREMENT, FALSE);
        g_SchedulerThread = NULL;
    }

    return status;
}

VOID QacStopScanScheduler(VOID)
{
    KeSetEvent(&g_StopEvent, IO_NO_INCREMENT, FALSE);

    if (g_SchedulerThread != NULL) {
        KeWaitForSingleObject(g_SchedulerThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_SchedulerThread);
        g_SchedulerThread = NULL;
    }
}
