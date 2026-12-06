#pragma once

#include <ntifs.h>
#include <ntddk.h>
#include <ntimage.h>
#include <ntstrsafe.h>
#include <aux_klib.h>
#include <intrin.h>

#include "quattro_protocol.h"
#include "nt_internals.h"

#define QAC_POOL_TAG 'tauQ'
#define QAC_SCAN_INTERVAL_SECONDS 30
#define QAC_EVENT_LOG_CAPACITY 512
#define QAC_MAX_KERNEL_MODULES 1024
#define QAC_MODULE_NAME_LENGTH 64

typedef struct _QAC_KERNEL_MODULE {
    ULONG_PTR Base;
    SIZE_T Size;
    CHAR Name[QAC_MODULE_NAME_LENGTH];
} QAC_KERNEL_MODULE;

typedef struct _QAC_MODULE_SNAPSHOT {
    ULONG Count;
    QAC_KERNEL_MODULE Modules[QAC_MAX_KERNEL_MODULES];
} QAC_MODULE_SNAPSHOT;

VOID QacInitializeEventLog(VOID);
VOID QacReportEvent(
    _In_ QAC_EVENT_TYPE Type,
    _In_ QAC_SEVERITY Severity,
    _In_ ULONG SourceProcessId,
    _In_ ULONG TargetProcessId,
    _In_ ULONG64 Address,
    _In_ ULONG64 Value,
    _In_z_ _Printf_format_string_ PCWSTR Format,
    ...);
ULONG QacDrainEvents(_Out_writes_(Capacity) QAC_EVENT* Buffer, _In_ ULONG Capacity);
VOID QacGetEventCounters(_Out_ PULONG64 TotalEvents, _Out_ PULONG64 DroppedEvents);

NTSTATUS QacInitializeModuleTracking(VOID);
VOID QacReleaseModuleTracking(VOID);
NTSTATUS QacRefreshModuleSnapshot(VOID);
const QAC_KERNEL_MODULE* QacFindModuleByAddress(_In_ ULONG_PTR Address);
const QAC_KERNEL_MODULE* QacFindModuleByName(_In_z_ PCSTR Name);
const QAC_KERNEL_MODULE* QacGetKernelImage(VOID);
BOOLEAN QacIsAddressInModule(_In_ const QAC_KERNEL_MODULE* Module, _In_ ULONG_PTR Address);

NTSTATUS QacStartHandleProtection(VOID);
VOID QacStopHandleProtection(VOID);
NTSTATUS QacProtectProcess(_In_ ULONG ProcessId);
NTSTATUS QacUnprotectProcess(_In_ ULONG ProcessId);
ULONG QacCopyProtectedProcessIds(_Out_writes_(Capacity) PULONG Buffer, _In_ ULONG Capacity);
BOOLEAN QacAreObCallbacksActive(VOID);

VOID QacScanSystemThreadStartAddresses(VOID);
VOID QacScanBigPoolForPeImages(VOID);

VOID QacCheckInterruptAndSyscallEntries(VOID);
VOID QacCheckDriverObjects(VOID);
NTSTATUS QacCaptureKernelTextBaseline(VOID);
VOID QacVerifyKernelText(VOID);
BOOLEAN QacIsKernelTextBaselineReady(VOID);

VOID QacCheckHypervisorPresence(VOID);

NTSTATUS QacStartScanScheduler(VOID);
VOID QacStopScanScheduler(VOID);
VOID QacRunFullScan(VOID);
ULONG64 QacGetCompletedScanCount(VOID);
