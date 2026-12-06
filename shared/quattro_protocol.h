#pragma once

#define QAC_DEVICE_NAME      L"\\Device\\QuattroAntiCheat"
#define QAC_SYMLINK_NAME     L"\\DosDevices\\QuattroAntiCheat"
#define QAC_USER_DEVICE_PATH L"\\\\.\\QuattroAntiCheat"

#define QAC_DEVICE_TYPE 0x8A51

#define IOCTL_QAC_PROTECT_PROCESS   CTL_CODE(QAC_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_QAC_UNPROTECT_PROCESS CTL_CODE(QAC_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_QAC_RUN_FULL_SCAN     CTL_CODE(QAC_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_QAC_READ_EVENTS       CTL_CODE(QAC_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_QAC_QUERY_STATUS      CTL_CODE(QAC_DEVICE_TYPE, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define QAC_MAX_PROTECTED_PROCESSES 8
#define QAC_EVENT_DETAIL_LENGTH     96

typedef enum _QAC_EVENT_TYPE {
    QacEventNone = 0,
    QacEventUnbackedSystemThread,
    QacEventPeImageInBigPool,
    QacEventProcessHandleStripped,
    QacEventThreadHandleStripped,
    QacEventIdtHandlerOutsideKernel,
    QacEventSyscallEntryRelocated,
    QacEventDispatchRoutineHijacked,
    QacEventHypervisorReported,
    QacEventCpuidTimingAnomaly,
    QacEventKernelTextModified
} QAC_EVENT_TYPE;

typedef enum _QAC_SEVERITY {
    QacSeverityInfo = 0,
    QacSeverityWarning,
    QacSeverityCritical
} QAC_SEVERITY;

typedef struct _QAC_PROCESS_REQUEST {
    unsigned long ProcessId;
} QAC_PROCESS_REQUEST;

typedef struct _QAC_EVENT {
    unsigned long long Timestamp;
    unsigned long Type;
    unsigned long Severity;
    unsigned long SourceProcessId;
    unsigned long TargetProcessId;
    unsigned long long Address;
    unsigned long long Value;
    wchar_t Detail[QAC_EVENT_DETAIL_LENGTH];
} QAC_EVENT;

typedef struct _QAC_STATUS {
    unsigned long DriverVersion;
    unsigned long ProtectedProcessCount;
    unsigned long ProtectedProcessIds[QAC_MAX_PROTECTED_PROCESSES];
    unsigned long long CompletedScans;
    unsigned long long TotalEvents;
    unsigned long long DroppedEvents;
    unsigned long ObCallbacksActive;
    unsigned long KernelTextBaselineReady;
} QAC_STATUS;

#define QAC_DRIVER_VERSION 0x00010000
