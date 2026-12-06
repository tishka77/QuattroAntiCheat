#pragma once

#define QAC_SYSTEM_PROCESS_INFORMATION_CLASS 5
#define QAC_SYSTEM_BIGPOOL_INFORMATION_CLASS 0x42

#define QAC_PROCESS_TERMINATE       0x0001
#define QAC_PROCESS_CREATE_THREAD   0x0002
#define QAC_PROCESS_VM_OPERATION    0x0008
#define QAC_PROCESS_VM_READ         0x0010
#define QAC_PROCESS_VM_WRITE        0x0020
#define QAC_PROCESS_DUP_HANDLE      0x0040
#define QAC_PROCESS_SUSPEND_RESUME  0x0800

#define QAC_THREAD_SUSPEND_RESUME   0x0002
#define QAC_THREAD_GET_CONTEXT      0x0008
#define QAC_THREAD_SET_CONTEXT      0x0010
#define QAC_THREAD_SET_INFORMATION  0x0020

#define QAC_MSR_LSTAR 0xC0000082

#define QAC_DIRECTORY_QUERY 0x0001

typedef struct _QAC_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    CLIENT_ID ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} QAC_SYSTEM_THREAD_INFORMATION;

typedef struct _QAC_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    QAC_SYSTEM_THREAD_INFORMATION Threads[1];
} QAC_SYSTEM_PROCESS_INFORMATION;

typedef struct _QAC_SYSTEM_BIGPOOL_ENTRY {
    ULONG_PTR VirtualAddressAndFlags;
    SIZE_T SizeInBytes;
    union {
        UCHAR Tag[4];
        ULONG TagValue;
    };
} QAC_SYSTEM_BIGPOOL_ENTRY;

typedef struct _QAC_SYSTEM_BIGPOOL_INFORMATION {
    ULONG Count;
    QAC_SYSTEM_BIGPOOL_ENTRY Entries[1];
} QAC_SYSTEM_BIGPOOL_INFORMATION;

typedef struct _QAC_OBJECT_DIRECTORY_INFORMATION {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} QAC_OBJECT_DIRECTORY_INFORMATION;

#pragma pack(push, 1)
typedef struct _QAC_DESCRIPTOR_TABLE_REGISTER {
    USHORT Limit;
    ULONG64 Base;
} QAC_DESCRIPTOR_TABLE_REGISTER;
#pragma pack(pop)

typedef struct _QAC_IDT_ENTRY {
    USHORT OffsetLow;
    USHORT Selector;
    USHORT InterruptStackIndex : 3;
    USHORT Reserved0 : 5;
    USHORT GateType : 5;
    USHORT PrivilegeLevel : 2;
    USHORT Present : 1;
    USHORT OffsetMiddle;
    ULONG OffsetHigh;
    ULONG Reserved1;
} QAC_IDT_ENTRY;

C_ASSERT(sizeof(QAC_SYSTEM_THREAD_INFORMATION) == 0x50);
C_ASSERT(FIELD_OFFSET(QAC_SYSTEM_PROCESS_INFORMATION, Threads) == 0x100);
C_ASSERT(sizeof(QAC_SYSTEM_BIGPOOL_ENTRY) == 0x18);
C_ASSERT(sizeof(QAC_IDT_ENTRY) == 16);
C_ASSERT(sizeof(QAC_DESCRIPTOR_TABLE_REGISTER) == 10);

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass,
    _Out_writes_bytes_opt_(SystemInformationLength) PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength);

NTSYSAPI NTSTATUS NTAPI ZwOpenDirectoryObject(
    _Out_ PHANDLE DirectoryHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes);

NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryObject(
    _In_ HANDLE DirectoryHandle,
    _Out_writes_bytes_opt_(Length) PVOID Buffer,
    _In_ ULONG Length,
    _In_ BOOLEAN ReturnSingleEntry,
    _In_ BOOLEAN RestartScan,
    _Inout_ PULONG Context,
    _Out_opt_ PULONG ReturnLength);

NTKERNELAPI NTSTATUS ObReferenceObjectByName(
    _In_ PUNICODE_STRING ObjectName,
    _In_ ULONG Attributes,
    _In_opt_ PACCESS_STATE AccessState,
    _In_opt_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_TYPE ObjectType,
    _In_ KPROCESSOR_MODE AccessMode,
    _Inout_opt_ PVOID ParseContext,
    _Out_ PVOID* Object);

extern POBJECT_TYPE* IoDriverObjectType;
