#include "quattro.h"

typedef struct _QAC_EVENT_LOG {
    KSPIN_LOCK Lock;
    ULONG Head;
    ULONG Count;
    ULONG64 TotalEvents;
    ULONG64 DroppedEvents;
    QAC_EVENT Entries[QAC_EVENT_LOG_CAPACITY];
} QAC_EVENT_LOG;

#define QAC_KNOWN_FINDING_CAPACITY 256

typedef struct _QAC_KNOWN_FINDINGS {
    KSPIN_LOCK Lock;
    ULONG NextSlot;
    ULONG64 Keys[QAC_KNOWN_FINDING_CAPACITY];
} QAC_KNOWN_FINDINGS;

static QAC_EVENT_LOG g_EventLog;
static QAC_KNOWN_FINDINGS g_KnownFindings;

VOID QacInitializeEventLog(VOID)
{
    RtlZeroMemory(&g_EventLog, sizeof(g_EventLog));
    KeInitializeSpinLock(&g_EventLog.Lock);
    RtlZeroMemory(&g_KnownFindings, sizeof(g_KnownFindings));
    KeInitializeSpinLock(&g_KnownFindings.Lock);
}

static BOOLEAN QacIsScanFinding(_In_ QAC_EVENT_TYPE Type)
{
    return Type != QacEventProcessHandleStripped && Type != QacEventThreadHandleStripped;
}

static BOOLEAN QacRememberFinding(_In_ QAC_EVENT_TYPE Type, _In_ ULONG64 Address, _In_ ULONG64 Value)
{
    ULONG64 key = ((ULONG64)Type << 56) ^ Address ^ (Value * 0x9E3779B97F4A7C15ULL);
    if (key == 0) {
        key = 1;
    }

    BOOLEAN isNew = TRUE;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_KnownFindings.Lock, &oldIrql);

    for (ULONG index = 0; index < QAC_KNOWN_FINDING_CAPACITY; index++) {
        if (g_KnownFindings.Keys[index] == key) {
            isNew = FALSE;
            break;
        }
    }

    if (isNew) {
        g_KnownFindings.Keys[g_KnownFindings.NextSlot] = key;
        g_KnownFindings.NextSlot = (g_KnownFindings.NextSlot + 1) % QAC_KNOWN_FINDING_CAPACITY;
    }

    KeReleaseSpinLock(&g_KnownFindings.Lock, oldIrql);
    return isNew;
}

static VOID QacAppendEvent(_In_ const QAC_EVENT* Event)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_EventLog.Lock, &oldIrql);

    ULONG slot = (g_EventLog.Head + g_EventLog.Count) % QAC_EVENT_LOG_CAPACITY;
    if (g_EventLog.Count == QAC_EVENT_LOG_CAPACITY) {
        g_EventLog.Head = (g_EventLog.Head + 1) % QAC_EVENT_LOG_CAPACITY;
        g_EventLog.DroppedEvents++;
    } else {
        g_EventLog.Count++;
    }

    g_EventLog.Entries[slot] = *Event;
    g_EventLog.TotalEvents++;

    KeReleaseSpinLock(&g_EventLog.Lock, oldIrql);
}

VOID QacReportEvent(
    _In_ QAC_EVENT_TYPE Type,
    _In_ QAC_SEVERITY Severity,
    _In_ ULONG SourceProcessId,
    _In_ ULONG TargetProcessId,
    _In_ ULONG64 Address,
    _In_ ULONG64 Value,
    _In_z_ _Printf_format_string_ PCWSTR Format,
    ...)
{
    if (QacIsScanFinding(Type) && !QacRememberFinding(Type, Address, Value)) {
        return;
    }

    QAC_EVENT event;
    RtlZeroMemory(&event, sizeof(event));

    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    event.Timestamp = (ULONG64)now.QuadPart;
    event.Type = (ULONG)Type;
    event.Severity = (ULONG)Severity;
    event.SourceProcessId = SourceProcessId;
    event.TargetProcessId = TargetProcessId;
    event.Address = Address;
    event.Value = Value;

    va_list arguments;
    va_start(arguments, Format);
    RtlStringCchVPrintfW(event.Detail, QAC_EVENT_DETAIL_LENGTH, Format, arguments);
    va_end(arguments);

    QacAppendEvent(&event);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[QuattroAntiCheat] type=%lu severity=%lu address=%llx %ws\n",
        event.Type, event.Severity, event.Address, event.Detail);
}

ULONG QacDrainEvents(_Out_writes_(Capacity) QAC_EVENT* Buffer, _In_ ULONG Capacity)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_EventLog.Lock, &oldIrql);

    ULONG copied = 0;
    while (copied < Capacity && g_EventLog.Count > 0) {
        Buffer[copied++] = g_EventLog.Entries[g_EventLog.Head];
        g_EventLog.Head = (g_EventLog.Head + 1) % QAC_EVENT_LOG_CAPACITY;
        g_EventLog.Count--;
    }

    KeReleaseSpinLock(&g_EventLog.Lock, oldIrql);
    return copied;
}

VOID QacGetEventCounters(_Out_ PULONG64 TotalEvents, _Out_ PULONG64 DroppedEvents)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_EventLog.Lock, &oldIrql);
    *TotalEvents = g_EventLog.TotalEvents;
    *DroppedEvents = g_EventLog.DroppedEvents;
    KeReleaseSpinLock(&g_EventLog.Lock, oldIrql);
}
