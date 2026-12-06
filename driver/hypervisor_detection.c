#include "quattro.h"

#define QAC_CPUID_FEATURE_LEAF 1
#define QAC_CPUID_HYPERVISOR_VENDOR_LEAF 0x40000000
#define QAC_HYPERVISOR_PRESENT_BIT (1u << 31)
#define QAC_TIMING_SAMPLE_COUNT 64
#define QAC_CPUID_EXIT_THRESHOLD_CYCLES 750

typedef struct _QAC_CPUID_TIMING {
    ULONG64 MinimumCpuidCycles;
    ULONG64 MinimumBaselineCycles;
} QAC_CPUID_TIMING;

static BOOLEAN g_HypervisorAlreadyReported;

static BOOLEAN QacIsHypervisorBitSet(VOID)
{
    int registers[4];
    __cpuid(registers, QAC_CPUID_FEATURE_LEAF);
    return ((ULONG)registers[2] & QAC_HYPERVISOR_PRESENT_BIT) != 0;
}

static VOID QacReadHypervisorVendor(_Out_writes_(13) PCHAR Vendor)
{
    int registers[4];
    __cpuid(registers, QAC_CPUID_HYPERVISOR_VENDOR_LEAF);
    RtlCopyMemory(Vendor + 0, &registers[1], 4);
    RtlCopyMemory(Vendor + 4, &registers[2], 4);
    RtlCopyMemory(Vendor + 8, &registers[3], 4);
    Vendor[12] = '\0';

    for (ULONG index = 0; index < 12; index++) {
        if (Vendor[index] != '\0' && (Vendor[index] < 0x20 || Vendor[index] > 0x7E)) {
            Vendor[index] = '?';
        }
    }
}

static QAC_CPUID_TIMING QacMeasureCpuidTiming(VOID)
{
    QAC_CPUID_TIMING timing;
    timing.MinimumCpuidCycles = MAXULONG64;
    timing.MinimumBaselineCycles = MAXULONG64;

    KIRQL oldIrql;
    KeRaiseIrql(HIGH_LEVEL, &oldIrql);

    for (ULONG sample = 0; sample < QAC_TIMING_SAMPLE_COUNT; sample++) {
        int registers[4];

        _mm_lfence();
        ULONG64 start = __rdtsc();
        _mm_lfence();
        __cpuid(registers, 0);
        _mm_lfence();
        ULONG64 elapsed = __rdtsc() - start;
        if (elapsed < timing.MinimumCpuidCycles) {
            timing.MinimumCpuidCycles = elapsed;
        }

        _mm_lfence();
        start = __rdtsc();
        _mm_lfence();
        _mm_lfence();
        elapsed = __rdtsc() - start;
        if (elapsed < timing.MinimumBaselineCycles) {
            timing.MinimumBaselineCycles = elapsed;
        }
    }

    KeLowerIrql(oldIrql);
    return timing;
}

VOID QacCheckHypervisorPresence(VOID)
{
    BOOLEAN hypervisorBitSet = QacIsHypervisorBitSet();
    QAC_CPUID_TIMING timing = QacMeasureCpuidTiming();
    ULONG64 cpuidCost = timing.MinimumCpuidCycles > timing.MinimumBaselineCycles
        ? timing.MinimumCpuidCycles - timing.MinimumBaselineCycles
        : 0;

    if (hypervisorBitSet) {
        if (g_HypervisorAlreadyReported) {
            return;
        }
        g_HypervisorAlreadyReported = TRUE;

        CHAR vendor[13];
        QacReadHypervisorVendor(vendor);
        QacReportEvent(
            QacEventHypervisorReported,
            QacSeverityInfo,
            0,
            0,
            0,
            cpuidCost,
            L"hypervisor reported by CPUID: '%hs', cpuid cost %llu cycles",
            vendor,
            cpuidCost);
        return;
    }

    if (cpuidCost > QAC_CPUID_EXIT_THRESHOLD_CYCLES) {
        QacReportEvent(
            QacEventCpuidTimingAnomaly,
            QacSeverityCritical,
            0,
            0,
            0,
            0,
            L"cpuid costs %llu cycles while hypervisor bit is clear",
            cpuidCost);
    }
}
