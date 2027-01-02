#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace v3opt {

struct HybridTopology {
    bool is_hybrid = false;
    DWORD_PTR pcore_mask = 0;
    DWORD_PTR ecore_mask = 0;
    DWORD_PTR all_mask = 0;
    std::vector<DWORD> pcore_logical_ordered; // physical P-cores first, then SMT siblings
};

// Detects Intel hybrid P-core / E-core topology via GetLogicalProcessorInformationEx.
HybridTopology DetectHybridTopology();

// Experimental (DISABLED by default per Cycle-4 +34 s/yr lock-convoy disproof; opt-in via V3OPT_ENABLE_THREAD_HOOK=1).
// Idempotent; UninstallThreadSchedulerHooks restores the host IAT safely prior to DLL unload.
bool InstallThreadSchedulerHooks(const HybridTopology& topo);
bool UninstallThreadSchedulerHooks();

// In-process IAT hook on D3DCOMPILER_47.dll!D3DCompile for collision-free DXBC dedup cache.
// Defaults to opt_level=1 (vanilla Flags1=0x0, bit-identical DXBC). Override via V3OPT_SHADER_OPT_LEVEL=0|1|3.
// Idempotent; UninstallShaderCompileHook restores the host IAT safely prior to DLL unload.
bool InstallShaderCompileHook();
bool UninstallShaderCompileHook();
UINT RewriteShaderOptimizationFlags(UINT flags1, UINT opt_level_override);
bool DumpShaderCompileStatsCsv(const char* output_path);

// Scans a PE x64 image (live HMODULE or offline section-aligned image buffer) for MSVC x64 RTTI
// descriptors matching concrete CTickTask_* (including template-parameterized tasks) / NTickTasks::*.
struct DiscoveredTickTask {
    std::string mangled_name;
    uint32_t vtable_rva = 0;
    uint64_t slot0_va = 0;
    uint64_t slot1_va = 0;
};
std::vector<DiscoveredTickTask> DiscoverTickTaskVtablesFromImage(const uint8_t* image_base, size_t image_size);
std::vector<DiscoveredTickTask> DiscoverTickTaskVtables(HMODULE game_module);

// Writes discovered vtable inventory to disk.
bool DumpDiscoveredTickTasksCsv(const char* output_path, const std::vector<DiscoveredTickTask>& tasks);

// Precision-relaxed AVX2+FMA3 kernels + FP64 / CFixedPoint references (offline benchmark & self-test).
struct PopGrowthSoA {
    const float* sol;         // Standard of Living [0..100]
    const float* population;  // Workforce + Dependents
    float* net_growth_out;    // Monthly net population delta
    size_t count;
};

void ComputePopGrowth_ScalarFp64(const float* sol, const float* population, double* out, size_t count);
void ComputePopGrowth_ScalarFixedPoint(const float* sol, const float* population, float* out, size_t count);
void ComputePopGrowth_Avx2Fma(const PopGrowthSoA& soa);
void ComputePopGrowth_Avx2Fma_MT(const PopGrowthSoA& soa, size_t num_threads, DWORD_PTR affinity_mask = 0);

void ComputePopNeedsDot64_ScalarFp64(const float* pop_weights_n_by_64, const float* market_prices_64, double* out_n, size_t n);
void ComputePopNeedsDot64_Avx2Fma(const float* pop_weights_n_by_64, const float* market_prices_64, float* out_n, size_t n);
void ComputePopNeedsDot64_Avx2Fma_MT(const float* pop_weights_n_by_64, const float* market_prices_64, float* out_n, size_t n, size_t num_threads, DWORD_PTR affinity_mask = 0);

} // namespace v3opt
