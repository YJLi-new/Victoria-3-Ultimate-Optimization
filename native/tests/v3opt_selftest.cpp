#include "v3opt.h"
#include "phase_clock/task_hours.hpp"
#include <d3dcompiler.h>
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <limits>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "[FAIL] %s (line %d): %s\n", __func__, __LINE__, msg); \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

double QpcMs(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

// Lightweight spin-wait worker pool with dynamic atomic work-stealing chunks so hybrid P+E cores
// are load-balanced without OS kernel WaitOnAddress wakeup jitter or slow E-core static tail stalls.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional cache-line padding on hot atomics to avoid false sharing
#endif
class WorkerPool {
public:
    WorkerPool(size_t n_threads, const std::vector<DWORD>& pin_lps)
        : n_threads_(std::max<size_t>(1, n_threads)) {
        workers_.reserve(n_threads_ - 1);
        for (size_t t = 1; t < n_threads_; ++t) {
            DWORD pin = (!pin_lps.empty()) ? pin_lps[t % pin_lps.size()] : DWORD(-1);
            workers_.emplace_back([this, pin]() {
                if (pin != DWORD(-1)) {
                    SetThreadAffinityMask(GetCurrentThread(), static_cast<DWORD_PTR>(1) << pin);
                }
                ready_.fetch_add(1, std::memory_order_release);
                uint64_t seen = 0;
                while (true) {
                    uint32_t spins = 0;
                    while (gen_.load(std::memory_order_acquire) == seen) {
                        if (++spins < 65536) _mm_pause();
                        else SwitchToThread();
                    }
                    seen = gen_.load(std::memory_order_acquire);
                    if (stop_.load(std::memory_order_acquire)) break;
                    RunWorkStealing();
                    done_.fetch_add(1, std::memory_order_release);
                }
            });
        }
        if (!pin_lps.empty()) {
            old_main_aff_ = SetThreadAffinityMask(GetCurrentThread(), static_cast<DWORD_PTR>(1) << pin_lps[0]);
        }
        while (ready_.load(std::memory_order_acquire) < workers_.size()) {
            _mm_pause();
        }
    }

    ~WorkerPool() {
        stop_.store(true, std::memory_order_release);
        gen_.fetch_add(1, std::memory_order_release);
        for (auto& w : workers_) w.join();
        if (old_main_aff_ != 0) {
            SetThreadAffinityMask(GetCurrentThread(), old_main_aff_);
        }
    }

    template <typename Fn>
    void ParallelChunks(size_t total, size_t chunk_size, Fn&& fn) {
        if (n_threads_ == 1 || total <= chunk_size) {
            fn(0, total);
            return;
        }
        total_ = total;
        chunk_ = chunk_size;
        next_idx_.store(0, std::memory_order_relaxed);
        done_.store(0, std::memory_order_relaxed);
        chunk_fn_ = [&](size_t s, size_t e) { fn(s, e); };
        gen_.fetch_add(1, std::memory_order_release);
        RunWorkStealing();
        const size_t target = n_threads_ - 1;
        uint32_t spins = 0;
        while (done_.load(std::memory_order_acquire) < target) {
            if (++spins < 65536) _mm_pause();
            else SwitchToThread();
        }
    }

private:
    void RunWorkStealing() {
        while (true) {
            const size_t s = next_idx_.fetch_add(chunk_, std::memory_order_relaxed);
            if (s >= total_) break;
            const size_t e = std::min(s + chunk_, total_);
            chunk_fn_(s, e);
        }
    }

    size_t n_threads_;
    alignas(64) std::atomic<uint64_t> gen_{0};
    alignas(64) std::atomic<size_t> done_{0};
    alignas(64) std::atomic<size_t> next_idx_{0};
    alignas(64) std::atomic<bool> stop_{false};
    alignas(64) std::atomic<size_t> ready_{0};
    alignas(64) size_t total_ = 0;
    size_t chunk_ = 1024;
    std::function<void(size_t, size_t)> chunk_fn_;
    std::vector<std::thread> workers_;
    DWORD_PTR old_main_aff_ = 0;
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

void TestVersionProxyDll(const std::wstring& dll_path) {
    std::printf("[TEST 1] Proxy version.dll load, 17 exports, System32 forwarding, & unload safety...\n");
    // 1a. Standard pass-through (no hooks enabled)
    SetEnvironmentVariableA("V3OPT_FORCE_INIT", nullptr);
    SetEnvironmentVariableA("V3OPT_ENABLE_SHADER_HOOK", nullptr);
    SetEnvironmentVariableA("V3OPT_ENABLE_THREAD_HOOK", nullptr);
    HMODULE proxy = LoadLibraryW(dll_path.c_str());
    CHECK(proxy != nullptr, "Failed to LoadLibraryW compiled version.dll");
    if (!proxy) return;

    const char* kExports[17] = {
        "GetFileVersionInfoA",
        "GetFileVersionInfoByHandle",
        "GetFileVersionInfoExA",
        "GetFileVersionInfoExW",
        "GetFileVersionInfoSizeA",
        "GetFileVersionInfoSizeExA",
        "GetFileVersionInfoSizeExW",
        "GetFileVersionInfoSizeW",
        "GetFileVersionInfoW",
        "VerFindFileA",
        "VerFindFileW",
        "VerInstallFileA",
        "VerInstallFileW",
        "VerLanguageNameA",
        "VerLanguageNameW",
        "VerQueryValueA",
        "VerQueryValueW",
    };
    for (const char* name : kExports) {
        FARPROC p = GetProcAddress(proxy, name);
        CHECK(p != nullptr, name);
    }

    using SizeWFn = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
    using InfoWFn = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
    using QueryWFn = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);
    using LangWFn = DWORD(WINAPI*)(DWORD, LPWSTR, DWORD);

    auto pSizeW  = reinterpret_cast<SizeWFn>(GetProcAddress(proxy, "GetFileVersionInfoSizeW"));
    auto pInfoW  = reinterpret_cast<InfoWFn>(GetProcAddress(proxy, "GetFileVersionInfoW"));
    auto pQueryW = reinterpret_cast<QueryWFn>(GetProcAddress(proxy, "VerQueryValueW"));
    auto pLangW  = reinterpret_cast<LangWFn>(GetProcAddress(proxy, "VerLanguageNameW"));

    wchar_t sys_dir[MAX_PATH]{};
    GetSystemDirectoryW(sys_dir, MAX_PATH);
    std::wstring kernel32_path = std::wstring(sys_dir) + L"\\kernel32.dll";
    std::wstring real_ver_path = std::wstring(sys_dir) + L"\\version.dll";

    DWORD handle_proxy = 0;
    DWORD sz_proxy = pSizeW ? pSizeW(kernel32_path.c_str(), &handle_proxy) : 0;
    CHECK(sz_proxy > 0, "Proxy GetFileVersionInfoSizeW(kernel32.dll) returned 0");

    // Verify GetLastError() preservation on missing file
    SetLastError(0);
    DWORD missing_sz = pSizeW ? pSizeW(L"Z:\\v3opt_nonexistent_test_file_12345.dll", &handle_proxy) : 1;
    DWORD missing_err = GetLastError();
    CHECK(missing_sz == 0 && missing_err != 0, "Proxy GetFileVersionInfoSizeW did not preserve failure GetLastError()");

    std::vector<uint8_t> buf_proxy(sz_proxy);
    BOOL ok_proxy = pInfoW ? pInfoW(kernel32_path.c_str(), 0, sz_proxy, buf_proxy.data()) : FALSE;
    CHECK(ok_proxy == TRUE, "Proxy GetFileVersionInfoW(kernel32.dll) failed");

    VS_FIXEDFILEINFO* ffi_proxy = nullptr;
    UINT ffi_len_proxy = 0;
    BOOL q_proxy = pQueryW ? pQueryW(buf_proxy.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi_proxy), &ffi_len_proxy) : FALSE;
    CHECK(q_proxy == TRUE && ffi_proxy != nullptr && ffi_len_proxy >= sizeof(VS_FIXEDFILEINFO),
          "Proxy VerQueryValueW failed");

    // Compare against real System32\version.dll
    HMODULE real_mod = LoadLibraryExW(real_ver_path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(real_mod != nullptr, "Failed to load System32 version.dll");
    if (real_mod && ffi_proxy) {
        auto rSizeW  = reinterpret_cast<SizeWFn>(GetProcAddress(real_mod, "GetFileVersionInfoSizeW"));
        auto rInfoW  = reinterpret_cast<InfoWFn>(GetProcAddress(real_mod, "GetFileVersionInfoW"));
        auto rQueryW = reinterpret_cast<QueryWFn>(GetProcAddress(real_mod, "VerQueryValueW"));
        DWORD h_real = 0;
        DWORD sz_real = rSizeW(kernel32_path.c_str(), &h_real);
        std::vector<uint8_t> buf_real(sz_real);
        BOOL ok_real = rInfoW(kernel32_path.c_str(), 0, sz_real, buf_real.data());
        VS_FIXEDFILEINFO* ffi_real = nullptr;
        UINT ffi_len_real = 0;
        BOOL q_real = ok_real && rQueryW(buf_real.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi_real), &ffi_len_real);
        CHECK(q_real == TRUE && sz_proxy == sz_real, "Size mismatch between proxy and System32 version.dll");
        if (q_real && ffi_real) {
            CHECK(ffi_proxy->dwFileVersionMS == ffi_real->dwFileVersionMS &&
                  ffi_proxy->dwFileVersionLS == ffi_real->dwFileVersionLS,
                  "VS_FIXEDFILEINFO mismatch between proxy and System32 version.dll");
            std::printf("  kernel32.dll version verified via proxy: %u.%u.%u.%u\n",
                HIWORD(ffi_proxy->dwFileVersionMS), LOWORD(ffi_proxy->dwFileVersionMS),
                HIWORD(ffi_proxy->dwFileVersionLS), LOWORD(ffi_proxy->dwFileVersionLS));
        }
        FreeLibrary(real_mod);
    }

    wchar_t lang_buf[128]{};
    DWORD lang_len = pLangW ? pLangW(0x0409, lang_buf, 128) : 0;
    CHECK(lang_len > 0, "Proxy VerLanguageNameW(0x0409) failed");

    BOOL freed = FreeLibrary(proxy);
    CHECK(freed == TRUE, "FreeLibrary(proxy version.dll) failed");

    // 1b. Regression test: V3OPT_FORCE_INIT=1 installs IAT hook -> FreeLibrary MUST restore IAT cleanly
    // so subsequent D3DCompile calls do not jump into unmapped version.dll code (0xC0000005).
    SetEnvironmentVariableA("V3OPT_FORCE_INIT", "1");
    SetEnvironmentVariableA("V3OPT_SHADER_OPT_LEVEL", "1");
    HMODULE proxy_init = LoadLibraryW(dll_path.c_str());
    CHECK(proxy_init != nullptr, "Failed to reload version.dll under V3OPT_FORCE_INIT=1");
    if (proxy_init) {
        auto pSizeW2 = reinterpret_cast<SizeWFn>(GetProcAddress(proxy_init, "GetFileVersionInfoSizeW"));
        DWORD h2 = 0;
        CHECK(pSizeW2 && pSizeW2(kernel32_path.c_str(), &h2) > 0,
              "V3OPT_FORCE_INIT proxy GetFileVersionInfoSizeW failed");

        const char* tiny_cs =
            "RWStructuredBuffer<float> o : register(u0);"
            "[numthreads(1,1,1)] void main(uint3 i : SV_DispatchThreadID) { o[i.x] = 1.0; }";
        ID3DBlob* b_active = nullptr;
        HRESULT hr_active = D3DCompile(tiny_cs, std::strlen(tiny_cs), "tiny_active.hlsl",
                                       nullptr, nullptr, "main", "cs_5_0", 0, 0, &b_active, nullptr);
        CHECK(SUCCEEDED(hr_active) && b_active != nullptr,
              "D3DCompile while V3OPT_FORCE_INIT proxy loaded failed");
        if (b_active) b_active->Release();

        CHECK(FreeLibrary(proxy_init) == TRUE, "FreeLibrary(V3OPT_FORCE_INIT proxy) failed");

        // Must NOT crash after unloading version.dll!
        ID3DBlob* b_after = nullptr;
        HRESULT hr_after = D3DCompile(tiny_cs, std::strlen(tiny_cs), "tiny_after.hlsl",
                                      nullptr, nullptr, "main", "cs_5_0", 0, 0, &b_after, nullptr);
        CHECK(SUCCEEDED(hr_after) && b_after != nullptr && b_after->GetBufferSize() > 0,
              "D3DCompile after FreeLibrary(version.dll) failed (IAT hook not restored!)");
        if (b_after) b_after->Release();
        std::printf("  V3OPT_FORCE_INIT=1 load -> D3DCompile -> FreeLibrary -> D3DCompile survived cleanly.\n");
    }
    SetEnvironmentVariableA("V3OPT_FORCE_INIT", nullptr);
}

void TestShaderHookAndHlsl(const std::string& hlsl_path) {
    std::printf("[TEST 2] Shader flag rewrite, real HLSL cs_5_0 compile, idempotency, & IAT dedup cache...\n");
    CHECK(v3opt::RewriteShaderOptimizationFlags(D3DCOMPILE_OPTIMIZATION_LEVEL3, 1) == D3DCOMPILE_OPTIMIZATION_LEVEL1,
          "O1 override should produce Flags1=0x0");
    CHECK(v3opt::RewriteShaderOptimizationFlags(0, 0) == D3DCOMPILE_OPTIMIZATION_LEVEL0,
          "O0 override should produce 0x4000");
    CHECK(v3opt::RewriteShaderOptimizationFlags(D3DCOMPILE_OPTIMIZATION_LEVEL3, 3) == D3DCOMPILE_OPTIMIZATION_LEVEL3,
          "O3 override should preserve caller flags");

    std::ifstream ifs(hlsl_path, std::ios::binary);
    CHECK(ifs.good(), "Failed to open shaders/v3_pop_needs.hlsl");
    std::string hlsl((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    CHECK(!hlsl.empty(), "Empty HLSL shader file");

    // Install IAT hook TWICE to verify idempotency (regression test for 0xC00000FD infinite recursion)
    SetEnvironmentVariableA("V3OPT_SHADER_OPT_LEVEL", "1");
    CHECK(v3opt::InstallShaderCompileHook(), "First InstallShaderCompileHook failed on selftest IAT");
    CHECK(v3opt::InstallShaderCompileHook(), "Second (idempotent) InstallShaderCompileHook failed");

    ID3DBlob* blob1 = nullptr;
    ID3DBlob* err1 = nullptr;
    HRESULT hr1 = D3DCompile(hlsl.data(), hlsl.size(), "v3_pop_needs.hlsl", nullptr, nullptr,
                             "CSMain", "cs_5_0", 0, 0, &blob1, &err1);
    if (err1) {
        std::fprintf(stderr, "  HLSL msg: %.*s\n",
            static_cast<int>(err1->GetBufferSize()),
            reinterpret_cast<const char*>(err1->GetBufferPointer()));
        err1->Release();
    }
    CHECK(SUCCEEDED(hr1) && blob1 != nullptr && blob1->GetBufferSize() > 0, "First D3DCompile(v3_pop_needs.hlsl) failed");

    ID3DBlob* blob2 = nullptr;
    ID3DBlob* err2 = nullptr;
    HRESULT hr2 = D3DCompile(hlsl.data(), hlsl.size(), "v3_pop_needs.hlsl", nullptr, nullptr,
                             "CSMain", "cs_5_0", 0, 0, &blob2, &err2);
    if (err2) err2->Release();
    CHECK(SUCCEEDED(hr2) && blob2 != nullptr, "Second (cached) D3DCompile failed");

    if (blob1 && blob2) {
        CHECK(blob1->GetBufferSize() == blob2->GetBufferSize(), "Cached DXBC size mismatch");
        CHECK(std::memcmp(blob1->GetBufferPointer(), blob2->GetBufferPointer(), blob1->GetBufferSize()) == 0,
              "Cached DXBC byte mismatch");
        std::printf("  v3_pop_needs.hlsl (cs_5_0) compiled cleanly: %zu bytes DXBC; cache hit byte-identical.\n",
            static_cast<size_t>(blob1->GetBufferSize()));
    }
    if (blob1) blob1->Release();
    if (blob2) blob2->Release();

    // Verify D3DCOMPILE_DEBUG distinguishes different pSourceName values (no debug-info collision)
    ID3DBlob *dbgA = nullptr, *dbgB = nullptr, *dbgA2 = nullptr;
    HRESULT hrA = D3DCompile(hlsl.data(), hlsl.size(), "dbg_file_A.hlsl", nullptr, nullptr,
                             "CSMain", "cs_5_0", D3DCOMPILE_DEBUG, 0, &dbgA, nullptr);
    HRESULT hrB = D3DCompile(hlsl.data(), hlsl.size(), "dbg_file_B.hlsl", nullptr, nullptr,
                             "CSMain", "cs_5_0", D3DCOMPILE_DEBUG, 0, &dbgB, nullptr);
    HRESULT hrA2 = D3DCompile(hlsl.data(), hlsl.size(), "dbg_file_A.hlsl", nullptr, nullptr,
                              "CSMain", "cs_5_0", D3DCOMPILE_DEBUG, 0, &dbgA2, nullptr);
    CHECK(SUCCEEDED(hrA) && SUCCEEDED(hrB) && SUCCEEDED(hrA2) && dbgA && dbgB && dbgA2,
          "D3DCOMPILE_DEBUG compiles failed");
    if (dbgA && dbgB) {
        const bool differs = (dbgA->GetBufferSize() != dbgB->GetBufferSize()) ||
                             (std::memcmp(dbgA->GetBufferPointer(), dbgB->GetBufferPointer(), dbgA->GetBufferSize()) != 0);
        CHECK(differs, "D3DCOMPILE_DEBUG outputs for different pSourceName unexpectedly collided");
    }
    if (dbgA) dbgA->Release();
    if (dbgB) dbgB->Release();
    if (dbgA2) dbgA2->Release();

    const char* stats_csv = "v3opt_selftest_shader_stats.csv";
    CHECK(v3opt::DumpShaderCompileStatsCsv(stats_csv), "DumpShaderCompileStatsCsv failed");
    std::ifstream sfs(stats_csv);
    std::string header, row;
    std::getline(sfs, header);
    std::getline(sfs, row);
    sfs.close();
    DeleteFileA(stats_csv);
    // Expected row: opt_level_override=1, compile_calls=5 (2 release + 3 debug), cache_hits=2 (1 release + 1 debug A repeat)
    CHECK(row.rfind("1,5,2,", 0) == 0, ("Unexpected shader stats row: " + row).c_str());

    // Verify clean UninstallShaderCompileHook restores original IAT and subsequent compile does not hit hook
    CHECK(v3opt::UninstallShaderCompileHook(), "UninstallShaderCompileHook failed");
    ID3DBlob* post_unhook = nullptr;
    HRESULT hr_post = D3DCompile(hlsl.data(), hlsl.size(), "post_unhook.hlsl", nullptr, nullptr,
                                 "CSMain", "cs_5_0", 0, 0, &post_unhook, nullptr);
    CHECK(SUCCEEDED(hr_post) && post_unhook != nullptr, "D3DCompile after UninstallShaderCompileHook failed");
    if (post_unhook) post_unhook->Release();
}

void TestRttiTickTaskDiscoveryOffline(const std::string& v3_exe_path) {
    std::printf("[TEST 3] Offline read-only PE RTTI CTickTask discovery (zero process launch)...\n");

    // Edge cases: null, empty, garbage, truncated
    CHECK(v3opt::DiscoverTickTaskVtablesFromImage(nullptr, 0).empty(), "Null image should return empty");
    uint8_t tiny[16]{};
    CHECK(v3opt::DiscoverTickTaskVtablesFromImage(tiny, sizeof(tiny)).empty(), "Tiny image should return empty");
    // Self module (should contain 0 CTickTask_* classes and never crash)
    CHECK(v3opt::DiscoverTickTaskVtables(GetModuleHandleW(nullptr)).empty(),
          "Non-Victoria3 module should yield 0 CTickTask entries");

    // Read-only file load of victoria3.exe into a local section-aligned byte buffer (NEVER executed)
    FILE* f = nullptr;
    if (fopen_s(&f, v3_exe_path.c_str(), "rb") != 0 || !f) {
        std::printf("  [SKIP] victoria3.exe not accessible at %s\n", v3_exe_path.c_str());
        return;
    }
    std::fseek(f, 0, SEEK_END);
    const long fsz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    CHECK(fsz > 4096, "victoria3.exe file size invalid");

    std::vector<uint8_t> raw(static_cast<size_t>(fsz));
    size_t got = std::fread(raw.data(), 1, raw.size(), f);
    std::fclose(f);
    CHECK(got == raw.size(), "Short read on victoria3.exe");

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE, "Invalid PE header");
    CHECK(nt->FileHeader.TimeDateStamp == 1796031117, "Unexpected PE TimeDateStamp for v1.15.3");

    const size_t img_sz = static_cast<size_t>(nt->OptionalHeader.SizeOfImage);
    std::vector<uint8_t> image(img_sz, 0);
    const size_t hdr_sz = std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size());
    std::memcpy(image.data(), raw.data(), hdr_sz);

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (sec->SizeOfRawData == 0) continue;
        const size_t dst_off = sec->VirtualAddress;
        const size_t src_off = sec->PointerToRawData;
        const size_t cp = std::min<size_t>({
            static_cast<size_t>(sec->SizeOfRawData),
            static_cast<size_t>(sec->Misc.VirtualSize),
            raw.size() > src_off ? raw.size() - src_off : 0,
            img_sz > dst_off ? img_sz - dst_off : 0
        });
        if (cp > 0) {
            std::memcpy(image.data() + dst_off, raw.data() + src_off, cp);
        }
    }
    raw.clear();
    raw.shrink_to_fit();

    auto tasks = v3opt::DiscoverTickTaskVtablesFromImage(image.data(), image.size());
    // Free image buffer immediately to prove DiscoveredTickTask::mangled_name owns its storage safely
    image.clear();
    image.shrink_to_fit();

    size_t n_ctick_plain = 0, n_ctick_tmpl = 0, n_ntick = 0;
    for (const auto& t : tasks) {
        if (t.mangled_name.find("?$CTickTask_") != std::string::npos) {
            ++n_ctick_tmpl;
            std::printf("    template task: %s (vtable RVA 0x%08X)\n", t.mangled_name.c_str(), t.vtable_rva);
        } else if (t.mangled_name.find("CTickTask_") != std::string::npos) {
            ++n_ctick_plain;
        } else if (t.mangled_name.find("@NTickTasks@@") != std::string::npos) {
            ++n_ntick;
        }
    }
    std::printf("  Offline read-only scan of victoria3.exe (v1.15.3): discovered %zu tasks (%zu plain CTickTask_*, %zu template CTickTask_*, %zu NTickTasks::*).\n",
        tasks.size(), n_ctick_plain, n_ctick_tmpl, n_ntick);
    CHECK(n_ctick_plain == 263 && n_ctick_tmpl == 5 && n_ntick == 4 && tasks.size() == 272,
          "Expected exactly 263 plain CTickTask_* + 5 template CTickTask_* + 4 NTickTasks::* = 272 tasks in v1.15.3");

    const char* tmp_csv = "v3opt_selftest_ticktasks.csv";
    CHECK(v3opt::DumpDiscoveredTickTasksCsv(tmp_csv, tasks), "DumpDiscoveredTickTasksCsv failed");
    DeleteFileA(tmp_csv);
}

void TestAvx2KernelsEdgeCasesAndAccuracy() {
    std::printf("[TEST 4] AVX2+FMA PopGrowth & PopNeedsDot64 edge cases & FP64/CFixedPoint accuracy...\n");

    // Null / empty safety
    v3opt::ComputePopGrowth_ScalarFp64(nullptr, nullptr, nullptr, 0);
    v3opt::ComputePopGrowth_ScalarFixedPoint(nullptr, nullptr, nullptr, 0);
    v3opt::ComputePopGrowth_Avx2Fma(v3opt::PopGrowthSoA{nullptr, nullptr, nullptr, 0});
    v3opt::ComputePopGrowth_Avx2Fma_MT(v3opt::PopGrowthSoA{nullptr, nullptr, nullptr, 0}, 6);
    v3opt::ComputePopNeedsDot64_ScalarFp64(nullptr, nullptr, nullptr, 0);
    v3opt::ComputePopNeedsDot64_Avx2Fma(nullptr, nullptr, nullptr, 0);
    v3opt::ComputePopNeedsDot64_Avx2Fma_MT(nullptr, nullptr, nullptr, 0, 6);

    // Boundary SoL knot test (exact knots + epsilons + zero/large pops)
    const std::vector<float> knot_sol = {
        0.0f, 0.5f, 4.9999f, 5.0f, 5.0001f, 9.9999f, 10.0f, 10.0001f,
        14.9999f, 15.0f, 15.0001f, 24.9999f, 25.0f, 25.0001f, 50.0f, 100.0f, 12.345f
    };
    const std::vector<float> knot_pop(knot_sol.size(), 50000.0f);
    std::vector<double> ref_fp64(knot_sol.size());
    std::vector<float> ref_fx(knot_sol.size());
    std::vector<float> out_avx(knot_sol.size());
    v3opt::ComputePopGrowth_ScalarFp64(knot_sol.data(), knot_pop.data(), ref_fp64.data(), knot_sol.size());
    v3opt::ComputePopGrowth_ScalarFixedPoint(knot_sol.data(), knot_pop.data(), ref_fx.data(), knot_sol.size());
    v3opt::ComputePopGrowth_Avx2Fma(v3opt::PopGrowthSoA{knot_sol.data(), knot_pop.data(), out_avx.data(), knot_sol.size()});

    double max_rel_fp64 = 0.0;
    for (size_t i = 0; i < knot_sol.size(); ++i) {
        CHECK(std::isfinite(out_avx[i]), "Non-finite AVX2 PopGrowth output");
        double denom = std::max(1.0, std::abs(ref_fp64[i]));
        max_rel_fp64 = std::max(max_rel_fp64, std::abs(static_cast<double>(out_avx[i]) - ref_fp64[i]) / denom);
    }
    CHECK(max_rel_fp64 < 1e-4, "Knot PopGrowth AVX2 vs FP64 relative error exceeded 1e-4");

    // Regression test (Mode 4): AVX2 8-wide vector lanes MUST match scalar tail bit-for-bit
    {
        std::vector<float> scalar_tail(knot_sol.size(), 0.0f);
        for (size_t i = 0; i < knot_sol.size(); ++i) {
            v3opt::ComputePopGrowth_Avx2Fma(v3opt::PopGrowthSoA{&knot_sol[i], &knot_pop[i], &scalar_tail[i], 1});
            CHECK(std::memcmp(&out_avx[i], &scalar_tail[i], sizeof(float)) == 0,
                  "PopGrowth AVX2 vector lane != scalar tail (FMA rounding mismatch)");
        }
    }

    // Regression test (Mode 3): MT helpers with explicit affinity_mask MUST restore caller thread affinity
    {
        auto topo = v3opt::DetectHybridTopology();
        DWORD_PTR proc_mask = 0, sys_mask = 0;
        if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) &&
            topo.pcore_mask != 0 && topo.pcore_mask != proc_mask) {
            SetThreadAffinityMask(GetCurrentThread(), proc_mask);
            const size_t n_aff = 8192;
            std::vector<float> s(n_aff, 12.5f), p(n_aff, 1000.0f), o(n_aff, 0.0f);
            v3opt::ComputePopGrowth_Avx2Fma_MT(v3opt::PopGrowthSoA{s.data(), p.data(), o.data(), n_aff}, 6, topo.pcore_mask);
            DWORD_PTR after_pg = SetThreadAffinityMask(GetCurrentThread(), proc_mask);
            CHECK(after_pg == proc_mask, "ComputePopGrowth_Avx2Fma_MT leaked caller thread affinity!");

            std::vector<float> w(n_aff * 64, 0.5f), pr(64, 20.0f);
            v3opt::ComputePopNeedsDot64_Avx2Fma_MT(w.data(), pr.data(), o.data(), n_aff, 6, topo.pcore_mask);
            DWORD_PTR after_pn = SetThreadAffinityMask(GetCurrentThread(), proc_mask);
            CHECK(after_pn == proc_mask, "ComputePopNeedsDot64_Avx2Fma_MT leaked caller thread affinity!");
        }
    }

    // Odd/non-multiple-of-8 lengths + MT bit-for-bit parity with 1T
    std::mt19937 rng(18360101);
    std::uniform_real_distribution<float> sol_dist(0.5f, 40.0f);
    std::uniform_real_distribution<float> pop_dist(100.0f, 50000.0f);
    std::uniform_real_distribution<float> w_dist(0.0f, 2.5f);
    std::uniform_real_distribution<float> p_dist(10.0f, 120.0f);

    float prices[64];
    for (int g = 0; g < 64; ++g) prices[g] = p_dist(rng);

    const size_t lengths[] = {1, 2, 7, 8, 9, 15, 16, 17, 63, 64, 65, 10000, 100000};
    double global_pg_rel = 0.0, global_pn_rel = 0.0;
    for (size_t n : lengths) {
        std::vector<float> sol(n), pop(n), avx1(n), avx_mt(n);
        std::vector<double> fp64(n);
        for (size_t i = 0; i < n; ++i) {
            sol[i] = sol_dist(rng);
            pop[i] = pop_dist(rng);
        }
        v3opt::ComputePopGrowth_ScalarFp64(sol.data(), pop.data(), fp64.data(), n);
        v3opt::ComputePopGrowth_Avx2Fma(v3opt::PopGrowthSoA{sol.data(), pop.data(), avx1.data(), n});
        v3opt::ComputePopGrowth_Avx2Fma_MT(v3opt::PopGrowthSoA{sol.data(), pop.data(), avx_mt.data(), n}, 6);

        for (size_t i = 0; i < n; ++i) {
            CHECK(avx1[i] == avx_mt[i], "PopGrowth MT != 1T");
            double denom = std::max(1.0, std::abs(fp64[i]));
            global_pg_rel = std::max(global_pg_rel, std::abs(static_cast<double>(avx1[i]) - fp64[i]) / denom);
        }

        if (n <= 100000) {
            std::vector<float> w(n * 64), out1(n), out_mt(n);
            std::vector<double> pn_fp64(n);
            for (size_t i = 0; i < n * 64; ++i) w[i] = w_dist(rng);
            v3opt::ComputePopNeedsDot64_ScalarFp64(w.data(), prices, pn_fp64.data(), n);
            v3opt::ComputePopNeedsDot64_Avx2Fma(w.data(), prices, out1.data(), n);
            v3opt::ComputePopNeedsDot64_Avx2Fma_MT(w.data(), prices, out_mt.data(), n, 6);
            for (size_t i = 0; i < n; ++i) {
                CHECK(out1[i] == out_mt[i], "PopNeedsDot64 MT != 1T");
                double denom = std::max(1.0, std::abs(pn_fp64[i]));
                global_pn_rel = std::max(global_pn_rel, std::abs(static_cast<double>(out1[i]) - pn_fp64[i]) / denom);
            }
        }
    }
    std::printf("  Max rel err vs FP64 across all lengths (up to 100k): PopGrowth=%.3e, PopNeedsDot64=%.3e\n",
        global_pg_rel, global_pn_rel);
    CHECK(global_pg_rel < 5e-5, "PopGrowth max rel err vs FP64 exceeded 5e-5");
    CHECK(global_pn_rel < 1e-5, "PopNeedsDot64 max rel err vs FP64 exceeded 1e-5");
}

void RunCpuRooflineBenchmark(const std::string& json_out_path) {
    std::printf("[BENCH] Native MSVC 19.44 AVX2+FMA Multi-Core Roofline on host CPU...\n");
    auto topo = v3opt::DetectHybridTopology();
    std::vector<DWORD> phys_pcores, smt_pcores, all_lps;
    for (DWORD b = 0; b < 64; ++b) {
        if (topo.all_mask & (static_cast<DWORD_PTR>(1) << b)) all_lps.push_back(b);
    }
    smt_pcores = topo.pcore_logical_ordered;
    // Physical P-cores are the first half of pcore_logical_ordered if SMT 2-way, or detect by counting distinct cores
    size_t n_phys_p = smt_pcores.size() >= 12 ? 6 : smt_pcores.size();
    phys_pcores.assign(smt_pcores.begin(), smt_pcores.begin() + static_cast<std::ptrdiff_t>(n_phys_p));

    std::printf("  Hybrid=%d pcore_mask=0x%llX ecore_mask=0x%llX all_mask=0x%llX (physP=%zu, smtP=%zu, all=%zu)\n",
        topo.is_hybrid ? 1 : 0,
        static_cast<unsigned long long>(topo.pcore_mask),
        static_cast<unsigned long long>(topo.ecore_mask),
        static_cast<unsigned long long>(topo.all_mask),
        phys_pcores.size(), smt_pcores.size(), all_lps.size());

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);

    const size_t sizes[] = {10000, 50000, 100000, 250000, 1000000};
    std::mt19937 rng(18360101);
    std::uniform_real_distribution<float> sol_dist(0.5f, 40.0f);
    std::uniform_real_distribution<float> pop_dist(100.0f, 50000.0f);
    std::uniform_real_distribution<float> w_dist(0.0f, 2.5f);
    std::uniform_real_distribution<float> p_dist(10.0f, 120.0f);

    float prices[64];
    for (int g = 0; g < 64; ++g) prices[g] = p_dist(rng);

    auto measure_us = [&](int warmup, int iters, auto&& fn) -> double {
        for (int i = 0; i < warmup; ++i) fn();
        std::vector<double> samples;
        samples.reserve(static_cast<size_t>(iters));
        for (int i = 0; i < iters; ++i) {
            LARGE_INTEGER t0{}, t1{};
            QueryPerformanceCounter(&t0);
            fn();
            QueryPerformanceCounter(&t1);
            samples.push_back(QpcMs(t0, t1, freq) * 1000.0);
        }
        std::sort(samples.begin(), samples.end());
        return samples[samples.size() / 2]; // median us
    };

    // Create only ONE spin-wait WorkerPool at a time so idle pools never contend for cores!
    struct BenchRow {
        size_t n = 0;
        double pg_fp64 = 0, pg_fx = 0, pg_avx1 = 0, pg_avx6p = 0, pg_avx12p = 0, pg_avx_os10 = 0, pg_avx_6p4e = 0;
        double pn_fp64 = 0, pn_avx1 = 0, pn_avx6p = 0, pn_avx12p = 0, pn_avx_os10 = 0, pn_avx_6p4e = 0;
    };
    std::vector<BenchRow> rows(std::size(sizes));

    for (size_t si = 0; si < std::size(sizes); ++si) {
        const size_t n = sizes[si];
        const int iters = (n <= 50000) ? 51 : (n <= 250000 ? 25 : 15);
        rows[si].n = n;

        std::vector<float> sol(n), pop(n), out_f(n);
        std::vector<double> out_d(n);
        for (size_t i = 0; i < n; ++i) {
            sol[i] = sol_dist(rng);
            pop[i] = pop_dist(rng);
        }
        std::vector<float> w(n * 64);
        for (size_t i = 0; i < n * 64; ++i) w[i] = w_dist(rng);

        // Pin 1T baselines to physical P-core 0 so single-thread timing runs at real P-core frequency
        // instead of randomly migrating onto an E-core and inflating multi-core speedup ratios.
        DWORD_PTR prev_aff = 0;
        if (!phys_pcores.empty()) {
            prev_aff = SetThreadAffinityMask(GetCurrentThread(), static_cast<DWORD_PTR>(1) << phys_pcores[0]);
            SwitchToThread(); // apply affinity before warmup
        }
        rows[si].pg_fp64 = measure_us(5, iters, [&]() {
            v3opt::ComputePopGrowth_ScalarFp64(sol.data(), pop.data(), out_d.data(), n);
        });
        rows[si].pg_fx = measure_us(5, iters, [&]() {
            v3opt::ComputePopGrowth_ScalarFixedPoint(sol.data(), pop.data(), out_f.data(), n);
        });
        rows[si].pg_avx1 = measure_us(5, iters, [&]() {
            v3opt::ComputePopGrowth_Avx2Fma(v3opt::PopGrowthSoA{sol.data(), pop.data(), out_f.data(), n});
        });
        rows[si].pn_fp64 = measure_us(3, std::max(7, iters / 2), [&]() {
            v3opt::ComputePopNeedsDot64_ScalarFp64(w.data(), prices, out_d.data(), n);
        });
        rows[si].pn_avx1 = measure_us(5, iters, [&]() {
            v3opt::ComputePopNeedsDot64_Avx2Fma(w.data(), prices, out_f.data(), n);
        });
        if (prev_aff != 0) {
            SetThreadAffinityMask(GetCurrentThread(), prev_aff);
        }

        auto bench_pool = [&](size_t nt, const std::vector<DWORD>& pins, double& pg_out, double& pn_out) {
            WorkerPool pool(nt, pins);
            const size_t pg_chunk = (n <= 50000) ? 1024 : 4096;
            const size_t pn_chunk = (n <= 50000) ? 512 : 2048;
            pg_out = measure_us(5, iters, [&]() {
                pool.ParallelChunks(n, pg_chunk, [&](size_t s, size_t e) {
                    v3opt::ComputePopGrowth_Avx2Fma(v3opt::PopGrowthSoA{sol.data() + s, pop.data() + s, out_f.data() + s, e - s});
                });
            });
            pn_out = measure_us(5, iters, [&]() {
                pool.ParallelChunks(n, pn_chunk, [&](size_t s, size_t e) {
                    v3opt::ComputePopNeedsDot64_Avx2Fma(w.data() + s * 64, prices, out_f.data() + s, e - s);
                });
            });
        };

        std::vector<DWORD> phys_hybrid = phys_pcores;
        for (DWORD b = 0; b < 64; ++b) {
            if (topo.ecore_mask & (static_cast<DWORD_PTR>(1) << b)) phys_hybrid.push_back(b);
        }
        std::vector<DWORD> no_pins;
        bench_pool(phys_pcores.size(), phys_pcores, rows[si].pg_avx6p, rows[si].pn_avx6p);
        bench_pool(smt_pcores.size(), smt_pcores, rows[si].pg_avx12p, rows[si].pn_avx12p);
        bench_pool(phys_hybrid.size(), no_pins, rows[si].pg_avx_os10, rows[si].pn_avx_os10);
        bench_pool(phys_hybrid.size(), phys_hybrid, rows[si].pg_avx_6p4e, rows[si].pn_avx_6p4e);

        const auto& r = rows[si];
        std::printf("  N=%7zu | PopGrowth(us): FP64=%7.1f FixPt=%7.1f AVX1=%6.1f 6P=%5.1f 12P=%5.1f OS10=%6.1f 6P4E=%6.1f | PopNeeds64(us): FP64=%8.1f AVX1=%7.1f 6P=%6.1f 12P=%6.1f OS10=%6.1f 6P4E=%6.1f\n",
            r.n, r.pg_fp64, r.pg_fx, r.pg_avx1, r.pg_avx6p, r.pg_avx12p, r.pg_avx_os10, r.pg_avx_6p4e,
            r.pn_fp64, r.pn_avx1, r.pn_avx6p, r.pn_avx12p, r.pn_avx_os10, r.pn_avx_6p4e);
    }

    std::ofstream jout(json_out_path);
    jout << "{\n";
    jout << "  \"compiler\": \"MSVC " << _MSC_FULL_VER << " /O2 /arch:AVX2\",\n";
    jout << "  \"baseline_1t_pinned_pcore\": true,\n";
    jout << "  \"topology\": {\"is_hybrid\": " << (topo.is_hybrid ? "true" : "false")
         << ", \"phys_pcores\": " << phys_pcores.size()
         << ", \"smt_pcores\": " << smt_pcores.size()
         << ", \"all_logical\": " << all_lps.size() << "},\n";
    jout << "  \"results\": [\n";
    for (size_t si = 0; si < rows.size(); ++si) {
        const auto& r = rows[si];
        jout << "    {\"n\": " << r.n
             << ", \"pop_growth_us\": {\"fp64_1t\": " << r.pg_fp64
             << ", \"fixed_1t\": " << r.pg_fx
             << ", \"avx2_1t\": " << r.pg_avx1
             << ", \"avx2_6p\": " << r.pg_avx6p
             << ", \"avx2_12p\": " << r.pg_avx12p
             << ", \"avx2_os10\": " << r.pg_avx_os10
             << ", \"avx2_6p4e\": " << r.pg_avx_6p4e << "}"
             << ", \"pop_needs64_us\": {\"fp64_1t\": " << r.pn_fp64
             << ", \"avx2_1t\": " << r.pn_avx1
             << ", \"avx2_6p\": " << r.pn_avx6p
             << ", \"avx2_12p\": " << r.pn_avx12p
             << ", \"avx2_os10\": " << r.pn_avx_os10
             << ", \"avx2_6p4e\": " << r.pn_avx_6p4e << "}}"
             << (si + 1 < rows.size() ? "," : "") << "\n";
    }
    jout << "  ]\n}\n";
    jout.close();
}

void TestV13ModifierScaleAndVersion() {
    std::printf("[TEST 7] v14 CModifier::AddScaled exact arithmetic, FastSafeMaxCount, Robin Hood chain, & version=14...\n");

    auto divide_corrected = [](uint64_t hi, uint64_t lo, bool neg, int64_t& out) -> bool {
        constexpr uint64_t d = 100000ULL;
        constexpr uint64_t c = 184467440737095ULL;
        if (hi >= d / 2ULL) {
            if (hi != d / 2ULL || lo >= d || !neg) return false;
            out = (std::numeric_limits<int64_t>::min)();
            return true;
        }
        const uint64_t q0 = hi * c + __umulh(lo, c);
        const uint32_t residual = static_cast<uint32_t>(lo - q0 * d);
        const int64_t val = static_cast<int64_t>(q0 + static_cast<uint64_t>(residual / 100000u));
        out = neg ? -val : val;
        return true;
    };

    auto signed_product = [&](int64_t a, int64_t scale, int64_t& out) -> bool {
        int64_t high = 0;
        const int64_t low = _mul128(a, scale, &high);
        if (high == (low < 0 ? -1LL : 0LL)) {
            out = low / 100000LL;
            return true;
        }
        const bool neg = high < 0;
        uint64_t upper = static_cast<uint64_t>(high);
        uint64_t lower = static_cast<uint64_t>(low);
        if (neg) {
            lower = 0ULL - lower;
            upper = ~upper + static_cast<uint64_t>(lower == 0ULL);
        }
        return divide_corrected(upper, lower, neg, out);
    };

    int64_t out = 0;
    CHECK(signed_product(0LL, 123456LL, out) && out == 0LL, "0 * scale");
    CHECK(signed_product(123456789LL, 100000LL, out) && out == 123456789LL, "+100000 identity");
    CHECK(signed_product(123456789LL, -100000LL, out) && out == -123456789LL, "-100000 negate");
    CHECK(signed_product(3037000499LL, 3037000499LL, out) && out == 92233720309262LL, "threshold positive");
    CHECK(signed_product(-3037000500LL, 3037000500LL, out) && out == -92233720370002LL, "above threshold wide128");
    CHECK(signed_product(-10000000000000000LL, 50000LL, out) && out == -5000000000000000LL, "Codex large-negative case (-1e16 * 50000 / 100000)");
    CHECK(signed_product(10000000000000000LL, -50000LL, out) && out == -5000000000000000LL, "large-positive * neg scale");
    CHECK(signed_product((std::numeric_limits<int64_t>::min)(), 100000LL, out) && out == (std::numeric_limits<int64_t>::min)(), "INT64_MIN * 100000");
    CHECK(!signed_product((std::numeric_limits<int64_t>::min)(), -100000LL, out), "INT64_MIN * -100000 must overflow");
    CHECK(!signed_product(1LL << 62, 200000LL, out), "(1<<62)*200000 must overflow");

    auto fast_safe_max_count = [](int32_t mask, float lf) -> int32_t {
        if (mask <= 0 || lf <= 0.0f) return 0;
        const int32_t lim = static_cast<int32_t>(static_cast<float>(mask) * lf) - 1;
        return (lim > 0) ? lim : 0;
    };

    const float lfs[7] = {0.5f, 0.6f, 0.7f, 0.75f, 0.8f, 0.85f, 0.9f};
    for (int k = 3; k <= 17; ++k) {
        const int32_t mask = (1 << k) - 1;
        for (float lf : lfs) {
            const int32_t lim = fast_safe_max_count(mask, lf);
            CHECK(static_cast<float>(lim) / static_cast<float>(mask) <= lf, "FastSafeMaxCount upper bound valid");
        }
    }

    // Synthetic Robin Hood multi-slot carry-swap test (500 random keys in a 1024-bucket table)
    {
        constexpr int32_t kMask = 1023;
        constexpr uint8_t kMaxDist = 32u;
        constexpr size_t kSlots = static_cast<size_t>(kMask + kMaxDist + 2);
        std::vector<uint8_t> tbl_fast(kSlots * 24u, 0u);
        std::vector<uint8_t> tbl_ref(kSlots * 24u, 0u);
        tbl_fast[(kSlots - 1u) * 24u + 4u] = 0xFFu;
        tbl_ref[(kSlots - 1u) * 24u + 4u] = 0xFFu;

        auto fnv16 = [](uint16_t key) -> uint32_t {
            uint32_t h = (static_cast<uint32_t>(key & 0xFFu) ^ 0x811C9DC5u) * 0x01000193u;
            return (h ^ static_cast<uint32_t>(key >> 8)) * 0x01000193u;
        };

        auto ref_insert = [&](uint16_t key, int64_t val) -> bool {
            const uint32_t h = fnv16(key);
            uint8_t* p = tbl_ref.data() + static_cast<size_t>(static_cast<int64_t>(static_cast<int32_t>(h)) & kMask) * 24u;
            uint8_t d = 1u;
            while (p[4] >= d && p[4] != 0xFFu) {
                if (*reinterpret_cast<const uint16_t*>(p + 8) == key) {
                    *reinterpret_cast<int64_t*>(p + 16) += val;
                    return true;
                }
                p += 24;
                ++d;
            }
            if (d > kMaxDist) return false;
            uint32_t ch = h;
            uint8_t cd = d;
            uint16_t ck = key;
            int64_t cv = val;
            for (;;) {
                if (p[4] == 0xFFu || cd > kMaxDist) return false;
                if (p[4] == 0u) {
                    *reinterpret_cast<uint32_t*>(p) = ch;
                    p[4] = cd;
                    *reinterpret_cast<uint16_t*>(p + 8) = ck;
                    *reinterpret_cast<int64_t*>(p + 16) = cv;
                    return true;
                }
                if (p[4] < cd) {
                    uint32_t th = *reinterpret_cast<const uint32_t*>(p);
                    uint8_t td = p[4];
                    uint16_t tk = *reinterpret_cast<const uint16_t*>(p + 8);
                    int64_t tv = *reinterpret_cast<const int64_t*>(p + 16);
                    *reinterpret_cast<uint32_t*>(p) = ch;
                    p[4] = cd;
                    *reinterpret_cast<uint16_t*>(p + 8) = ck;
                    *reinterpret_cast<int64_t*>(p + 16) = cv;
                    ch = th; cd = static_cast<uint8_t>(td + 1u); ck = tk; cv = tv;
                } else {
                    ++cd;
                }
                p += 24;
            }
        };

        auto fast_insert = [&](uint16_t key, int64_t val, int& chains_used) -> bool {
            const uint32_t h = fnv16(key);
            uint8_t* entry = tbl_fast.data() + static_cast<size_t>(static_cast<int64_t>(static_cast<int32_t>(h)) & kMask) * 24u;
            uint8_t dist = 1u;
            while (entry[4] >= dist && entry[4] != 0xFFu) {
                if (*reinterpret_cast<const uint16_t*>(entry + 8) == key) {
                    *reinterpret_cast<int64_t*>(entry + 16) += val;
                    return true;
                }
                entry += 24;
                ++dist;
            }
            if (dist > kMaxDist) return false;
            const uint8_t cur_d = entry[4];
            if (cur_d == 0u) {
                *reinterpret_cast<uint32_t*>(entry) = h;
                entry[4] = dist;
                *reinterpret_cast<uint16_t*>(entry + 8) = key;
                *reinterpret_cast<int64_t*>(entry + 16) = val;
                return true;
            }
            if (cur_d == 0xFFu) return false;
            if (entry[0x1C] == 0u) {
                uint8_t* next_slot = entry + 24;
                *reinterpret_cast<uint32_t*>(next_slot) = *reinterpret_cast<const uint32_t*>(entry);
                next_slot[4] = static_cast<uint8_t>(cur_d + 1u);
                *reinterpret_cast<uint16_t*>(next_slot + 8) = *reinterpret_cast<const uint16_t*>(entry + 8);
                *reinterpret_cast<int64_t*>(next_slot + 16) = *reinterpret_cast<const int64_t*>(entry + 16);
                *reinterpret_cast<uint32_t*>(entry) = h;
                entry[4] = dist;
                *reinterpret_cast<uint16_t*>(entry + 8) = key;
                *reinterpret_cast<int64_t*>(entry + 16) = val;
                return true;
            }
            uint8_t* scan = entry + 24;
            uint8_t sim_d = static_cast<uint8_t>(cur_d + 1u);
            while (scan[4] != 0u) {
                const uint8_t sd = scan[4];
                if (sd == 0xFFu || sim_d > kMaxDist) return false;
                if (sd < sim_d) sim_d = static_cast<uint8_t>(sd + 1u);
                else ++sim_d;
                scan += 24;
            }
            if (sim_d > kMaxDist) return false;
            uint32_t ch = *reinterpret_cast<const uint32_t*>(entry);
            uint8_t cd = static_cast<uint8_t>(cur_d + 1u);
            uint16_t ck = *reinterpret_cast<const uint16_t*>(entry + 8);
            int64_t cv = *reinterpret_cast<const int64_t*>(entry + 16);
            *reinterpret_cast<uint32_t*>(entry) = h;
            entry[4] = dist;
            *reinterpret_cast<uint16_t*>(entry + 8) = key;
            *reinterpret_cast<int64_t*>(entry + 16) = val;
            uint8_t* cur = entry + 24;
            for (;;) {
                const uint8_t sd = cur[4];
                if (sd == 0u) {
                    *reinterpret_cast<uint32_t*>(cur) = ch;
                    cur[4] = cd;
                    *reinterpret_cast<uint16_t*>(cur + 8) = ck;
                    *reinterpret_cast<int64_t*>(cur + 16) = cv;
                    break;
                }
                if (sd < cd) {
                    const uint32_t th = *reinterpret_cast<const uint32_t*>(cur);
                    const uint16_t tk = *reinterpret_cast<const uint16_t*>(cur + 8);
                    const int64_t tv = *reinterpret_cast<const int64_t*>(cur + 16);
                    *reinterpret_cast<uint32_t*>(cur) = ch;
                    cur[4] = cd;
                    *reinterpret_cast<uint16_t*>(cur + 8) = ck;
                    *reinterpret_cast<int64_t*>(cur + 16) = cv;
                    ch = th; cd = static_cast<uint8_t>(sd + 1u); ck = tk; cv = tv;
                } else {
                    ++cd;
                }
                cur += 24;
            }
            ++chains_used;
            return true;
        };

        std::mt19937 rng(20270101u);
        int chains_used = 0;
        for (int i = 0; i < 650; ++i) {
            const uint16_t k = static_cast<uint16_t>(rng() & 0x7FFu);
            const int64_t v = static_cast<int64_t>((rng() % 2000u) + 1u);
            const bool r1 = ref_insert(k, v);
            const bool r2 = fast_insert(k, v, chains_used);
            CHECK(r1 == r2, "Robin Hood fast_insert return mismatch vs ref_insert");
        }
        CHECK(chains_used > 20, "Robin Hood synthetic test must exercise multi-slot chains");
        CHECK(std::memcmp(tbl_fast.data(), tbl_ref.data(), tbl_fast.size()) == 0,
              "Robin Hood fast table must match reference table byte-for-byte");
        std::printf("  Robin Hood 650-op synthetic test passed (multi-slot chains=%d, byte-exact).\n", chains_used);
    }

    // Verify MSVC std::string empty SSO layout (offset +0x10 size=0, +0x18 cap=15, [0]=0) used by Bit 12
    {
        std::string empty_s;
        const auto* raw = reinterpret_cast<const uint8_t*>(&empty_s);
        static_assert(sizeof(std::string) == 32, "MSVC x64 std::string must be 32 bytes");
        CHECK(raw[0] == 0u, "std::string empty SSO buf[0] == 0");
        CHECK(*reinterpret_cast<const uint64_t*>(raw + 0x10) == 0ULL, "std::string empty SSO size == 0");
        CHECK(*reinterpret_cast<const uint64_t*>(raw + 0x18) == 15ULL, "std::string empty SSO cap == 15");
    }

    // Verify C4 single-pass min scan equivalence vs double-scan (Bit 13)
    {
        struct Entry64 {
            uint8_t pad0[12];
            uint32_t cid;
            uint8_t pad1[8];
            int64_t val;
            uint8_t pad2[32];
        };
        static_assert(sizeof(Entry64) == 0x40, "Entry64 must be 0x40 bytes");
        std::vector<Entry64> listA(5), listB(4);
        listA[0].cid = 7; listA[0].val = 500;
        listA[1].cid = 3; listA[1].val = 200;
        listA[2].cid = 7; listA[2].val = 10; // duplicate cid in same item: first match must win!
        listA[3].cid = 9; listA[3].val = -5;
        listA[4].cid = 3; listA[4].val = -999;
        listB[0].cid = 7; listB[0].val = 300;
        listB[1].cid = 9; listB[1].val = 100;
        listB[2].cid = 7; listB[2].val = -50;
        listB[3].cid = 1; listB[3].val = 42;
        const std::vector<const std::vector<Entry64>*> items = {&listA, &listB};
        for (uint32_t cid : {1u, 3u, 7u, 9u, 99u}) {
            int64_t ref_best = 1000000LL;
            for (const auto* it : items) {
                bool found = false;
                for (const auto& e : *it) {
                    if (e.cid == cid) { found = true; break; }
                }
                if (found) {
                    for (const auto& e : *it) {
                        if (e.cid == cid) {
                            if (e.val < ref_best) ref_best = e.val;
                            break;
                        }
                    }
                }
            }
            int64_t fast_best = 1000000LL;
            for (const auto* it : items) {
                for (const auto& e : *it) {
                    if (e.cid == cid) {
                        if (e.val < fast_best) fast_best = e.val;
                        break;
                    }
                }
            }
            CHECK(ref_best == fast_best, "C4 single-pass min must match double-scan");
        }
    }

    // Verify v16 PdxFuncBox ABI layout, work-stealing range partition, and candidate pre-index dedup
    {
        struct TestFuncBox {
            const void* vt;
            void* state;
            uint64_t pad[5];
            void* self_ptr;
        };
        static_assert(sizeof(TestFuncBox) == 64, "TestFuncBox must be 64 bytes");
        static_assert(offsetof(TestFuncBox, self_ptr) == 0x38, "TestFuncBox::self_ptr must be at +0x38");

        auto test_par_steal = [](int32_t total, int32_t grain) {
            std::vector<std::atomic<int32_t>> hits(static_cast<size_t>(total));
            for (int32_t i = 0; i < total; ++i) hits[static_cast<size_t>(i)].store(0, std::memory_order_relaxed);
            std::atomic<int32_t> next_idx{0};
            auto worker = [&]() {
                for (;;) {
                    const int32_t b = next_idx.fetch_add(grain, std::memory_order_relaxed);
                    if (b >= total) break;
                    const int32_t e = (b + grain < total) ? (b + grain) : total;
                    for (int32_t i = b; i < e; ++i) {
                        hits[static_cast<size_t>(i)].fetch_add(1, std::memory_order_relaxed);
                    }
                }
            };
            std::vector<std::thread> ths;
            for (int t = 0; t < 4; ++t) ths.emplace_back(worker);
            worker();
            for (auto& th : ths) th.join();
            for (int32_t i = 0; i < total; ++i) {
                CHECK(hits[static_cast<size_t>(i)].load(std::memory_order_relaxed) == 1,
                      "PdxParallelFor work-stealing must visit every item exactly once");
            }
        };
        test_par_steal(289, 8);
        test_par_steal(1000, 16);

        // Candidate pre-index dedup & ascending order check
        struct FakeCand {
            int id;
            std::vector<int> allowed;
        };
        const std::vector<FakeCand> cands = {
            {0, {10, 20, 10}},
            {1, {20}},
            {2, {10, 30, 20}},
            {3, {10}},
        };
        struct Grp { int key; std::vector<int> ids; };
        std::vector<Grp> grps;
        for (const auto& c : cands) {
            for (int d : c.allowed) {
                Grp* g = nullptr;
                for (auto& x : grps) {
                    if (x.key == d) { g = &x; break; }
                }
                if (!g) {
                    grps.push_back(Grp{d, {}});
                    g = &grps.back();
                }
                if (g->ids.empty() || g->ids.back() != c.id) {
                    g->ids.push_back(c.id);
                }
            }
        }
        auto find_g = [&](int k) -> const std::vector<int>& {
            for (const auto& x : grps) if (x.key == k) return x.ids;
            static const std::vector<int> empty;
            return empty;
        };
        const auto& g10 = find_g(10);
        const auto& g20 = find_g(20);
        const auto& g30 = find_g(30);
        CHECK(g10.size() == 3 && g10[0] == 0 && g10[1] == 2 && g10[2] == 3, "Pre-index key 10 dedup/order");
        CHECK(g20.size() == 3 && g20[0] == 0 && g20[1] == 1 && g20[2] == 2, "Pre-index key 20 dedup/order");
        CHECK(g30.size() == 1 && g30[0] == 2, "Pre-index key 30 dedup/order");
    }

    // Verify v17 Bit 16: pure WakeWorkers 156-lock fallthrough bug-fix logic
    {
        constexpr int32_t kCnt = 12;
        uint8_t states[kCnt]{};
        int single_calls = 0;
        int all_calls = 0;
        uint64_t avoided = 0;
        auto sim_wake = [&](int32_t n_wake) {
            if (n_wake <= 0) return;
            if (n_wake >= kCnt) {
                for (int32_t i = 0; i < kCnt; ++i) { states[i] = 2u; ++single_calls; }
                avoided += static_cast<uint64_t>(n_wake) * static_cast<uint64_t>(kCnt);
                return;
            }
            for (int32_t k = 0; k < n_wake; ++k) {
                int32_t found = -1;
                for (int32_t i = 0; i < kCnt; ++i) {
                    if (states[i] == 1u) { found = i; break; }
                }
                if (found >= 0) {
                    states[found] = 2u;
                    ++single_calls;
                } else {
                    for (int32_t i = 0; i < kCnt; ++i) states[i] = 2u;
                    ++all_calls;
                    if (k + 1 < n_wake) {
                        avoided += static_cast<uint64_t>(n_wake - 1 - k) * static_cast<uint64_t>(kCnt);
                    }
                    return;
                }
            }
        };
        // Full-pool wake (n_wake=12): exact 12 calls (vs 156 vanilla), avoided=144
        sim_wake(12);
        CHECK(single_calls == 12 && all_calls == 0 && avoided == 144ULL, "Bit 16 full-pool wake calls");
        // Partial wake with 0 sleeping (n_wake=5): 1 WakeAll call (vs 5 vanilla), avoided=48
        std::memset(states, 0, sizeof(states));
        single_calls = 0; all_calls = 0; avoided = 0;
        sim_wake(5);
        CHECK(single_calls == 0 && all_calls == 1 && avoided == 48ULL, "Bit 16 partial-wake no-sleep early return");
        // Partial wake with 3 sleeping (n_wake=3): exact 3 single wakes
        std::memset(states, 0, sizeof(states));
        states[2] = 1u; states[5] = 1u; states[9] = 1u;
        single_calls = 0; all_calls = 0; avoided = 0;
        sim_wake(3);
        CHECK(single_calls == 3 && all_calls == 0 && avoided == 0ULL, "Bit 16 partial-wake exact 3 sleepers");
    }

    // Verify v17 Bit 17: branchless Lemire 64-bit reciprocal-multiply period check across INT32_MIN..INT32_MAX
    {
        auto recip_factor = [](uint32_t d) -> uint64_t {
            return d ? (0xFFFFFFFFFFFFFFFFULL / static_cast<uint64_t>(d) + 1ULL) : 0ULL;
        };
        auto due_period = [&](int32_t idx, int32_t period) -> bool {
            const uint32_t d = static_cast<uint32_t>(period);
            if (d - 1u < 256u) {
                const uint64_t f = recip_factor(d);
                const uint32_t u = static_cast<uint32_t>(idx);
                const uint32_t s = 0u - (u >> 31u);
                const uint32_t mag = (u ^ s) - s;
                return static_cast<uint64_t>(mag) * f <= (f - 1ULL);
            }
            return period > 0 && (idx % period) == 0;
        };
        const int32_t intervals[] = {1, 4, 5, 10, 12, 20, 30, 50, 100, 200};
        for (int32_t iv : intervals) {
            for (int32_t n = -2000; n <= 2000; ++n) {
                CHECK(due_period(n, iv) == ((n % iv) == 0), "Bit 17 reciprocal modulo parity");
            }
            const int32_t imin = (std::numeric_limits<int32_t>::min)();
            const int32_t imax = (std::numeric_limits<int32_t>::max)();
            CHECK(due_period(imin, iv) == ((static_cast<int64_t>(imin) % iv) == 0), "Bit 17 INT32_MIN modulo");
            CHECK(due_period(imin + 1, iv) == (((imin + 1) % iv) == 0), "Bit 17 INT32_MIN+1 modulo");
            CHECK(due_period(imax, iv) == ((imax % iv) == 0), "Bit 17 INT32_MAX modulo");
        }
    }

    // Verify v17 Bit 20: zero-guarded empty-dst raw memcpy parity + Codex 2-key-with-zero counterexample
    {
        constexpr int32_t kMask = 15;
        constexpr uint8_t kMaxDist = 15u;
        constexpr size_t kSlots = static_cast<size_t>(kMask + kMaxDist + 2);
        std::vector<uint8_t> src_tbl(kSlots * 24u, 0u);
        std::vector<uint8_t> dst_rh(kSlots * 24u, 0u);
        std::vector<uint8_t> dst_cp(kSlots * 24u, 0u);
        src_tbl[(kSlots - 1u) * 24u + 4u] = 0xFFu;
        dst_rh[(kSlots - 1u) * 24u + 4u] = 0xFFu;
        dst_cp[(kSlots - 1u) * 24u + 4u] = 0xFFu;

        auto rh_ins = [](std::vector<uint8_t>& tbl, uint16_t key, int64_t val) {
            if (val == 0LL) return;
            uint32_t h = (static_cast<uint32_t>(key & 0xFFu) ^ 0x811C9DC5u) * 0x01000193u;
            h = (h ^ static_cast<uint32_t>(key >> 8)) * 0x01000193u;
            uint8_t* e = tbl.data() + static_cast<size_t>(static_cast<int32_t>(h) & kMask) * 24u;
            uint8_t d = 1u;
            for (;;) {
                if (e[4] == 0u) {
                    *reinterpret_cast<uint32_t*>(e) = h;
                    e[4] = d;
                    *reinterpret_cast<uint16_t*>(e + 8) = key;
                    *reinterpret_cast<int64_t*>(e + 16) = val;
                    return;
                }
                if (e[4] < d) {
                    const uint32_t th = *reinterpret_cast<const uint32_t*>(e);
                    const uint8_t td = e[4];
                    const uint16_t tk = *reinterpret_cast<const uint16_t*>(e + 8);
                    const int64_t tv = *reinterpret_cast<const int64_t*>(e + 16);
                    *reinterpret_cast<uint32_t*>(e) = h;
                    e[4] = d;
                    *reinterpret_cast<uint16_t*>(e + 8) = key;
                    *reinterpret_cast<int64_t*>(e + 16) = val;
                    h = th; d = td; key = tk; val = tv;
                }
                e += 24;
                ++d;
            }
        };
        auto zero_guarded_copy = [&](const std::vector<uint8_t>& src, std::vector<uint8_t>& dst) -> bool {
            bool has_zero = false;
            for (size_t si = 0; si < kSlots - 1u; ++si) {
                const uint8_t* sl = src.data() + si * 24u;
                if (sl[4] != 0u && *reinterpret_cast<const int64_t*>(sl + 16) == 0LL) {
                    has_zero = true;
                    break;
                }
            }
            if (!has_zero) {
                std::memcpy(dst.data(), src.data(), kSlots * 24u);
                return true;
            }
            for (size_t si = 0; si < kSlots - 1u; ++si) {
                const uint8_t* sl = src.data() + si * 24u;
                if (sl[4] != 0u) {
                    rh_ins(dst, *reinterpret_cast<const uint16_t*>(sl + 8), *reinterpret_cast<const int64_t*>(sl + 16));
                }
            }
            return false;
        };

        struct KvPair { uint16_t first; int64_t second; };
        const KvPair pairs[6] = {
            {11, 100000LL}, {27, -50000LL}, {43, 250000LL},
            {59, 75000LL}, {75, 12345LL}, {91, -99999LL}
        };
        for (const auto& kv : pairs) rh_ins(src_tbl, kv.first, kv.second);
        const bool used_cp = zero_guarded_copy(src_tbl, dst_cp);
        CHECK(used_cp, "Bit 20 non-zero table should take fast memcpy path");
        for (size_t si = 0; si < kSlots - 1u; ++si) {
            const uint8_t* slot = src_tbl.data() + si * 24u;
            if (slot[4] != 0u) {
                rh_ins(dst_rh, *reinterpret_cast<const uint16_t*>(slot + 8), *reinterpret_cast<const int64_t*>(slot + 16));
            }
        }
        CHECK(std::memcmp(dst_cp.data(), dst_rh.data(), kSlots * 24u) == 0,
              "Bit 20 empty-dst memcpy must match Robin Hood insert byte-for-byte");

        // Codex counterexample: two keys hashing to same home bucket, first with val=0, second with val=7
        uint16_t k1 = 1, k2 = 2;
        auto fnv_bucket = [](uint16_t k) -> int32_t {
            uint32_t h = (static_cast<uint32_t>(k & 0xFFu) ^ 0x811C9DC5u) * 0x01000193u;
            h = (h ^ static_cast<uint32_t>(k >> 8)) * 0x01000193u;
            return static_cast<int32_t>(h) & kMask;
        };
        while (fnv_bucket(k2) != fnv_bucket(k1)) ++k2;
        std::vector<uint8_t> zsrc(kSlots * 24u, 0u), zdst_fast(kSlots * 24u, 0u), zdst_ref(kSlots * 24u, 0u);
        zsrc[(kSlots - 1u) * 24u + 4u] = 0xFFu;
        zdst_fast[(kSlots - 1u) * 24u + 4u] = 0xFFu;
        zdst_ref[(kSlots - 1u) * 24u + 4u] = 0xFFu;
        rh_ins(zsrc, k1, 1LL);
        rh_ins(zsrc, k2, 7LL);
        // Force first key's value to 0 to simulate hypothetical 0-value occupied slot
        const size_t b0 = static_cast<size_t>(fnv_bucket(k1));
        *reinterpret_cast<int64_t*>(zsrc.data() + b0 * 24u + 16u) = 0LL;
        const bool zused_cp = zero_guarded_copy(zsrc, zdst_fast);
        CHECK(!zused_cp, "Bit 20 zero guard must detect 0-value occupied slot and fall back");
        for (size_t si = 0; si < kSlots - 1u; ++si) {
            const uint8_t* slot = zsrc.data() + si * 24u;
            if (slot[4] != 0u) {
                rh_ins(zdst_ref, *reinterpret_cast<const uint16_t*>(slot + 8), *reinterpret_cast<const int64_t*>(slot + 16));
            }
        }
        CHECK(std::memcmp(zdst_fast.data(), zdst_ref.data(), kSlots * 24u) == 0,
              "Bit 20 zero-guard fallback must match Robin Hood reference byte-for-byte");
    }

    // Verify v18 TaskHours<16, 32> integration contract
    {
        v3_clock::TaskHours<16, 32> th;
        const v3_clock::U32 hours_seq[8] = {0u, 6u, 12u, 18u, 0u, 6u, 12u, 18u};
        for (v3_clock::U64 st = 1u; st <= 8u; ++st) {
            th.task(st, 3u, 1000u + st * 10u, 5000u + st);
            if ((st & 1u) == 1u) {
                th.parallel(st, 3u, 400u);
            }
            th.finish(st, hours_seq[st - 1u]);
        }
        v3_clock::Hours out_h{};
        int rows = 0;
        uint64_t sum_calls = 0u, sum_elap = 0u, sum_par = 0u;
        const bool ok = th.visit(8u, out_h, [&](std::size_t slot, v3_clock::U32 hr, const v3_clock::Values& v) {
            CHECK(slot == 3u, "TaskHours emitted expected slot");
            CHECK(out_h.steps[hr / 6u] == 2u, "TaskHours 2 steps per hour bucket");
            CHECK(v.calls == 2u, "TaskHours 2 calls per hour bucket");
            sum_calls += v.calls;
            sum_elap += v.elapsed;
            sum_par += v.parallel;
            ++rows;
        });
        CHECK(ok, "TaskHours valid 8-step trace must pass visit");
        CHECK(rows == 4 && sum_calls == 8u && sum_elap == 8360u && sum_par == 1600u,
              "TaskHours aggregated counts and timings must match exact sum");

        // Bad hour jump must fail visit
        v3_clock::TaskHours<16, 32> bad_th;
        bad_th.task(1u, 0u, 100u, 200u);
        bad_th.finish(1u, 0u);
        bad_th.task(2u, 0u, 100u, 200u);
        bad_th.finish(2u, 12u);
        v3_clock::Hours bad_h{};
        CHECK(!bad_th.visit(2u, bad_h, [](std::size_t, v3_clock::U32, const v3_clock::Values&) {}),
              "TaskHours must reject skipped hour transition");
    }

    // Verify v18 Bit 21 direct-mapped 256-slot vtable->delta RTTI cache
    {
        struct BaseA { virtual ~BaseA() = default; int a = 1; };
        struct BaseB { virtual ~BaseB() = default; int b = 2; };
        struct DerivedMI : BaseA, BaseB { int c = 3; };
        struct Unrelated : BaseA { int u = 4; };

        struct CacheSlot { uintptr_t vt = 0u; int64_t delta = 0; };
        constexpr int64_t kNullDelta = (std::numeric_limits<int64_t>::min)();
        CacheSlot cache[256]{};
        int misses = 0;
        auto cached_cast = [&](BaseA* obj) -> BaseB* {
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(obj);
            const size_t h = ((vt >> 4) * 2654435761ULL) & 255u;
            if (cache[h].vt == vt) {
                if (cache[h].delta == kNullDelta) return nullptr;
                return reinterpret_cast<BaseB*>(reinterpret_cast<uintptr_t>(obj) + static_cast<ptrdiff_t>(cache[h].delta));
            }
            ++misses;
            BaseB* res = dynamic_cast<BaseB*>(obj);
            cache[h].vt = vt;
            cache[h].delta = res
                ? static_cast<int64_t>(reinterpret_cast<uintptr_t>(res) - reinterpret_cast<uintptr_t>(obj))
                : kNullDelta;
            return res;
        };

        DerivedMI d1, d2;
        Unrelated u1;
        BaseB* r1 = cached_cast(&d1);
        BaseB* r2 = cached_cast(&d2);
        BaseB* r3 = cached_cast(&u1);
        BaseB* r4 = cached_cast(&u1);
        CHECK(r1 == static_cast<BaseB*>(&d1) && r2 == static_cast<BaseB*>(&d2), "Bit 21 MI offset cache exact");
        CHECK(r3 == nullptr && r4 == nullptr, "Bit 21 null-delta cache exact");
        CHECK(misses == 2, "Bit 21 cache must hit on second lookup of each concrete vtable");
    }

    // Verify v18 Bit 22 PopChangeRec layout, exact signed floor_div_100000, tail1/tail2, and 2048-slot tag cache
    {
        struct TestPopChangeRec {
            void* pop; void* field_08; int64_t amount; int32_t f18; int32_t pad1c;
            int64_t f20; int32_t reason; int32_t pad2c; void* state_ptr;
            uint64_t f38; uint64_t f40; int32_t f48; int32_t pad4c; void* f50; uint64_t f58;
        };
        static_assert(sizeof(TestPopChangeRec) == 0x60, "TestPopChangeRec must be 0x60 bytes");
        static_assert(offsetof(TestPopChangeRec, state_ptr) == 0x30, "state_ptr offset");
        static_assert(offsetof(TestPopChangeRec, f48) == 0x48, "f48 offset");
        static_assert(offsetof(TestPopChangeRec, f50) == 0x50, "f50 offset");

        auto floor_div_100k = [](int64_t s) -> int64_t {
            int64_t q = s / 100000LL;
            if (s < 0 && q * 100000LL != s) --q;
            return q;
        };
        CHECK(floor_div_100k(-100001LL) == -2LL, "floor_div -100001");
        CHECK(floor_div_100k(-100000LL) == -1LL, "floor_div -100000");
        CHECK(floor_div_100k(-1LL) == -1LL, "floor_div -1");
        CHECK(floor_div_100k(0LL) == 0LL, "floor_div 0");
        CHECK(floor_div_100k(1LL) == 0LL, "floor_div 1");
        CHECK(floor_div_100k(99999LL) == 0LL, "floor_div 99999");
        CHECK(floor_div_100k(100000LL) == 1LL, "floor_div 100000");
        CHECK(floor_div_100k(100001LL) == 1LL, "floor_div 100001");

        // Exact tail1/tail2 (mn, mx - mn) check including negative edge case
        const std::pair<int64_t, int64_t> tail_cases[] = {{5, 5}, {5, 12}, {12, 5}, {-3, 5}, {-7, -2}};
        for (const auto& tc : tail_cases) {
            const int64_t mn = (tc.first < tc.second) ? tc.first : tc.second;
            const int64_t mx = (tc.first < tc.second) ? tc.second : tc.first;
            CHECK(mx - mn == std::llabs(tc.first - tc.second), "Bit 22 tail2 diff exact");
        }

        // 2048-slot full-tag cache with tags[0]=1u sentinel (keys 0, 2048, UINT32_MAX)
        uint32_t tags[2048]{};
        tags[0] = 1u;
        uint32_t vals[2048]{};
        uint32_t resolve_cnt = 0u;
        auto lookup = [&](uint32_t k) -> uint32_t {
            const uint32_t j = k & 2047u;
            if (tags[j] != k) {
                vals[j] = k ^ 0xA5A55A5Au;
                tags[j] = k;
                ++resolve_cnt;
            }
            return vals[j];
        };
        const uint32_t keys[] = {0u, 0u, 2048u, 2048u, 0u, 0xFFFFFFFFu, 0xFFFFFFFFu, 1u, 1u};
        for (uint32_t k : keys) {
            CHECK(lookup(k) == (k ^ 0xA5A55A5Au), "Bit 22 2048-slot full-tag value exact");
        }
        CHECK(resolve_cnt == 5u, "Bit 22 2048-slot full-tag cache miss count exact");
    }

    // Verify v19a Bit 23: immutable SaveSectionSlot[128] + verified bijective LPT index permutation
    {
        constexpr size_t kMaxSec = 128u;
        struct TestSaveSlot {
            uint32_t bit = 0u;
            uint32_t pad = 0u;
            uint8_t* writer = nullptr;
        };
        static_assert(sizeof(TestSaveSlot) == 16u, "TestSaveSlot must be 16 bytes");

        auto run_lpt_perm_round = [&](const uint32_t* weights, bool expect_identity, bool expect_learned_order) {
            TestSaveSlot slots[kMaxSec]{};
            uint8_t sentinel_buf[kMaxSec]{};
            int visit_cnt[kMaxSec]{};
            for (uint32_t i = 0u; i < kMaxSec; ++i) {
                slots[i].bit = i;
                slots[i].writer = nullptr;
            }
            uint8_t perm[kMaxSec]{};
            for (size_t i = 0u; i < kMaxSec; ++i) perm[i] = static_cast<uint8_t>(i);
            std::sort(perm, perm + kMaxSec, [&](uint8_t ia, uint8_t ib) {
                const uint32_t sa = weights[slots[ia].bit];
                const uint32_t sb = weights[slots[ib].bit];
                if (sa != sb) return sa > sb;
                return ia < ib;
            });

            // Explicit bijection check before worker dispatch
            bool seen[kMaxSec]{};
            size_t seen_cnt = 0u;
            for (size_t i = 0u; i < kMaxSec; ++i) {
                const uint8_t p = perm[i];
                CHECK(p < kMaxSec && !seen[p], "Bit 23 perm must be in-range and duplicate-free");
                seen[p] = true;
                ++seen_cnt;
            }
            CHECK(seen_cnt == kMaxSec, "Bit 23 perm must cover all 128 sections");

            if (expect_identity) {
                for (size_t i = 0u; i < kMaxSec; ++i) {
                    CHECK(perm[i] == static_cast<uint8_t>(i), "Bit 23 zero-prior round must be identity");
                }
            }
            if (expect_learned_order) {
                CHECK(perm[0] == 95u && perm[1] == 6u && perm[2] == 127u && perm[3] == 7u,
                      "Bit 23 LPT perm must dispatch largest sections first with ascending tie-break");
            }

            // Simulate workers writing via slots[perm[idx]] while slots[].bit stays immutable
            for (size_t idx = 0u; idx < kMaxSec; ++idx) {
                const uint8_t mapped = perm[idx];
                slots[mapped].writer = &sentinel_buf[slots[mapped].bit];
                ++visit_cnt[mapped];
            }
            for (uint32_t k = 0u; k < kMaxSec; ++k) {
                CHECK(slots[k].bit == k, "Bit 23 slots[] order must remain completely untouched");
                CHECK(visit_cnt[k] == 1 && slots[k].writer == &sentinel_buf[k],
                      "Bit 23 every slot must be populated exactly once with its own writer");
            }
        };

        // Round 1: zero priors -> exact identity permutation
        uint32_t empty_weights[kMaxSec]{};
        run_lpt_perm_round(empty_weights, true, false);
        // Round 2: learned real sizes including high bit >= 80 and exact tie
        uint32_t learned_weights[kMaxSec]{};
        learned_weights[95] = 30u << 20;
        learned_weights[6] = 18u << 20;
        learned_weights[127] = 18u << 20; // tie with 6: 6 comes before 127
        learned_weights[7] = 14u << 20;
        run_lpt_perm_round(learned_weights, false, true);

        // Same-thread nested WriteMembersMulti reentrancy isolation test (Codex 01:22 review)
        {
            thread_local int sim_depth = 0;
            std::atomic<uint32_t> sim_active_tid{0u};
            std::atomic<bool> sim_perm_active{false};
            void* sim_perm_sec_vec = nullptr;
            int32_t sim_perm_n = 0;
            uint8_t sim_perm[kMaxSec]{};

            int outer_vec_tag = 1;
            int inner_vec_tag = 2;
            int inner_orig_dispatches = 0;
            int inner_orig_workers = 0;
            int outer_fast_workers = 0;
            const uint32_t tid = 42u;

            auto run_nested_inner = [&]() {
                ++sim_depth; // depth == 2
                // MultiHook: depth != 1 -> must NOT acquire or overwrite outer globals
                CHECK(sim_depth == 2, "Inner nested depth must be 2");
                // DispatchHook: depth != 1 -> must fall through to original dispatch
                if (sim_depth != 1 || sim_active_tid.load(std::memory_order_acquire) != tid) {
                    ++inner_orig_dispatches;
                }
                // ParWorkerHook: sec_vec != sim_perm_sec_vec -> must fall through to original worker
                const bool owned = sim_perm_active.load(std::memory_order_acquire) &&
                    (&inner_vec_tag == sim_perm_sec_vec) && (4 == sim_perm_n);
                CHECK(!owned, "Inner nested worker must not match outer perm ownership");
                if (!owned) ++inner_orig_workers;
                --sim_depth;
            };

            // Outer enter (depth == 1)
            ++sim_depth;
            uint32_t exp = 0u;
            CHECK(sim_active_tid.compare_exchange_strong(exp, tid, std::memory_order_acq_rel), "Outer CAS acquire");
            for (uint8_t i = 0u; i < 16u; ++i) sim_perm[i] = static_cast<uint8_t>(15u - i);
            sim_perm_sec_vec = &outer_vec_tag;
            sim_perm_n = 16;
            sim_perm_active.store(true, std::memory_order_release);

            // Trigger nested same-thread call while outer is active
            run_nested_inner();

            // Verify outer state is completely untouched and outer worker still owns vecA
            CHECK(sim_depth == 1 && sim_active_tid.load() == tid && sim_perm_active.load(),
                  "Outer depth/tid/perm_active must survive nested call untouched");
            CHECK(sim_perm_sec_vec == &outer_vec_tag && sim_perm_n == 16 && sim_perm[0] == 15u && sim_perm[15] == 0u,
                  "Outer perm table and target vec must remain intact after nested call");
            const bool outer_owned = sim_perm_active.load(std::memory_order_acquire) &&
                (&outer_vec_tag == sim_perm_sec_vec) && (16 == sim_perm_n);
            if (outer_owned) ++outer_fast_workers;

            sim_perm_active.store(false, std::memory_order_release);
            sim_active_tid.store(0u, std::memory_order_release);
            --sim_depth;

            CHECK(inner_orig_dispatches == 1 && inner_orig_workers == 1 && outer_fast_workers == 1,
                  "Nested inner must fall back to original while outer keeps fast path");
        }
    }

    // Verify v19a Bit 23: PdxByteArray layout and pre-reserve capacity + null-data/overflow/cap guards
    {
        struct TestPdxByteArray {
            uint8_t* data = nullptr;
            int32_t cap = 0;
            int32_t size = 0;
            void* alloc = nullptr;
        };
        static_assert(sizeof(TestPdxByteArray) == 24u, "TestPdxByteArray must be 24 bytes");
        static_assert(offsetof(TestPdxByteArray, cap) == 0x08u, "cap offset");
        static_assert(offsetof(TestPdxByteArray, size) == 0x0Cu, "size offset");
        static_assert(offsetof(TestPdxByteArray, alloc) == 0x10u, "alloc offset");

        auto sec_reserve_cap = [](uint32_t prev) -> int32_t {
            if (prev >= 65536u && prev <= (64u << 20)) {
                return static_cast<int32_t>(prev + 65536u);
            }
            return 0;
        };
        CHECK(sec_reserve_cap(0u) == 0, "Section pre-reserve skips 0");
        CHECK(sec_reserve_cap(65535u) == 0, "Section pre-reserve skips < 64 KiB");
        CHECK(sec_reserve_cap(65536u) == 131072, "Section pre-reserve accepts 64 KiB");
        CHECK(sec_reserve_cap(64u << 20) == static_cast<int32_t>((64u << 20) + 65536u),
              "Section pre-reserve accepts 64 MiB upper bound");
        CHECK(sec_reserve_cap((64u << 20) + 1u) == 0, "Section pre-reserve rejects > 64 MiB");

        uint8_t dummy_byte = 0u;
        auto out_reserve_cap = [](int32_t cur_size, int32_t cur_cap, const uint8_t* cur_data, int64_t total_bytes) -> int32_t {
            if (total_bytes <= 0 || cur_size < 0 || cur_size > cur_cap) return 0;
            if (cur_size > 0 && cur_data == nullptr) return 0;
            const int64_t need = static_cast<int64_t>(cur_size) + total_bytes;
            if (need > (256LL << 20)) return 0;
            if (need <= static_cast<int64_t>(cur_cap)) return 0;
            return static_cast<int32_t>(need + 65536LL);
        };
        CHECK(out_reserve_cap(1024, 2048, &dummy_byte, 84LL << 20) == static_cast<int32_t>(1024LL + (84LL << 20) + 65536LL),
              "Output pre-reserve computes exact need + 64 KiB");
        CHECK(out_reserve_cap(1024, 2048, nullptr, 84LL << 20) == 0,
              "Output pre-reserve rejects size > 0 with null data pointer");
        CHECK(out_reserve_cap(1024, 100 << 20, &dummy_byte, 84LL << 20) == 0,
              "Output pre-reserve skips when cap already sufficient");
        CHECK(out_reserve_cap(0, 0, nullptr, 256LL << 20) == static_cast<int32_t>((256LL << 20) + 65536LL),
              "Output pre-reserve accepts empty null data at 256 MiB boundary");
        CHECK(out_reserve_cap(1, 1, &dummy_byte, 256LL << 20) == 0,
              "Output pre-reserve rejects > 256 MiB overflow guard");
        CHECK(out_reserve_cap(-1, 0, nullptr, 1024LL) == 0 && out_reserve_cap(10, 5, &dummy_byte, 1024LL) == 0,
              "Output pre-reserve rejects corrupted negative/size>cap array");
    }

    // Verify v19a Bit 21: thread_local RTTI cache isolation across 2 concurrent threads
    {
        struct TlsCacheSlot { uintptr_t vt = 0u; int64_t delta = 0; };
        thread_local TlsCacheSlot tls_cache[256]{};
        std::atomic<int> err_cnt{0};
        auto worker = [&](uintptr_t vt_id, int64_t delta_id) {
            constexpr size_t kSlot = 77u; // intentionally same slot index on both threads
            tls_cache[kSlot].vt = vt_id;
            tls_cache[kSlot].delta = delta_id;
            for (int iter = 0; iter < 50000; ++iter) {
                if (tls_cache[kSlot].vt != vt_id || tls_cache[kSlot].delta != delta_id) {
                    err_cnt.fetch_add(1, std::memory_order_relaxed);
                    break;
                }
                if ((iter & 1023) == 0) std::this_thread::yield();
            }
        };
        std::thread t1(worker, static_cast<uintptr_t>(0x144001110ULL), 16LL);
        std::thread t2(worker, static_cast<uintptr_t>(0x144002220ULL), -32LL);
        t1.join();
        t2.join();
        CHECK(err_cnt.load(std::memory_order_relaxed) == 0,
              "Bit 21 thread_local RTTI cache must isolate concurrent threads");
    }

    // Verify compiled v3opt_proto.dll reports version 19
    wchar_t exe_path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    std::wstring dir(exe_path);
    const size_t sep = dir.find_last_of(L"\\/");
    std::wstring proto_path = (sep != std::wstring::npos) ? (dir.substr(0, sep + 1) + L"v3opt_proto.dll") : L"v3opt_proto.dll";
    SetEnvironmentVariableW(L"V3OPT_PROTO_LOG_DIR", nullptr);
    SetEnvironmentVariableW(L"V3OPT_PROTO_SELFTEST", nullptr);
    HMODULE h_proto = LoadLibraryW(proto_path.c_str());
    CHECK(h_proto != nullptr, "Failed to load sibling v3opt_proto.dll");
    if (h_proto) {
        using VerFn = uint32_t (*)();
        auto ver_fn = reinterpret_cast<VerFn>(GetProcAddress(h_proto, "V3OptProtoVersion"));
        const uint32_t ver = ver_fn ? ver_fn() : 0u;
        CHECK(ver == 19u, "V3OptProtoVersion() must return 19u");
        std::printf("  v3opt_proto.dll loaded cleanly: V3OptProtoVersion()=%u\n", ver);
        FreeLibrary(h_proto);
    }
}

} // namespace

int main(int argc, char** argv) {
    std::wstring dll_path = L"version.dll";
    std::string hlsl_path = "shaders\\v3_pop_needs.hlsl";
    std::string v3_exe = "D:\\SteamLibrary\\steamapps\\common\\Victoria 3\\binaries\\victoria3.exe";
    std::string json_out = "native_cpu_avx2_results.json";

    if (argc >= 2) {
        std::string s = argv[1];
        dll_path.assign(s.begin(), s.end());
    }
    if (argc >= 3) hlsl_path = argv[2];
    if (argc >= 4) v3_exe = argv[3];
    if (argc >= 5) json_out = argv[4];

    TestVersionProxyDll(dll_path);
    TestShaderHookAndHlsl(hlsl_path);
    TestRttiTickTaskDiscoveryOffline(v3_exe);
    TestAvx2KernelsEdgeCasesAndAccuracy();
    TestV13ModifierScaleAndVersion();
    RunCpuRooflineBenchmark(json_out);

    if (g_failures == 0) {
        std::printf("\nALL NATIVE C++20/AVX2 SELF-TESTS PASSED (0 failures).\n");
        return 0;
    }
    std::fprintf(stderr, "\nNATIVE SELF-TEST FAILED (%d failures).\n", g_failures);
    return 1;
}
