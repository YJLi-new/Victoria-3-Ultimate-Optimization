#include "v3opt.h"
#include <windows.h>
#include <mmsystem.h>
#include <atomic>
#include <cstdlib>
#include <mutex>
#include <string>

namespace {
std::once_flag g_real_version_once;
HMODULE g_real_version = nullptr;

std::once_flag g_init_once;
std::atomic<bool> g_timer_period_active{false};
std::atomic<bool> g_shader_hook_active{false};
std::atomic<bool> g_thread_hook_active{false};
std::atomic<bool> g_stats_dumped{false};

bool EnvFlagEquals1(const char* name) {
    char buf[8]{};
    DWORD n = GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    return n == 1 && buf[0] == '1';
}

void DumpStatsAtProcessExit() {
    if (g_shader_hook_active.load(std::memory_order_acquire) &&
        !g_stats_dumped.exchange(true, std::memory_order_acq_rel) &&
        EnvFlagEquals1("V3OPT_DUMP_SHADER_STATS")) {
        v3opt::DumpShaderCompileStatsCsv("v3opt_shader_compile_stats.csv");
    }
}

HMODULE EnsureRealVersionLoaded() {
    std::call_once(g_real_version_once, []() {
        wchar_t sys_dir[MAX_PATH]{};
        UINT len = GetSystemDirectoryW(sys_dir, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) return;
        std::wstring path(sys_dir, len);
        if (!path.empty() && path.back() != L'\\') {
            path.push_back(L'\\');
        }
        path += L"version.dll";
        HMODULE mod = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!mod) {
            mod = LoadLibraryW(path.c_str());
        }
        if (mod) {
            // Pin System32\version.dll so DllMain(DLL_PROCESS_DETACH) never calls FreeLibrary under Loader Lock.
            HMODULE pinned = nullptr;
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                reinterpret_cast<LPCWSTR>(mod),
                &pinned);
            g_real_version = mod;
        }
    });
    return g_real_version;
}

bool CheckTargetVictoria3Version(HMODULE exe) {
    if (!exe) return false;
    auto* base = reinterpret_cast<const uint8_t*>(exe);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        return false;
    }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    // Verified PE TimeDateStamp for Victoria 3 release/1.15.3 (Ivan-Chai)
    constexpr DWORD kExpectedTimestamp1153 = 1796031117;
    return nt->FileHeader.TimeDateStamp == kExpectedTimestamp1153;
}

void MaybeInitializeV3Opt() {
    std::call_once(g_init_once, []() {
        HMODULE game_exe = GetModuleHandleW(nullptr);
        const bool is_v3_1153 = CheckTargetVictoria3Version(game_exe);
        const bool force_init = EnvFlagEquals1("V3OPT_FORCE_INIT");
        if (!is_v3_1153 && !force_init) {
            return;
        }

        if (timeBeginPeriod(1) == TIMERR_NOERROR) {
            g_timer_period_active.store(true, std::memory_order_release);
        }

        // Cycle-4 empirical disproof: promoting Task_BN threads + P-core pinning caused +34 s/yr
        // lock convoying. Keep disabled by default; allow explicit opt-in for future A/B experiments.
        if (EnvFlagEquals1("V3OPT_ENABLE_THREAD_HOOK")) {
            auto topo = v3opt::DetectHybridTopology();
            if (v3opt::InstallThreadSchedulerHooks(topo)) {
                g_thread_hook_active.store(true, std::memory_order_release);
            }
        }

        if (!EnvFlagEquals1("V3OPT_DISABLE_SHADER_HOOK")) {
            if (v3opt::InstallShaderCompileHook()) {
                g_shader_hook_active.store(true, std::memory_order_release);
                // Register normal-exit stats dump outside DllMain/Loader Lock (works when statically imported).
                std::atexit(&DumpStatsAtProcessExit);
            }
        }

        if (is_v3_1153 && EnvFlagEquals1("V3OPT_DUMP_TICKTASKS")) {
            auto tasks = v3opt::DiscoverTickTaskVtables(game_exe);
            v3opt::DumpDiscoveredTickTasksCsv("v3opt_ticktasks_1153.csv", tasks);
        }
    });
}

template <typename Fn>
Fn Resolve(const char* name) {
    const DWORD saved_err = GetLastError();
    MaybeInitializeV3Opt();
    HMODULE m = EnsureRealVersionLoaded();
    Fn fn = m ? reinterpret_cast<Fn>(GetProcAddress(m, name)) : nullptr;
    if (fn) {
        SetLastError(saved_err);
    }
    return fn;
}
} // namespace

// Keep DllMain strictly Loader-Lock-safe: NO LoadLibrary/FreeLibrary, NO CRT file I/O.
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID lpvReserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_timer_period_active.exchange(false, std::memory_order_acq_rel)) {
            timeEndPeriod(1);
        }
        // On explicit FreeLibrary (lpvReserved == nullptr), restore any host IAT hooks BEFORE
        // this DLL unmaps so subsequent host calls to D3DCompile / SetThreadPriority never
        // jump into unmapped memory (0xC0000005). Never call FreeLibrary(g_real_version) here.
        if (lpvReserved == nullptr) {
            if (g_shader_hook_active.exchange(false, std::memory_order_acq_rel)) {
                v3opt::UninstallShaderCompileHook();
            }
            if (g_thread_hook_active.exchange(false, std::memory_order_acq_rel)) {
                v3opt::UninstallThreadSchedulerHooks();
            }
        }
    }
    return TRUE;
}

// Forwarded exports matching src/version.def (64-bit pointer-safe signatures)
extern "C" {
BOOL WINAPI V3Proxy_GetFileVersionInfoA(LPCSTR a, DWORD b, DWORD c, LPVOID d) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoA)>("GetFileVersionInfoA");
    return fn ? fn(a, b, c, d) : FALSE;
}
DWORD WINAPI V3Proxy_GetFileVersionInfoByHandle(DWORD a, HANDLE b, LPVOID* c, LPDWORD d) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoByHandle)>("GetFileVersionInfoByHandle");
    return fn ? fn(a, b, c, d) : 0;
}
BOOL WINAPI V3Proxy_GetFileVersionInfoExA(DWORD a, LPCSTR b, DWORD c, DWORD d, LPVOID e) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoExA)>("GetFileVersionInfoExA");
    return fn ? fn(a, b, c, d, e) : FALSE;
}
BOOL WINAPI V3Proxy_GetFileVersionInfoExW(DWORD a, LPCWSTR b, DWORD c, DWORD d, LPVOID e) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoExW)>("GetFileVersionInfoExW");
    return fn ? fn(a, b, c, d, e) : FALSE;
}
DWORD WINAPI V3Proxy_GetFileVersionInfoSizeA(LPCSTR a, LPDWORD b) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoSizeA)>("GetFileVersionInfoSizeA");
    return fn ? fn(a, b) : 0;
}
DWORD WINAPI V3Proxy_GetFileVersionInfoSizeExA(DWORD a, LPCSTR b, LPDWORD c) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoSizeExA)>("GetFileVersionInfoSizeExA");
    return fn ? fn(a, b, c) : 0;
}
DWORD WINAPI V3Proxy_GetFileVersionInfoSizeExW(DWORD a, LPCWSTR b, LPDWORD c) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoSizeExW)>("GetFileVersionInfoSizeExW");
    return fn ? fn(a, b, c) : 0;
}
DWORD WINAPI V3Proxy_GetFileVersionInfoSizeW(LPCWSTR a, LPDWORD b) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoSizeW)>("GetFileVersionInfoSizeW");
    return fn ? fn(a, b) : 0;
}
BOOL WINAPI V3Proxy_GetFileVersionInfoW(LPCWSTR a, DWORD b, DWORD c, LPVOID d) {
    auto fn = Resolve<decltype(&V3Proxy_GetFileVersionInfoW)>("GetFileVersionInfoW");
    return fn ? fn(a, b, c, d) : FALSE;
}
DWORD WINAPI V3Proxy_VerFindFileA(DWORD a, LPCSTR b, LPCSTR c, LPCSTR d, LPSTR e, PUINT f, LPSTR g, PUINT h) {
    auto fn = Resolve<decltype(&V3Proxy_VerFindFileA)>("VerFindFileA");
    return fn ? fn(a, b, c, d, e, f, g, h) : 0;
}
DWORD WINAPI V3Proxy_VerFindFileW(DWORD a, LPCWSTR b, LPCWSTR c, LPCWSTR d, LPWSTR e, PUINT f, LPWSTR g, PUINT h) {
    auto fn = Resolve<decltype(&V3Proxy_VerFindFileW)>("VerFindFileW");
    return fn ? fn(a, b, c, d, e, f, g, h) : 0;
}
DWORD WINAPI V3Proxy_VerInstallFileA(DWORD a, LPCSTR b, LPCSTR c, LPCSTR d, LPCSTR e, LPCSTR f, LPSTR g, PUINT h) {
    auto fn = Resolve<decltype(&V3Proxy_VerInstallFileA)>("VerInstallFileA");
    return fn ? fn(a, b, c, d, e, f, g, h) : 0;
}
DWORD WINAPI V3Proxy_VerInstallFileW(DWORD a, LPCWSTR b, LPCWSTR c, LPCWSTR d, LPCWSTR e, LPCWSTR f, LPWSTR g, PUINT h) {
    auto fn = Resolve<decltype(&V3Proxy_VerInstallFileW)>("VerInstallFileW");
    return fn ? fn(a, b, c, d, e, f, g, h) : 0;
}
DWORD WINAPI V3Proxy_VerLanguageNameA(DWORD a, LPSTR b, DWORD c) {
    auto fn = Resolve<decltype(&V3Proxy_VerLanguageNameA)>("VerLanguageNameA");
    return fn ? fn(a, b, c) : 0;
}
DWORD WINAPI V3Proxy_VerLanguageNameW(DWORD a, LPWSTR b, DWORD c) {
    auto fn = Resolve<decltype(&V3Proxy_VerLanguageNameW)>("VerLanguageNameW");
    return fn ? fn(a, b, c) : 0;
}
BOOL WINAPI V3Proxy_VerQueryValueA(LPCVOID a, LPCSTR b, LPVOID* c, PUINT d) {
    auto fn = Resolve<decltype(&V3Proxy_VerQueryValueA)>("VerQueryValueA");
    return fn ? fn(a, b, c, d) : FALSE;
}
BOOL WINAPI V3Proxy_VerQueryValueW(LPCVOID a, LPCWSTR b, LPVOID* c, PUINT d) {
    auto fn = Resolve<decltype(&V3Proxy_VerQueryValueW)>("VerQueryValueW");
    return fn ? fn(a, b, c, d) : FALSE;
}
} // extern "C"
