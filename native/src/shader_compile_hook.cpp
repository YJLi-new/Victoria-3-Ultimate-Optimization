#include "v3opt.h"
#include <d3dcompiler.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace v3opt {

namespace {
using D3DCompileFn = HRESULT(WINAPI*)(
    LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName,
    const D3D_SHADER_MACRO* pDefines, ID3DInclude* pInclude,
    LPCSTR pEntrypoint, LPCSTR pTarget, UINT Flags1, UINT Flags2,
    ID3DBlob** ppCode, ID3DBlob** ppErrorMsgs);

std::mutex g_hook_mu;
std::atomic<D3DCompileFn> g_orig_D3DCompile{nullptr};
ULONGLONG* g_iat_slot = nullptr;

// Verified via SHA-256 DXBC match on v1.15.3 (2,246/2,246 exact byte parity via V3ShaderTurbo):
// vanilla victoria3.exe invokes D3DCompile with Flags1 = 0x0 (D3DCOMPILE_OPTIMIZATION_LEVEL1),
// and O0 (0x4000) was empirically NOT faster than O1. Default to 1 (bit-identical vanilla O1).
// Set V3OPT_SHADER_OPT_LEVEL=0 for O0 or =3 to pass caller flags through unmodified.
std::atomic<UINT> g_opt_level_override{1};
std::atomic<uint64_t> g_compile_calls{0};
std::atomic<uint64_t> g_cache_hits{0};
std::atomic<uint64_t> g_total_compile_us{0};

// Minimal COM ID3DBlob wrapper backed by an owned byte buffer for lock-free cache hits.
class MemoryD3DBlob final : public ID3DBlob {
public:
    explicit MemoryD3DBlob(std::vector<uint8_t> data) : data_(std::move(data)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(ID3DBlob)) {
            *ppv = static_cast<ID3DBlob*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }
    LPVOID STDMETHODCALLTYPE GetBufferPointer() override { return data_.data(); }
    SIZE_T STDMETHODCALLTYPE GetBufferSize() override { return data_.size(); }

private:
    std::atomic<ULONG> ref_{1};
    std::vector<uint8_t> data_;
};

// Collision-free content-addressed cache key (full equality check on source bytes + metadata).
struct ShaderCacheKey {
    std::string src;
    std::string source_name; // Populated when D3DCOMPILE_DEBUG embeds filename into DXBC
    std::string entrypoint;
    std::string target;
    UINT flags1 = 0;
    UINT flags2 = 0;

    bool operator==(const ShaderCacheKey& o) const noexcept {
        return flags1 == o.flags1 && flags2 == o.flags2 &&
               entrypoint == o.entrypoint && target == o.target &&
               source_name == o.source_name && src == o.src;
    }
};

struct ShaderCacheKeyHash {
    static uint64_t Fnv1a64(const void* data, size_t n, uint64_t h) noexcept {
        const auto* p = reinterpret_cast<const uint8_t*>(data);
        for (size_t i = 0; i < n; ++i) {
            h ^= p[i];
            h *= 1099511628211ULL;
        }
        return h;
    }

    size_t operator()(const ShaderCacheKey& k) const noexcept {
        uint64_t h = 14695981039346656037ULL;
        h = Fnv1a64(k.src.data(), k.src.size(), h);
        h = Fnv1a64(k.source_name.data(), k.source_name.size(), h);
        h = Fnv1a64(k.entrypoint.data(), k.entrypoint.size(), h);
        h = Fnv1a64(k.target.data(), k.target.size(), h);
        h ^= (static_cast<uint64_t>(k.flags1) << 32) | k.flags2;
        return static_cast<size_t>(h);
    }
};

std::shared_mutex g_cache_mu;
std::unordered_map<ShaderCacheKey, std::vector<uint8_t>, ShaderCacheKeyHash> g_dxbc_cache;

HRESULT WINAPI Hooked_D3DCompile(
    LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName,
    const D3D_SHADER_MACRO* pDefines, ID3DInclude* pInclude,
    LPCSTR pEntrypoint, LPCSTR pTarget, UINT Flags1, UINT Flags2,
    ID3DBlob** ppCode, ID3DBlob** ppErrorMsgs) {

    D3DCompileFn orig = g_orig_D3DCompile.load(std::memory_order_acquire);
    if (!orig) return E_FAIL;
    g_compile_calls.fetch_add(1, std::memory_order_relaxed);
    UINT eff_flags = RewriteShaderOptimizationFlags(Flags1, g_opt_level_override.load(std::memory_order_acquire));

    // Content-addressed in-memory deduplication (only when pDefines/pInclude are null, as in Clausewitz .scache)
    const bool can_cache = (pSrcData != nullptr && SrcDataSize > 0 &&
                            pDefines == nullptr && pInclude == nullptr && ppCode != nullptr);
    ShaderCacheKey key;
    if (can_cache) {
        key.src.assign(reinterpret_cast<const char*>(pSrcData), SrcDataSize);
        if ((eff_flags & D3DCOMPILE_DEBUG) != 0 && pSourceName != nullptr) {
            key.source_name = pSourceName;
        }
        if (pEntrypoint) key.entrypoint = pEntrypoint;
        if (pTarget) key.target = pTarget;
        key.flags1 = eff_flags;
        key.flags2 = Flags2;

        std::shared_lock lk(g_cache_mu);
        auto it = g_dxbc_cache.find(key);
        if (it != g_dxbc_cache.end()) {
            g_cache_hits.fetch_add(1, std::memory_order_relaxed);
            *ppCode = new MemoryD3DBlob(it->second);
            if (ppErrorMsgs) *ppErrorMsgs = nullptr;
            return S_OK;
        }
    }

    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    HRESULT hr = orig(
        pSrcData, SrcDataSize, pSourceName, pDefines, pInclude,
        pEntrypoint, pTarget, eff_flags, Flags2, ppCode, ppErrorMsgs);

    QueryPerformanceCounter(&t1);
    if (freq.QuadPart > 0 && t1.QuadPart > t0.QuadPart) {
        const uint64_t ticks = static_cast<uint64_t>(t1.QuadPart - t0.QuadPart);
        const uint64_t us = (ticks / static_cast<uint64_t>(freq.QuadPart)) * 1000000ULL +
                            ((ticks % static_cast<uint64_t>(freq.QuadPart)) * 1000000ULL) /
                                static_cast<uint64_t>(freq.QuadPart);
        g_total_compile_us.fetch_add(us, std::memory_order_relaxed);
    }

    if (SUCCEEDED(hr) && can_cache && *ppCode) {
        const auto* ptr = reinterpret_cast<const uint8_t*>((*ppCode)->GetBufferPointer());
        SIZE_T sz = (*ppCode)->GetBufferSize();
        if (ptr && sz > 0) {
            std::unique_lock lk(g_cache_mu);
            g_dxbc_cache.emplace(std::move(key), std::vector<uint8_t>(ptr, ptr + sz));
        }
    }
    return hr;
}

ULONGLONG* FindIatSlot(HMODULE mod, const char* dll_name, const char* func_name) {
    if (!mod || !dll_name || !func_name) return nullptr;
    auto* base = reinterpret_cast<uint8_t*>(mod);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) return nullptr;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return nullptr;
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0) return nullptr;

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* cur_dll = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(cur_dll, dll_name) != 0) continue;
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) continue;

        auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);
        auto* iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);
        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if (IMAGE_SNAP_BY_ORDINAL64(orig_thunk->u1.Ordinal)) continue;
            auto* imp = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + orig_thunk->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(imp->Name), func_name) != 0) continue;
            return &iat_thunk->u1.Function;
        }
    }
    return nullptr;
}

bool WriteIatSlot(ULONGLONG* slot, ULONGLONG new_val, ULONGLONG* old_val_out) {
    if (!slot) return false;
    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(ULONGLONG), PAGE_READWRITE, &old_prot)) {
        return false;
    }
    if (old_val_out) *old_val_out = *slot;
    *slot = new_val;
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(ULONGLONG), old_prot, &dummy);
    return true;
}
} // namespace

UINT RewriteShaderOptimizationFlags(UINT flags1, UINT opt_level_override) {
    if (opt_level_override == 3) return flags1;
    // In d3dcompiler.h:
    //   D3DCOMPILE_OPTIMIZATION_LEVEL0 = (1 << 14) = 0x4000
    //   D3DCOMPILE_OPTIMIZATION_LEVEL1 = 0         = 0x0000
    //   D3DCOMPILE_OPTIMIZATION_LEVEL2 = (1 << 14) | (1 << 15) = 0xC000
    //   D3DCOMPILE_OPTIMIZATION_LEVEL3 = (1 << 15) = 0x8000
    constexpr UINT kOptMask = D3DCOMPILE_OPTIMIZATION_LEVEL0 | D3DCOMPILE_OPTIMIZATION_LEVEL3;
    UINT stripped = flags1 & ~kOptMask;
    if (opt_level_override == 0) return stripped | D3DCOMPILE_OPTIMIZATION_LEVEL0;
    return stripped | D3DCOMPILE_OPTIMIZATION_LEVEL1; // 0x0: vanilla bit-identical O1
}

bool InstallShaderCompileHook() {
    std::lock_guard lk(g_hook_mu);
    UINT opt_level = 1;
    char env_buf[16]{};
    if (GetEnvironmentVariableA("V3OPT_SHADER_OPT_LEVEL", env_buf, static_cast<DWORD>(sizeof(env_buf))) > 0) {
        if (env_buf[0] == '3') opt_level = 3;
        else if (env_buf[0] == '0') opt_level = 0;
        else opt_level = 1;
    }
    g_opt_level_override.store(opt_level, std::memory_order_release);

    // Idempotent: if already hooked, never overwrite g_orig_D3DCompile with &Hooked_D3DCompile!
    const ULONGLONG hook_addr = reinterpret_cast<ULONGLONG>(&Hooked_D3DCompile);
    if (g_iat_slot != nullptr && *g_iat_slot == hook_addr &&
        g_orig_D3DCompile.load(std::memory_order_acquire) != nullptr) {
        return true;
    }

    HMODULE game_exe = GetModuleHandleW(nullptr);
    ULONGLONG* slot = FindIatSlot(game_exe, "D3DCOMPILER_47.dll", "D3DCompile");
    if (!slot) return false;
    if (*slot == hook_addr) {
        return g_orig_D3DCompile.load(std::memory_order_acquire) != nullptr;
    }

    ULONGLONG prev = 0;
    // Publish orig BEFORE patching IAT so concurrent callers immediately observe a valid g_orig_D3DCompile.
    g_orig_D3DCompile.store(reinterpret_cast<D3DCompileFn>(*slot), std::memory_order_release);
    if (!WriteIatSlot(slot, hook_addr, &prev)) {
        g_orig_D3DCompile.store(nullptr, std::memory_order_release);
        return false;
    }
    g_iat_slot = slot;
    return true;
}

bool UninstallShaderCompileHook() {
    std::lock_guard lk(g_hook_mu);
    D3DCompileFn orig = g_orig_D3DCompile.load(std::memory_order_acquire);
    if (!g_iat_slot || !orig) return false;
    const ULONGLONG hook_addr = reinterpret_cast<ULONGLONG>(&Hooked_D3DCompile);
    bool restored = false;
    if (*g_iat_slot == hook_addr) {
        restored = WriteIatSlot(g_iat_slot, reinterpret_cast<ULONGLONG>(orig), nullptr);
    }
    g_iat_slot = nullptr;
    g_orig_D3DCompile.store(nullptr, std::memory_order_release);
    return restored;
}

bool DumpShaderCompileStatsCsv(const char* output_path) {
    if (!output_path) return false;
    FILE* f = nullptr;
    if (fopen_s(&f, output_path, "w") != 0 || !f) return false;
    std::fprintf(f, "opt_level_override,compile_calls,cache_hits,total_compile_ms\n");
    std::fprintf(
        f, "%u,%llu,%llu,%.2f\n",
        g_opt_level_override.load(std::memory_order_acquire),
        static_cast<unsigned long long>(g_compile_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_cache_hits.load(std::memory_order_relaxed)),
        g_total_compile_us.load(std::memory_order_relaxed) / 1000.0);
    std::fclose(f);
    return true;
}

} // namespace v3opt
