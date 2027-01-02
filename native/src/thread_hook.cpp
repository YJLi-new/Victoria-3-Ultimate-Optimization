#include "v3opt.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>

namespace v3opt {

namespace {
using SetThreadPriorityFn = BOOL(WINAPI*)(HANDLE, int);
std::mutex g_thread_hook_mu;
std::atomic<SetThreadPriorityFn> g_orig_SetThreadPriority{nullptr};
ULONGLONG* g_thread_iat_slot = nullptr;
HybridTopology g_topo{};
std::atomic<uint32_t> g_rr_counter{0};

BOOL WINAPI Hooked_SetThreadPriority(HANDLE hThread, int nPriority) {
    // Experimental opt-in only (disabled by default per Cycle-4 lock-convoy disproof).
    SetThreadPriorityFn orig = g_orig_SetThreadPriority.load(std::memory_order_acquire);
    int effective_prio = (nPriority == THREAD_PRIORITY_BELOW_NORMAL) ? THREAD_PRIORITY_NORMAL : nPriority;
    BOOL ok = orig ? orig(hThread, effective_prio) : FALSE;

    if (g_topo.is_hybrid && g_topo.pcore_mask != 0 && !g_topo.pcore_logical_ordered.empty()) {
        SetThreadAffinityMask(hThread, g_topo.pcore_mask);
        uint32_t idx = g_rr_counter.fetch_add(1, std::memory_order_relaxed);
        DWORD ideal = g_topo.pcore_logical_ordered[idx % g_topo.pcore_logical_ordered.size()];
        SetThreadIdealProcessor(hThread, ideal);
    }
    return ok;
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

bool WriteIatSlot(ULONGLONG* slot, ULONGLONG new_val) {
    if (!slot) return false;
    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(ULONGLONG), PAGE_READWRITE, &old_prot)) {
        return false;
    }
    *slot = new_val;
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(ULONGLONG), old_prot, &dummy);
    return true;
}
} // namespace

HybridTopology DetectHybridTopology() {
    HybridTopology topo{};
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    if (len == 0) return topo;

    std::vector<uint8_t> buf(len);
    if (!GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
            &len)) {
        return topo;
    }

    struct CoreRec { BYTE eff; DWORD_PTR mask; std::vector<DWORD> lps; };
    std::vector<CoreRec> cores;
    BYTE max_eff = 0, min_eff = 255;

    DWORD off = 0;
    while (off < len) {
        auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + off);
        if (info->Size == 0 || off + info->Size > len) break;
        if (info->Relationship == RelationProcessorCore && info->Processor.GroupCount > 0) {
            BYTE eff = info->Processor.EfficiencyClass;
            DWORD_PTR mask = info->Processor.GroupMask[0].Mask;
            max_eff = std::max(max_eff, eff);
            min_eff = std::min(min_eff, eff);
            CoreRec rec{eff, mask, {}};
            for (DWORD b = 0; b < 64; ++b) {
                if (mask & (static_cast<DWORD_PTR>(1) << b)) rec.lps.push_back(b);
            }
            cores.push_back(std::move(rec));
        }
        off += info->Size;
    }

    topo.is_hybrid = (max_eff > min_eff);
    std::vector<DWORD> primary_lps, smt_lps;
    for (const auto& c : cores) {
        topo.all_mask |= c.mask;
        if (!topo.is_hybrid || c.eff == max_eff) {
            topo.pcore_mask |= c.mask;
            if (!c.lps.empty()) {
                primary_lps.push_back(c.lps[0]);
                for (size_t i = 1; i < c.lps.size(); ++i) smt_lps.push_back(c.lps[i]);
            }
        } else {
            topo.ecore_mask |= c.mask;
        }
    }
    topo.pcore_logical_ordered = primary_lps;
    topo.pcore_logical_ordered.insert(topo.pcore_logical_ordered.end(), smt_lps.begin(), smt_lps.end());
    return topo;
}

bool InstallThreadSchedulerHooks(const HybridTopology& topo) {
    std::lock_guard lk(g_thread_hook_mu);
    const ULONGLONG hook_addr = reinterpret_cast<ULONGLONG>(&Hooked_SetThreadPriority);
    if (g_thread_iat_slot != nullptr && *g_thread_iat_slot == hook_addr &&
        g_orig_SetThreadPriority.load(std::memory_order_acquire) != nullptr) {
        return true;
    }

    HMODULE game_exe = GetModuleHandleW(nullptr);
    ULONGLONG* slot = FindIatSlot(game_exe, "KERNEL32.dll", "SetThreadPriority");
    if (!slot) return false;
    if (*slot == hook_addr) {
        return g_orig_SetThreadPriority.load(std::memory_order_acquire) != nullptr;
    }

    g_topo = topo;
    g_orig_SetThreadPriority.store(reinterpret_cast<SetThreadPriorityFn>(*slot), std::memory_order_release);
    if (!WriteIatSlot(slot, hook_addr)) {
        g_orig_SetThreadPriority.store(nullptr, std::memory_order_release);
        return false;
    }
    g_thread_iat_slot = slot;

    // Only modify process QoS / priority after IAT hook succeeds.
    PROCESS_POWER_THROTTLING_STATE ppts{};
    ppts.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    ppts.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    ppts.StateMask = 0;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &ppts, sizeof(ppts));
    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);
    return true;
}

bool UninstallThreadSchedulerHooks() {
    std::lock_guard lk(g_thread_hook_mu);
    SetThreadPriorityFn orig = g_orig_SetThreadPriority.load(std::memory_order_acquire);
    if (!g_thread_iat_slot || !orig) return false;
    const ULONGLONG hook_addr = reinterpret_cast<ULONGLONG>(&Hooked_SetThreadPriority);
    bool restored = false;
    if (*g_thread_iat_slot == hook_addr) {
        restored = WriteIatSlot(g_thread_iat_slot, reinterpret_cast<ULONGLONG>(orig));
    }
    g_thread_iat_slot = nullptr;
    g_orig_SetThreadPriority.store(nullptr, std::memory_order_release);
    return restored;
}

} // namespace v3opt
