// V3Infra Isolated In-Memory Prototype DLL (v3opt_proto.dll) v18
// Loaded strictly via in-memory injection into an isolated test child process.
// NEVER placed in D:\SteamLibrary\steamapps\common\Victoria 3\.
//
// Modes (controlled by env var V3OPT_PROTO_MODE):
//   - "discover" (default): ZERO patches to host code or data. Scans live host PE RTTI
//     for concrete CTickTask_* / NTickTasks::* vtables, reads first 8 vtable slot RVAs
//     validated against PE executable sections, and (on v1.15.3) reads live CVar bytes.
//   - "profile_vtable": Zero inline-instruction patching. Wraps a specified vtable slot
//     (V3OPT_PROTO_VTABLE_SLOT=0..7; slot 6 = +0x30 verified Execute(this, ctx) on v1.15.3)
//     across discovered TickTask vtables using compile-time Thunk<0..383> templates.
//   - "tick_burst" (v1.15.3 only): Hooks CTickCommand::Execute (0x0471DA58 -> 0x00CB3DD0),
//     CEventTickCommand::Execute (0x04701BB8 -> 0x00CB41D0), MainThreadLoopSync
//     (0x0471F818 -> 0x00F9D890), AutosaveCmd::Execute (0x046FF180 -> 0x00CB4C00),
//     lazily hooks CMessageDispatcher::PostMessage (+0x98) and CApplication OnGameStateLock
//     (+0xF0/+0xF8), enforces exact -run_until=YYYY.M.D stop, optionally hooks IAT
//     KERNEL32!ReleaseSRWLockExclusive (0x0456F830), optionally hooks MainLockCaller0
//     (CIngameInterfaceIdlerGfx 0x04884E08 -> 0x023DC8B0, burst-only or full-unpaused Speed-5
//     coalescing via V3OPT_MAIN_LOCK_SKIP_MODE=0/1), optionally installs exact-semantics
//     in-memory hot-path replacements via V3OPT_FAST_HOOKS bitmask (default 0 = zero code patches:
//     bit0=ModifierGetValue, bit1=TriggerScope+Access, bit2=TxnScopeSingleton*188+IsValidCountryIndex,
//     bit3=EventTargetLink::Resolve, bit4=CStringDatabase wait-free Lookup,
//     bit5=CGameObjectRef<T>::Get()*136 in-place 64B leaf rewrite,
//     bit6=FastAiBudgetLoop stack-local 12-slot zero-contention cache,
//     bit7=FastModifierAddScaled v3 outer unit-scale loop + zero-vdivss LF + full Robin Hood insert,
//     bit8=Autosave ZipLevel1 fast DEFLATE, bit9=Autosave ZipStore uncompressed,
//     bit10=FastSyncedAiCall3 v14 exact-semantics skip + original fallback (frozen 3327 control),
//     bit11=FastRecalcModKernel single-TLS-check + direct dirty-node recalc,
//     bit12=FastRenderFrameGuard v2 zero-alloc fast exit when disabled, NoRF, or elapsed < min_lock_ms,
//     bit13=FastUacStage20 hoisted dirty-epoch skip + single-pass C4 + 12-substage X-Ray,
//     bit14=FastUacStage20 segmented parallel s20_c3_902760 via native PdxParallelFor,
//     bit15=FastSyncedAiPostUpdate segmented parallel pre-screen + pre-indexed + hoisted CTopScope,
//     bit16=PdxTaskManager WakeWorkers pure 156-lock fallthrough bug fix (exact host mutex/CV semantics),
//     bit17=Parallel CTickTask_UpdateAI::Prepare + FastAiBudgetLoopV17 (Lemire reciprocal-mul, 13.70M entries),
//     bit18=uac_stage5_par4 read-only dirty-epoch pre-scan filter across CB1..CB4,
//     bit19=Zero-atomic ultra-thin rf_guard_ctor/dtor (mutually exclusive with bit12),
//     bit20=FastModifierAddScaled zero-guarded empty-dst memcpy + RecalcModLayerPar small-batch serial,
//     bit21=FastUpdateAICommit direct-mapped RTTI cache + empty-vec skip + inline RF guard skip,
//     bit22=FastUpdatePopGrowthApply stack-local 2048-slot full-tag state/country cache + inline RF guard skip),
//     optionally profiles full TickTaskDAG_Runner (0x01480100) + ZipAddCompress (0x03BA8DD0) +
//     v3_clock::TaskHours per-hour split + WriteGamestate vtable capture
//     via V3OPT_PROFILE_DAG=1 (default 0 = zero code patches),
//     optionally profiles ExecuteGameCommand + UpdateGameStateAfterCommand + RecalcModWalk +
//     DagParHead + 26 Midnight/Block-B X-Ray probes via V3OPT_PROFILE_CMDS=1 (default 0 = zero code patches),
//     and optionally runs a lock-free RtlLookupFunctionEntry RIP hotspot sampler
//     (V3OPT_CPU_SAMPLE_MODE=0 inside TickCmd, 1 outside TickCmd+Autosave, 2 both).

#include "v3opt.h"
#include "phase_clock/task_hours.hpp"
#include <windows.h>
#include <intrin.h>
#include <tlhelp32.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr uint32_t kVictoria3_1153_TimeDateStamp = 1796031117u;
constexpr size_t kMaxProfileSlots = 384;
constexpr size_t kInspectVtableSlots = 8;
constexpr size_t kMaxExecRanges = 16;

// Verified Victoria 3 v1.15.3 (build 95a042d0b25, TimeDateStamp=1796031117) RVAs
constexpr uint64_t kRvaTickCmdVtableSlot = 0x0471DA58ULL;
constexpr uint64_t kRvaTickCmdExec = 0x00CB3DD0ULL;
constexpr uint64_t kRvaEventCmdVtableSlot = 0x04701BB8ULL;
constexpr uint64_t kRvaEventCmdExec = 0x00CB41D0ULL;
constexpr uint64_t kRvaMainSyncVtableSlot = 0x0471F818ULL;
constexpr uint64_t kRvaMainSyncFn = 0x00F9D890ULL;
constexpr uint64_t kRvaAutosaveCmdVtableSlot = 0x046FF180ULL;
constexpr uint64_t kRvaAutosaveCmdExec = 0x00CB4C00ULL;
constexpr uint64_t kRvaMainLockCaller0VtableSlot = 0x04884E08ULL;
constexpr uint64_t kRvaMainLockCaller0Fn = 0x023DC8B0ULL;
constexpr uint64_t kRvaModifierGetValueFn = 0x00850830ULL;
constexpr uint64_t kRvaModifierDefaultVal = 0x046B3A70ULL;
constexpr uint64_t kRvaTriggerCheckScopeFn = 0x035BC750ULL;
constexpr uint64_t kRvaTriggerCheckAccessFn = 0x035BC850ULL;
constexpr uint64_t kRvaIsValidCountryIndexFn = 0x01489980ULL;
constexpr uint64_t kRvaCountryDbTxnTablePlus18 = 0x05461BF8ULL;
constexpr uint64_t kRvaEventTargetResolveFn = 0x0358E540ULL;
constexpr uint64_t kRvaScopeTypeRegistryFn = 0x0359F840ULL;
constexpr uint64_t kRvaStrDbGrowSwapSite = 0x03E035BFULL;
constexpr uint64_t kRvaStrDbGrowSwapCont = 0x03E035E5ULL;
constexpr uint64_t kRvaStrDbLookupFn = 0x03E03630ULL;
constexpr uint64_t kRvaDagRunnerFn = 0x01480100ULL;
constexpr uint64_t kRvaZipAddCompressFn = 0x03BA8DD0ULL;
constexpr uint64_t kRvaAiBudgetLoopFn = 0x0167E0F0ULL;
constexpr uint64_t kRvaGetAiBudgetIntervalFn = 0x0161A670ULL;
constexpr uint64_t kRvaAiBudgetJumpIndexTable = 0x0161A9E4ULL;
constexpr uint64_t kRvaAiBudgetGrowFloat = 0x04B32090ULL;
constexpr uint64_t kRvaAiBudgetSwapBufFn = 0x00681760ULL;
constexpr uint64_t kRvaAiBudgetPushWeightFn = 0x00736270ULL;
constexpr uint64_t kRvaModifierAddScaledFn = 0x0074D020ULL;
constexpr uint64_t kRvaModifierReserveFn = 0x00798040ULL;
constexpr uint64_t kRvaModifierFindOrInsertFn = 0x0080B1D0ULL;
constexpr uint64_t kRvaModReserveC0 = 0x04B32048ULL;
constexpr uint64_t kRvaModReserveC1 = 0x04B320E0ULL;
constexpr uint64_t kRvaExecuteGameCmdFn = 0x01097C70ULL;
constexpr uint64_t kRvaUpdateAfterCmdFn = 0x01464DB0ULL;
constexpr uint64_t kRvaRecalcModWalkFn = 0x01592150ULL;
constexpr uint64_t kRvaDagParHeadFn = 0x0147FA50ULL;
constexpr uint64_t kRvaUacStage3Market = 0x01052610ULL;
constexpr uint64_t kRvaUacStage5Par4 = 0x014893D0ULL;
constexpr uint64_t kRvaUacStage10 = 0x00B09BE0ULL;
constexpr uint64_t kRvaUacStage11 = 0x00DE0570ULL;
constexpr uint64_t kRvaUacStage12Budget = 0x0094DC80ULL;
constexpr uint64_t kRvaUacStage18Je = 0x0102AF20ULL;
constexpr uint64_t kRvaUacStage19CountryPar = 0x0099CFC0ULL;
constexpr uint64_t kRvaUacStage23 = 0x00E5E2E0ULL;
constexpr uint64_t kRvaSyncedAiCall1 = 0x0167C340ULL;
constexpr uint64_t kRvaSyncedAiCall2 = 0x0167C540ULL;
constexpr uint64_t kRvaSyncedAiCall3 = 0x0167D160ULL;
constexpr uint64_t kRvaRecalcModLayerPar = 0x015B96B0ULL;
constexpr uint64_t kRvaPopGrowthApply = 0x00E6C580ULL;
constexpr uint64_t kRvaMonthlyPulseJe = 0x010285C0ULL;
// Phase M Part 3 (v14) RVAs
constexpr uint64_t kRvaGetCountryByIdFn = 0x00735BA0ULL;
constexpr uint64_t kRvaGetInterestByIdFn = 0x00988FB0ULL;
constexpr uint64_t kRvaGetDefaultInterestStateHolderFn = 0x007D6410ULL;
constexpr uint64_t kRvaAiInterestDefaultMapVal = 0x05CAB1C0ULL;
constexpr uint64_t kRvaRecalcModKernelFn = 0x015C69B0ULL;
constexpr uint64_t kRvaRecalcModNodeFn = 0x00989CC0ULL;
constexpr uint64_t kRvaRecalcModTlsGetFn = 0x037B08E0ULL;
constexpr uint64_t kRvaUacStage8Par = 0x0099B1D0ULL;
constexpr uint64_t kRvaUacStage8B = 0x008EBE60ULL;
constexpr uint64_t kRvaUacStage8C = 0x008EC020ULL;
constexpr uint64_t kRvaUacStage9 = 0x00D06C10ULL;
constexpr uint64_t kRvaUacStage13 = 0x00DE5AF0ULL;
constexpr uint64_t kRvaUacStage14 = 0x00BD6140ULL;
constexpr uint64_t kRvaUacStage20 = 0x008E8F00ULL;
constexpr uint64_t kRvaUacStage21a = 0x00B09EA0ULL;
constexpr uint64_t kRvaUacStage22a = 0x00EA45F0ULL;
constexpr uint64_t kRvaUacStage22b = 0x00E9E840ULL;
constexpr uint64_t kRvaTxnGuardCtor = 0x0147BB50ULL;
constexpr uint64_t kRvaTxnGuardDtor = 0x0147BCD0ULL;
// Phase M Part 4 (v15) RVAs
constexpr uint64_t kRvaGetStrategicRegionsHolderFn = 0x007A24E0ULL;
constexpr uint64_t kRvaSai3RemovePreFn = 0x00AE3640ULL;
constexpr uint64_t kRvaSai3RemoveMainFn = 0x00AE3FE0ULL;
constexpr uint64_t kRvaSai3SelectCandFn = 0x0167CF90ULL;
constexpr uint64_t kRvaSai3RefreshExistingFn = 0x00B18FB0ULL;
constexpr uint64_t kRvaSai3CreateInterestFn = 0x00B11460ULL;
constexpr uint64_t kRvaSai3RegisterInterestFn = 0x007C4970ULL;
constexpr uint64_t kRvaSai3AttachInterestFn = 0x00AE36A0ULL;
constexpr uint64_t kRvaSai3NotifyInterestFn = 0x0184DAF0ULL;
constexpr uint64_t kRvaCvarRenderFrameByte = 0x0543A575ULL;
constexpr uint64_t kRvaRfGuardStateByte = 0x05C880BCULL;
constexpr uint64_t kRvaS20C1Fn = 0x00903370ULL;
constexpr uint64_t kRvaS20C2Fn = 0x009030E0ULL;
constexpr uint64_t kRvaS20C3Fn = 0x00902760ULL;
constexpr uint64_t kRvaS20Helper902930Fn = 0x00902930ULL;
constexpr uint64_t kRvaS20Helper181F240Fn = 0x0181F240ULL;
constexpr uint64_t kRvaS20C4DefaultVal = 0x05C450F0ULL;
constexpr uint64_t kRvaS20C5Fn = 0x00903620ULL;
constexpr uint64_t kRvaS20C6Fn = 0x0092BB10ULL;
constexpr uint64_t kRvaS20C7Fn = 0x0090AC60ULL;
constexpr uint64_t kRvaS20C8Fn = 0x0092C0A0ULL;
constexpr uint64_t kRvaS20C9Fn = 0x00914BB0ULL;
constexpr uint64_t kRvaS20Par99B360Fn = 0x0099B360ULL;
constexpr uint64_t kRvaS20Global8EED00Fn = 0x008EED00ULL;
constexpr uint64_t kRvaPdxTaskMgrGlobalPtr = 0x05CA4530ULL;
constexpr uint64_t kRvaS20MetaStr1 = 0x046D8C88ULL;
constexpr uint64_t kRvaS20MetaStr2 = 0x046D91D8ULL;
// Phase M Part 5 (v16) RVAs
constexpr uint64_t kRvaRfGuardTimerGlobalPtr = 0x05CA2208ULL;
constexpr uint64_t kRvaRfGuardTimerElapsedFn = 0x03DE6A80ULL;
constexpr uint64_t kRvaRfGuardMsScaleDouble = 0x04B32170ULL;
constexpr uint64_t kRvaCvarMinLockMsInt = 0x05443C30ULL;
constexpr uint64_t kRvaPdxMtEnabledByte = 0x0543A82BULL;
constexpr uint64_t kRvaPdxTlsTxnInitFn = 0x03E22520ULL;
constexpr uint64_t kRvaPdxQueuePrepGlobalFn = 0x00799640ULL;
constexpr uint64_t kRvaPdxQueuePrepWorkerFn = 0x007997C0ULL;
constexpr uint64_t kRvaPdxEnqueueTaskFn = 0x007F6C70ULL;
constexpr uint64_t kRvaPdxWakeWorkersFn = 0x03E1F510ULL;
constexpr uint64_t kRvaPdxReleaseHandleFn = 0x00798890ULL;
constexpr uint64_t kRvaS20C3GsFlagInt = 0x054658C8ULL;
constexpr uint64_t kRvaS20C3BuildObjFn = 0x00933D00ULL;
constexpr uint64_t kRvaS20C3EvalObjFn = 0x01490770ULL;
constexpr uint64_t kRvaS20C3DestroyObjFn = 0x00933E90ULL;
constexpr uint64_t kRvaS20C3GetTableHolderFn = 0x007DAC40ULL;
constexpr uint64_t kRvaS20C3LookupEntryFn = 0x0181FC90ULL;
constexpr uint64_t kRvaS20C3GetModMaskFn = 0x02B443B0ULL;
constexpr uint64_t kRvaS20C3MarkDirtyFn = 0x008515A0ULL;
constexpr uint64_t kRvaSyncedAiPostUpdateFn = 0x0165CFA0ULL;
constexpr uint64_t kRvaSyncedAiRngSeedFn = 0x037AD7C0ULL;
constexpr uint64_t kRvaSyncedAiMetaStr1 = 0x04799678ULL;
constexpr uint64_t kRvaSyncedAiMetaStr2 = 0x046D8BE0ULL;
constexpr uint64_t kRvaSaiCandTableHolderFn = 0x007D6290ULL;
constexpr uint64_t kRvaSaiDefaultCandGlobalPtr = 0x05C3F938ULL;
constexpr uint64_t kRvaTopScopeInitBufFn = 0x006AF480ULL;
constexpr uint64_t kRvaTopScopeInitVecFn = 0x0067C340ULL;
constexpr uint64_t kRvaTopScopeVtable = 0x04A9FCB8ULL;
constexpr uint64_t kRvaTopScopeAddSavedFn = 0x0358AF10ULL;
constexpr uint64_t kRvaTopScopeKeyRegion = 0x05D07750ULL;
constexpr uint64_t kRvaTopScopeKeyDesired = 0x05D07EE4ULL;
constexpr uint64_t kRvaTriggerIsValidFn = 0x0098BCB0ULL;
constexpr uint64_t kRvaScriptValEvalFn = 0x00863EE0ULL;
constexpr uint64_t kRvaTopScopeClearArr1Fn = 0x03601770ULL;
constexpr uint64_t kRvaTopScopeClearArr2Fn = 0x007A4540ULL;
constexpr uint64_t kRvaHostFreeFn = 0x04400230ULL;
// Phase M Part 6 (v17) RVAs
constexpr uint64_t kRvaPdxWakeOneOrAllFn = 0x03E1F5D0ULL;
constexpr uint64_t kRvaPdxWakeSingleFn = 0x03E1F700ULL;
constexpr uint64_t kRvaUpdateAiPrepFn = 0x0165C4C0ULL;
constexpr uint64_t kRvaUpdateAiResizeFn = 0x016C2110ULL;
constexpr uint64_t kRvaUpdateAiExecVtable = 0x0479C568ULL;
constexpr uint64_t kRvaUpdateAiSetExecFn = 0x007C44C0ULL;
constexpr uint64_t kRvaObjRef989430DbPtr = 0x05CABD88ULL;
constexpr uint64_t kRvaObjRef989430NullPtr = 0x05CABA90ULL;
constexpr uint64_t kRvaUac5GsFlag2Int = 0x054658B8ULL;
constexpr uint64_t kRvaUac5ParStateFn = 0x014894A0ULL;
constexpr uint64_t kRvaUac5ParMarketFn = 0x014895E0ULL;
constexpr uint64_t kRvaUac5Cb1Fn = 0x00DACC60ULL;
constexpr uint64_t kRvaUac5Cb2Fn = 0x0104AD50ULL;
constexpr uint64_t kRvaUac5Cb3Fn = 0x0104C440ULL;
constexpr uint64_t kRvaUac5Cb4Fn = 0x00DAECF0ULL;
constexpr uint64_t kRvaObjRefStateGetFn = 0x00735760ULL;
constexpr uint64_t kRvaObjRefMarketGetFn = 0x0098AA40ULL;
// Phase 18 (v18a1) RVAs
constexpr uint64_t kRvaUpdateAiCommitFn = 0x0165C660ULL;
constexpr uint64_t kRvaRtDynamicCastFn = 0x044179E4ULL;
constexpr uint64_t kRvaRttiAiActionTd = 0x05489718ULL;
constexpr uint64_t kRvaRttiGameCmdTd = 0x05487770ULL;
constexpr uint64_t kRvaRfGuardFlag1Byte = 0x05C403CDULL;
constexpr uint64_t kRvaRfGuardFlag2Byte = 0x0543A574ULL;
constexpr uint64_t kRvaRfGuardNameStr = 0x04788C30ULL;
constexpr uint64_t kRvaPopGetStateByIdFn = 0x0098BA70ULL;
constexpr uint64_t kRvaPopGetCountryByIdFn = 0x0098BBF0ULL;
constexpr uint64_t kRvaPopDeleteFn = 0x00DD0570ULL;
constexpr uint64_t kRvaPopFlag2Fn1 = 0x00E77810ULL;
constexpr uint64_t kRvaPopFlag2Fn2 = 0x00E77770ULL;
constexpr uint64_t kRvaPopFlag2Fn3 = 0x00E778D0ULL;
constexpr uint64_t kRvaPopApplyDeltaFn = 0x00E7DB70ULL;
constexpr uint64_t kRvaPopRecordChangeFn = 0x00DCDF90ULL;
constexpr uint64_t kRvaPopDefaultHolderFn = 0x007BE4F0ULL;
constexpr uint64_t kRvaPopDefField08Ptr = 0x05CAAC90ULL;
constexpr uint64_t kRvaPopDefStatePtr = 0x05C3E1E8ULL;
constexpr uint64_t kRvaPopDefField50Ptr = 0x05C3E6A8ULL;
constexpr uint64_t kRvaPopErrLogFn = 0x03DF66F0ULL;
constexpr uint64_t kRvaPopErrMsg = 0x04713188ULL;
constexpr uint64_t kRvaPopErrFlag = 0x05CAE6A7ULL;
constexpr uint64_t kRvaWriteGamestateSlot2Fn = 0x036C4590ULL;
constexpr uint64_t kRvaWriteMembersMultiFn = 0x01473090ULL;
constexpr uint64_t kRvaWriteMembersParDispatchFn = 0x014AF9E0ULL;
constexpr uint64_t kRvaWriteMembersTaskVecDtorFn = 0x007A43C0ULL;
constexpr uint64_t kRvaWriteMembersSerialWorkerFn = 0x01473680ULL;
constexpr uint64_t kRvaWriteMembersParWorkerFn = 0x014E8310ULL;
constexpr uint64_t kRvaWriteSingleSectionFn = 0x01473840ULL;
constexpr uint64_t kRvaWriteMembersTaskVtable = 0x0473DD00ULL;
constexpr uint64_t kRvaPdxGlobalAlloc = 0x05439DC0ULL;
constexpr uint64_t kRvaMemStreamVtable = 0x04B31BC8ULL;
constexpr uint64_t kRvaCWriterVtable = 0x04B30DD0ULL;
constexpr uint64_t kRvaCArrayByteCtor = 0x0067C340ULL;
constexpr uint64_t kRvaMemStreamInit = 0x03DF5D40ULL;
constexpr uint64_t kRvaMemStreamDtor = 0x03DF5F30ULL;
constexpr uint64_t kRvaOpNew = 0x04400340ULL;
constexpr uint64_t kRvaOpDelete = 0x04400230ULL;
constexpr uint64_t kRvaPrepareNavyAiPrepFn = 0x0165BB40ULL;
constexpr uint64_t kRvaIatReleaseSrwExcl = 0x0456F830ULL;
constexpr uint64_t kRvaGameStateSrwLock = 0x0544D0A0ULL;
constexpr uint64_t kRvaTickCmdPrimaryVtable = 0x0471E818ULL;
constexpr uint64_t kRvaTickCmdFactory = 0x00FD3F50ULL;
constexpr uint64_t kRvaTickCmdPost = 0x01098160ULL;
constexpr uint64_t kRvaGetGameState = 0x01479920ULL;
constexpr uint64_t kRvaShouldAutosave = 0x014784F0ULL;
constexpr uint64_t kRvaAppGlobalPtr = 0x05C70D70ULL;
constexpr uint64_t kRvaMsgDispGlobalPtr = 0x05C70D28ULL;
constexpr uint64_t kRvaMpStateByte = 0x05C9D578ULL;
constexpr uint64_t kRvaIsIngameByte = 0x05C9D6DBULL;
constexpr uint64_t kRvaBlockerGlobalPtr = 0x05C9D6C0ULL;
constexpr uint64_t kRvaBlockerByte = 0x05C9D6DFULL;
constexpr uint64_t kRvaPauseCounter = 0x0543A9ECULL;
constexpr uint64_t kRvaStepLimit = 0x0543A570ULL;
constexpr uint32_t kMsgTickDone = 0x5B03u;

using GenericVcallFn = uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t);
using Generic6ArgFn = uintptr_t (*)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
using TickCmdFactoryFn = void** (*)(const void*, void**);
using TickCmdPostFn = void (*)(void**, uint32_t);
using TickCmdDtorFn = void (*)(void*, uint32_t);
using GetGameStateFn = void* (*)();
using ShouldAutosaveFn = bool (*)(void*);
using ReleaseSrwExclFn = void (WINAPI *)(PSRWLOCK);

struct LockCallerEntry {
    uint32_t rva0 = 0;
    uint32_t rva1 = 0;
    uint64_t calls = 0;
    uint64_t hold_qpc = 0;
    uint64_t hold_cyc = 0;
};
constexpr size_t kMaxLockCallers = 32;

struct HotFuncBucket {
    std::atomic<uint32_t> func_rva{0};
    std::atomic<uint32_t> sim_hits{0};
    std::atomic<uint32_t> worker_hits{0};
    std::atomic<uint32_t> other_hits{0};
};
constexpr size_t kHotFuncBuckets = 4096;
constexpr uint32_t kExtDllRva = 0xFFFFFFFEu;
constexpr uint32_t kUnknownRva = 0xFFFFFFFDu;

#pragma pack(push, 1)
struct TickCmdTemplate {
    uint64_t primary_vtable;
    uint8_t flags;
    uint8_t pad[3];
    uint32_t f0c;
    uint32_t f10;
    uint32_t f14;
    uint64_t secondary_vtable;
    uint32_t f20;
    uint32_t f24;
};
#pragma pack(pop)
static_assert(sizeof(TickCmdTemplate) == 0x28, "TickCmdTemplate must be 0x28 bytes");

struct ExecRange {
    uint64_t start = 0;
    uint64_t end = 0;
};

#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) ProfileSlot {
    GenericVcallFn orig = nullptr;
    uintptr_t* vtable_entry_ptr = nullptr;
    uint32_t vtable_rva = 0;
    uint32_t slot_rva = 0;
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> qpc_sum{0};
    std::atomic<uint64_t> qpc_max{0};
    std::atomic<uint64_t> cycles_sum{0};
    std::atomic<uint64_t> first_qpc{0};
    std::atomic<uint64_t> last_qpc{0};
    char name[192]{};
};
#pragma warning(pop)

ProfileSlot g_slots[kMaxProfileSlots];
size_t g_active_slots = 0;
int g_wrapped_slot_index = -1;
std::atomic<bool> g_hooks_installed{false};
std::atomic_flag g_flushed = ATOMIC_FLAG_INIT;

ExecRange g_exec_ranges[kMaxExecRanges]{};
size_t g_exec_range_count = 0;

bool g_enabled = false;
bool g_is_v3_1153 = false;
std::wstring g_log_dir;
std::string g_mode;
uint64_t g_host_base = 0;
uint32_t g_host_size = 0;
uint32_t g_host_timestamp = 0;
int64_t g_qpc_freq = 0;
uint8_t g_cvar_fasttick = 0;
uint8_t g_cvar_render_frame = 0;
uint32_t g_cvar_min_lock_ms = 0;
bool g_cvars_read = false;

// Phase-3/4/5/6 Speed-5 Tick-Burst, Block-B Telemetry & Post-Release Lock Pacing state
bool g_burst_intraday_only = true;
uint32_t g_burst_max_ticks = 3;
double g_burst_budget_ms = 33.0;
uint32_t g_main_sync_sleep_ms = 0;
std::atomic<uint32_t> g_main_lock_pace_ms{0};
uint64_t g_pace_trigger_qpc = 0;
std::atomic<uint32_t> g_main_lock_skip_ms{0};
std::atomic<uint32_t> g_main_lock_skip_mode{0};
uint64_t g_main_lock_skip_qpc = 0;
uintptr_t* g_main_lock_caller0_slot_ptr = nullptr;
GenericVcallFn g_orig_main_lock_caller0 = nullptr;
std::atomic<bool> g_main_lock_caller0_hooked{false};
std::atomic<uint64_t> g_main_lock_last_run_qpc{0};
std::atomic<uint64_t> g_main_lock_runs{0};
std::atomic<uint64_t> g_main_lock_skips{0};

struct InlinePatch {
    void* addr = nullptr;
    uint8_t orig[24]{};
    size_t len = 0;
    bool active = false;
};
constexpr size_t kMaxInlinePatches = 320;
InlinePatch g_inline_patches[kMaxInlinePatches]{};
size_t g_inline_patch_count = 0;

struct LeafPatch {
    uint8_t* addr = nullptr;
    uint8_t orig[64]{};
    size_t len = 0;
    bool active = false;
};
constexpr size_t kMaxLeafPatches = 256;
LeafPatch g_leaf_patches[kMaxLeafPatches]{};
size_t g_leaf_patch_count = 0;
size_t g_objref_get_hooks_count = 0;

uint8_t* g_trampoline_pool = nullptr;
size_t g_trampoline_pool_used = 0;
constexpr size_t kTrampolinePoolBytes = 65536;

constexpr size_t kMaxTxnScopeSlots = 256;
using GetTxnScopeFn = void* (*)();
struct TxnScopeSlot {
    uint8_t* table_plus_18 = nullptr;
    GetTxnScopeFn orig = nullptr;
};
TxnScopeSlot g_txn_scope_slots[kMaxTxnScopeSlots]{};
size_t g_txn_scope_count = 0;

struct ScopeObj {
    uint16_t type;
    uint16_t pad1;
    uint32_t pad2;
    uint64_t data;
};
static_assert(sizeof(ScopeObj) == 16, "ScopeObj must be 16 bytes");

struct EventTargetCtx {
    const ScopeObj* cur;
    uint64_t f08;
    uint64_t f10;
    uint64_t f18;
};

struct EventTargetAdvanceCtx {
    ScopeObj* cur;
    uint64_t f08;
    uint64_t f10;
    uint64_t f18;
    const uint8_t* entry;
    const void* err_loc;
    uint8_t is_mode0;
    uint8_t pad[7];
};

using IsValidCountryFn = bool (*)(int32_t);
using ResolveEventTargetFn = ScopeObj* (*)(const uint8_t*, ScopeObj*, const EventTargetCtx*, const void* const*, int32_t, int32_t);
using StrDbLookupFn = const void* (*)(const uint8_t*, uint32_t);
using ZipAddCompressFn = bool (*)(uintptr_t, uintptr_t, uintptr_t, uint32_t, int32_t);
using GetAiBudgetIntervalFn = int32_t (*)(const uint8_t*);
using ModReserveFn = void (*)(uint8_t*, uint32_t);

struct ModFindOrInsertResult {
    uint8_t* entry;
    uint8_t inserted;
    uint8_t pad[7];
};

struct ModScalePair {
    const int64_t* scale_ptr;
    const int64_t* src_val_ptr;
};

using ModFindOrInsertFn = ModFindOrInsertResult* (*)(
    uint8_t*, ModFindOrInsertResult*, uint32_t, const uint16_t*, uintptr_t, const ModScalePair* const*);
using SyncedAiCall3Fn = void (*)(uint8_t*, void*);
using RecalcModKernelFn = void (*)(uint8_t*, const int32_t*);
using RfGuardCtorFn = uint8_t* (*)(uint8_t*, uint8_t, uint8_t, const void*);
using RfGuardDtorFn = void (*)(uint8_t*);
using UacStage20Fn = void (*)(uint8_t*);
using UacStage5Fn = void (*)(uint8_t);

IsValidCountryFn g_orig_is_valid_country = nullptr;
ResolveEventTargetFn g_orig_resolve_event_target = nullptr;
StrDbLookupFn g_orig_strdb_lookup = nullptr;
GenericVcallFn g_orig_dag_runner = nullptr;
ZipAddCompressFn g_orig_zip_add_compress = nullptr;
GenericVcallFn g_orig_exec_game_cmd = nullptr;
GenericVcallFn g_orig_update_after_cmd = nullptr;
GenericVcallFn g_orig_recalc_mod_walk = nullptr;
GenericVcallFn g_orig_dag_par_head = nullptr;
SyncedAiCall3Fn g_orig_synced_ai_call3 = nullptr;
RecalcModKernelFn g_orig_recalc_mod_kernel = nullptr;
RfGuardCtorFn g_orig_rf_guard_ctor = nullptr;
RfGuardDtorFn g_orig_rf_guard_dtor = nullptr;
UacStage20Fn g_orig_uac_stage20 = nullptr;
UacStage5Fn g_orig_uac_stage5 = nullptr;
uintptr_t* g_synced_ai_post_slot_ptr = nullptr;
GenericVcallFn g_orig_synced_ai_post = nullptr;
uintptr_t* g_update_ai_prep_slot_ptr = nullptr;
GenericVcallFn g_orig_update_ai_prep = nullptr;
PVOID g_veh_handle = nullptr;
std::atomic_flag g_crash_logged = ATOMIC_FLAG_INIT;
std::atomic<uint64_t> g_v17_tls_overflow_threads{0};
// Phase M Part 6 (v17) deterministic production counters (Bits 17 & 18)
std::atomic<uint64_t> g_uai_par_batches{0};
std::atomic<uint64_t> g_uai_active_ais{0};
std::atomic<uint64_t> g_uai_entries_total{0};
std::atomic<uint64_t> g_uai_const_hits{0};
std::atomic<uint64_t> g_uai_objref_hits{0};
std::atomic<uint64_t> g_uai_cid_cache_hits{0};
std::atomic<uint64_t> g_uai_cid_cache_misses{0};
std::atomic<uint64_t> g_uai_loop_v17_entries{0};
std::atomic<uint64_t> g_uai_loop_v17_const_hits{0};
std::atomic<uint64_t> g_uai_loop_v17_objref_hits{0};
std::atomic<uint64_t> g_uai_loop_v17_cid_misses{0};
std::atomic<uint64_t> g_uac5_stage_skips{0};
std::atomic<uint64_t> g_uac5_stage_serial{0};
std::atomic<uint64_t> g_uac5_stage_par{0};
std::atomic<uint64_t> g_uac5_dirty_items{0};
std::atomic<uint64_t> g_sai3_fast_skips{0};
std::atomic<uint64_t> g_sai3_empty_skips{0};
std::atomic<uint64_t> g_sai3_fallbacks{0};
std::atomic<uint64_t> g_sai3_fast_loop_runs{0};
std::atomic<uint64_t> g_sai3_helper_calls{0};
std::atomic<uint64_t> g_sai3_helper_qpc{0};
std::atomic<uint64_t> g_sai3_removals{0};
std::atomic<uint64_t> g_sai3_creates{0};
std::atomic<uint64_t> g_s20_c4_list_len_sum{0};
std::atomic<uint64_t> g_s20_dirty_par_items_sum{0};
// Phase M Part 5 (v16) non-profiling production counters
std::atomic<uint64_t> g_rf_guard_fast_exits{0};
std::atomic<uint64_t> g_rf_guard_timer_exits{0};
std::atomic<uint64_t> g_s20_c3_par_batches{0};
std::atomic<uint64_t> g_s20_c3_par_items{0};
std::atomic<uint64_t> g_s20_c3_serial_items{0};
std::atomic<uint64_t> g_s20_c3_dirty_marks{0};
std::atomic<uint64_t> g_sai_par_batches{0};
std::atomic<uint64_t> g_sai_par_queries{0};
std::atomic<uint64_t> g_sai_par_skipped{0};
std::atomic<uint64_t> g_sai_par_pos_hits{0};
std::atomic<uint64_t> g_sai_c1_skipped{0};
std::atomic<uint64_t> g_sai_c2_skipped{0};
std::atomic<uint64_t> g_sai_scope_resets{0};

constexpr size_t kNumS20SubSlots = 12;
#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) S20SubSlot {
    const char* name = "";
    uint32_t rva = 0;
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> qpc{0};
};
#pragma warning(pop)
S20SubSlot g_s20_sub[kNumS20SubSlots];

// Phase L/M Opt-In Full TickTask DAG Profiler + Autosave ZIP Split state
bool g_profile_dag_enabled = false;
std::atomic<bool> g_dag_runner_hooked{false};
std::atomic<bool> g_autosave_zip_hooked{false};

#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) DagProfileSlot {
    uint32_t vtable_rva = 0;
    uint32_t slot6_rva = 0;
    uint32_t slot7_rva = 0;
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> qpc_sum{0};
    std::atomic<uint64_t> qpc_max{0};
    std::atomic<uint64_t> cycles_sum{0};
    std::atomic<uint64_t> par_calls{0};
    std::atomic<uint64_t> par_qpc_sum{0};
    char name[192]{};
};
#pragma warning(pop)

constexpr size_t kDagHashSize = 2048;
DagProfileSlot g_dag_slots[kMaxProfileSlots];
size_t g_dag_slot_count = 0;
uint16_t g_dag_vt_hash[kDagHashSize]{}; // stores (slot_idx + 1), 0 = empty
thread_local int32_t t_cur_dag_slot_idx = -1;
thread_local uint64_t t_cur_tick_step = 0u;
v3_clock::TaskHours<kMaxProfileSlots, 2048> g_dag_task_hours;
GenericVcallFn g_orig_write_gamestate = nullptr;
std::atomic<uint32_t> g_write_gs_obj_vt_rva{0u};
std::atomic<uint32_t> g_write_gs_fn1_rva{0u};
std::atomic<uint64_t> g_dag_unknown_calls{0};
std::atomic<uint64_t> g_dag_unknown_qpc{0};
std::atomic<uint64_t> g_autosave_zip_calls{0};
std::atomic<uint64_t> g_autosave_zip_qpc_sum{0};
std::atomic<uint64_t> g_autosave_zip_cycles_sum{0};
std::atomic<uint32_t> g_autosave_zip_last_method{0xFFFFFFFFu};
std::atomic<int32_t> g_autosave_zip_last_level{-999};
std::atomic<uint64_t> g_autosave_zip_rewrites{0};

// Phase M Opt-In Block-B Command & Post-Update Profiler state
bool g_profile_cmds_enabled = false;
std::atomic<bool> g_exec_cmd_hooked{false};
std::atomic<bool> g_update_after_cmd_hooked{false};
std::atomic<bool> g_recalc_mod_walk_hooked{false};
std::atomic<bool> g_dag_par_head_hooked{false};
thread_local uint32_t t_in_exec_game_cmd = 0;
thread_local uint32_t t_in_update_after_cmd = 0;

// Phase M Part 2 (v13): Zero-contention per-thread CModifier::AddScaled input & probe histogram
constexpr size_t kMaxModScaleThreads = 64;
#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) ModScaleTlsStats {
    uint64_t calls = 0;
    uint64_t empty_src_calls = 0;
    uint64_t dst_empty_calls = 0;
    uint64_t reserve_skipped = 0;
    uint64_t reserve_called = 0;
    uint64_t scale_aliased_calls = 0;
    uint64_t scale_zero_calls = 0;
    uint64_t scale_zero_entries = 0;
    uint64_t entries = 0;
    uint64_t hits = 0;
    uint64_t empty_slot_inserts = 0;
    uint64_t rh_steal1_inserts = 0;
    uint64_t rh_chain_inserts = 0;
    uint64_t zero_delta_skips = 0;
    uint64_t fallback_inserts = 0;
    uint64_t zero_erases = 0;
    uint64_t scale_pos100k_entries = 0;
    uint64_t scale_neg100k_entries = 0;
    uint64_t scale_small_fit_entries = 0;
    uint64_t scale_above_thresh_fit_i64_entries = 0;
    uint64_t scale_wide_128_entries = 0;
    uint64_t scale_overflow_entries = 0;
    uint64_t unit_calls = 0;
    uint64_t consec_unit_calls = 0;
    uint64_t consec_unit_entries = 0;
    uint64_t cur_unit_run_calls = 0;
    uint64_t max_unit_run_calls = 0;
    uint64_t dst_lf_non_half_calls = 0;
    uint64_t dst_lf_x1000 = 0;
};

constexpr size_t kNumMidnightXraySlots = 26;
struct alignas(64) MidnightXraySlot {
    Generic6ArgFn orig = nullptr;
    uint32_t rva = 0;
    bool hooked = false;
    const char* name = "";
    std::atomic<uint64_t> in_calls{0};
    std::atomic<uint64_t> in_qpc{0};
    std::atomic<uint64_t> in_max{0};
    std::atomic<uint64_t> in_cyc{0};
    std::atomic<uint64_t> out_calls{0};
    std::atomic<uint64_t> out_qpc{0};
    std::atomic<uint64_t> out_max{0};
    std::atomic<uint64_t> out_cyc{0};
};
#pragma warning(pop)

ModScaleTlsStats g_mod_scale_tls[kMaxModScaleThreads]{};
std::atomic<uint32_t> g_mod_scale_tls_count{0};
thread_local int32_t t_mod_scale_tls_slot = -1;

// Phase M Part 6 (v17): Zero-atomic per-thread counters summed once on flush
constexpr size_t kMaxV17TlsThreads = 64;
#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) V17TlsCounters {
    uint64_t pdx_wake_workers_calls = 0;
    uint64_t pdx_wake_bug_avoided = 0;
    uint64_t rf_guard_v17_fast_exits = 0;
    uint64_t rf_guard_v17_timer_exits = 0;
    uint64_t mod_empty_memcpy_calls = 0;
    uint64_t mod_empty_memcpy_zero_fallbacks = 0;
    uint64_t rml_small_serial_calls = 0;
    uint64_t rml_small_serial_items = 0;
    uint64_t uai_commit_rtti_hits = 0;
    uint64_t uai_commit_rtti_misses = 0;
    uint64_t uai_commit_empty_vecs = 0;
    uint64_t uai_commit_non_gcmd_calls = 0;
    uint64_t uai_commit_gcmd_calls = 0;
    uint64_t uai_commit_rf_skipped = 0;
    uint64_t pop_apply_state_hits = 0;
    uint64_t pop_apply_state_misses = 0;
    uint64_t pop_apply_country_hits = 0;
    uint64_t pop_apply_country_misses = 0;
    uint64_t pop_apply_rf_skipped = 0;
};
#pragma warning(pop)

V17TlsCounters g_v17_tls[kMaxV17TlsThreads]{};
std::atomic<uint32_t> g_v17_tls_count{0};
thread_local int32_t t_v17_tls_slot = -1;

// Phase 18 (v18a1) Bit 21 direct-mapped RTTI cache (thread_local in v19a) and optional commit sub-bucket profiler
struct AiRttiCacheSlot {
    uintptr_t vt = 0u;
    int64_t delta = 0;
};
constexpr size_t kAiRttiCacheSize = 256u;
constexpr int64_t kAiRttiNullDelta = (std::numeric_limits<int64_t>::min)();
thread_local AiRttiCacheSlot t_ai_rtti_cache[kAiRttiCacheSize]{};

// Phase 19 (v19a) Bit 23: FastWriteMembersMulti (12-thread Normal pool + LPT perm + pre-reserve) + section profiler
constexpr size_t kMaxSaveSections = 128u;
struct SaveSectionSlot {
    uint32_t bit = 0u;
    uint32_t pad = 0u;
    uint8_t* writer = nullptr;
};
static_assert(sizeof(SaveSectionSlot) == 16u, "SaveSectionSlot must match 16-byte layout");

struct PdxByteArray {
    uint8_t* data = nullptr;
    int32_t cap = 0;
    int32_t size = 0;
    void* alloc = nullptr;
};
static_assert(sizeof(PdxByteArray) == 24u, "PdxByteArray must match 24-byte layout");

#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) SaveSectionStat {
    std::atomic<uint64_t> calls{0u};
    std::atomic<uint64_t> qpc_sum{0u};
    std::atomic<uint64_t> qpc_max{0u};
    std::atomic<uint64_t> total_bytes{0u};
    std::atomic<uint64_t> last_bytes{0u};
};
#pragma warning(pop)

SaveSectionStat g_save_sec_stats[kMaxSaveSections]{};
std::atomic<uint32_t> g_save_sec_prev_bytes[kMaxSaveSections]{};

using WmMultiFn = void (*)(void*);
using WmParDispatchFn = void (*)(void*, int32_t, uintptr_t, void*, void*, int32_t);
using WmTaskVecDtorFn = void (*)(void*);
using WmParWorkerFn = void (*)(void*);
using WmSerialWorkerFn = void (*)(void*, void*);

WmMultiFn g_orig_wm_multi = nullptr;
WmParDispatchFn g_orig_wm_par_dispatch = nullptr;
WmTaskVecDtorFn g_orig_wm_task_vec_dtor = nullptr;
WmParWorkerFn g_orig_wm_par_worker = nullptr;

bool g_wm_fast_enabled = false;
thread_local int t_wm_depth = 0;
std::atomic<uint32_t> g_wm_active_tid{0u};
uint8_t* g_wm_out_writer = nullptr;
std::atomic<void*> g_wm_task_vec_ptr{nullptr};
void* g_wm_sections_vec_ptr = nullptr;
std::atomic<bool> g_wm_perm_active{false};
void* g_wm_perm_sec_vec = nullptr;
int32_t g_wm_perm_n = 0;
uint8_t g_wm_perm[kMaxSaveSections]{};
int32_t g_wm_section_count = 0;
uint64_t g_wm_t0_qpc = 0u;
uint64_t g_wm_t_workers_done_qpc = 0u;

std::atomic<uint64_t> g_wm_multi_calls{0u};
std::atomic<uint64_t> g_wm_total_qpc{0u};
std::atomic<uint64_t> g_wm_workers_qpc{0u};
std::atomic<uint64_t> g_wm_concat_qpc{0u};
std::atomic<uint64_t> g_wm_sec_prereserves{0u};
std::atomic<uint64_t> g_wm_out_prereserves{0u};
std::atomic<uint64_t> g_wm_normal_pool_upgrades{0u};

// Pillar 2 zero-overhead capture: concrete UI object vtable inside MainLockCaller0 (0x1423DC8B0)
std::atomic<uint32_t> g_main_lock_ui_obj_vt_rva{0u};
std::atomic<uint32_t> g_main_lock_ui_fn2_rva{0u};

struct UaiCommitSubProfile {
    uint64_t can_exec_calls = 0;
    uint64_t can_exec_qpc = 0;
    uint64_t rtti_calls = 0;
    uint64_t rtti_qpc = 0;
    uint64_t non_gcmd_calls = 0;
    uint64_t non_gcmd_qpc = 0;
    uint64_t exec_gcmd_calls = 0;
    uint64_t exec_gcmd_qpc = 0;
    uint64_t rf_guard_calls = 0;
    uint64_t rf_guard_qpc = 0;
    uint64_t delete_calls = 0;
    uint64_t delete_qpc = 0;
};
UaiCommitSubProfile g_uai_sub_prof{};

struct UaiNonGcmdVtEntry {
    uint32_t vt_rva = 0u;
    uint64_t calls = 0u;
    uint64_t qpc = 0u;
    char name[128]{};
};
constexpr size_t kMaxUaiNonGcmdVts = 32u;
UaiNonGcmdVtEntry g_uai_non_gcmd_vts[kMaxUaiNonGcmdVts]{};
size_t g_uai_non_gcmd_vt_count = 0u;

MidnightXraySlot g_xray_slots[kNumMidnightXraySlots];
Generic6ArgFn g_orig_recalc_mod_layer_par = nullptr;
std::atomic<bool> g_recalc_mod_layer_par_hooked{false};
std::atomic<uint32_t> g_midnight_xray_hooks_count{0};
std::atomic<uint64_t> g_rml_calls{0};
std::atomic<uint64_t> g_rml_zero_item_calls{0};
std::atomic<uint64_t> g_rml_serial_mode3_calls{0};
std::atomic<uint64_t> g_rml_serial_1task_calls{0};
std::atomic<uint64_t> g_rml_parallel_calls{0};
std::atomic<uint64_t> g_rml_total_items{0};
std::atomic<uint64_t> g_rml_serial_items{0};
std::atomic<uint64_t> g_rml_parallel_items{0};
std::atomic<uint32_t> g_rml_min_grain{0xFFFFFFFFu};
std::atomic<uint32_t> g_rml_max_grain{0u};
std::atomic<uint32_t> g_rml_max_workers_seen{0u};
std::atomic<uint64_t> g_rml_serial_qpc{0};
std::atomic<uint64_t> g_rml_serial_cyc{0};
std::atomic<uint64_t> g_rml_parallel_qpc{0};
std::atomic<uint64_t> g_rml_parallel_cyc{0};

struct CmdProfileEntry {
    uint32_t vtable_rva = 0;
    int32_t mode = 0;
    uint64_t calls = 0;
    uint64_t qpc_sum = 0;
    uint64_t qpc_max = 0;
    uint64_t cycles_sum = 0;
    char name[128]{};
};
constexpr size_t kMaxCmdProfileEntries = 256;
CmdProfileEntry g_cmd_profile[kMaxCmdProfileEntries]{};
size_t g_cmd_profile_count = 0;
SRWLOCK g_cmd_profile_srw = SRWLOCK_INIT;
std::atomic<uint64_t> g_exec_cmd_total_calls{0};
std::atomic<uint64_t> g_exec_cmd_total_qpc{0};
std::atomic<uint64_t> g_exec_cmd_overflow_calls{0};
std::atomic<uint64_t> g_update_after_cmd_in_calls{0};
std::atomic<uint64_t> g_update_after_cmd_in_qpc{0};
std::atomic<uint64_t> g_update_after_cmd_in_cyc{0};
std::atomic<uint64_t> g_update_after_cmd_out_calls{0};
std::atomic<uint64_t> g_update_after_cmd_out_qpc{0};
std::atomic<uint64_t> g_update_after_cmd_out_cyc{0};
std::atomic<uint64_t> g_recalc_mod_tick_calls{0};
std::atomic<uint64_t> g_recalc_mod_tick_qpc{0};
std::atomic<uint64_t> g_recalc_mod_tick_cyc{0};
std::atomic<uint64_t> g_recalc_mod_cmd_calls{0};
std::atomic<uint64_t> g_recalc_mod_cmd_qpc{0};
std::atomic<uint64_t> g_recalc_mod_cmd_cyc{0};
std::atomic<uint64_t> g_recalc_mod_other_calls{0};
std::atomic<uint64_t> g_recalc_mod_other_qpc{0};
std::atomic<uint64_t> g_recalc_mod_other_cyc{0};

// Phase M Bit 6: Zero-contention stack-local AI budget interval cache stats
std::atomic<uint64_t> g_ai_budget_cache_hits{0};
std::atomic<uint64_t> g_ai_budget_cache_misses{0};

SRWLOCK g_strdb_defer_srw = SRWLOCK_INIT;
void* g_deferred_strdb_bufs[128]{};
size_t g_deferred_strdb_count = 0;
std::atomic<uint64_t> g_strdb_deferred_swaps{0};
std::atomic<uint64_t> g_pdx_wait_helped{0};

std::atomic<uint32_t> g_fast_hooks_mask{0};
std::atomic<uint32_t> g_fast_hooks_installed{0};
std::atomic<uint64_t> g_trigger_access_fails{0};
uintptr_t* g_tick_cmd_slot_ptr = nullptr;
GenericVcallFn g_orig_tick_cmd_exec = nullptr;
uintptr_t* g_event_cmd_slot_ptr = nullptr;
GenericVcallFn g_orig_event_cmd_exec = nullptr;
std::atomic<bool> g_event_cmd_hooked{false};
uintptr_t* g_main_sync_slot_ptr = nullptr;
GenericVcallFn g_orig_main_sync = nullptr;
std::atomic<bool> g_main_sync_hooked{false};
uintptr_t* g_autosave_cmd_slot_ptr = nullptr;
GenericVcallFn g_orig_autosave_cmd_exec = nullptr;
std::atomic<bool> g_autosave_cmd_hooked{false};
uintptr_t* g_app_lock_acq_slot_ptr = nullptr;
GenericVcallFn g_orig_app_lock_acq = nullptr;
uintptr_t* g_app_lock_rel_slot_ptr = nullptr;
GenericVcallFn g_orig_app_lock_rel = nullptr;
std::atomic<bool> g_app_lock_hooked{false};
uintptr_t* g_iat_rel_srw_slot_ptr = nullptr;
ReleaseSrwExclFn g_orig_rel_srw_excl = nullptr;
PSRWLOCK g_gamestate_srw_ptr = nullptr;
std::atomic<bool> g_iat_rel_srw_hooked{false};
std::atomic<uint64_t> g_main_lock_paces{0};
uintptr_t* g_post_msg_slot_ptr = nullptr;
GenericVcallFn g_orig_post_msg = nullptr;
std::atomic<bool> g_post_msg_hooked{false};
std::atomic<bool> g_bursted_cmd_in_flight{false};
std::atomic<bool> g_speed5_burst_active{false};
thread_local bool t_in_tick_cmd = false;
thread_local uint64_t t_prev_end_qpc = 0;
thread_local uint64_t t_prev_end_cyc = 0;
thread_local int32_t t_prev_hour = -1;
thread_local uint64_t t_gslock_enter_qpc = 0;
thread_local uint64_t t_gslock_enter_cyc = 0;
thread_local uint32_t t_gslock_caller0 = 0;
thread_local uint32_t t_gslock_caller1 = 0;
thread_local uint64_t t_main_hold_accum_qpc = 0;

LockCallerEntry g_lock_callers[kMaxLockCallers]{};
size_t g_lock_caller_count = 0;
SRWLOCK g_lock_callers_srw = SRWLOCK_INIT;

// Phase-7/10 Opt-in Lock-Free 19-Thread RIP Hotspot Sampler state
bool g_cpu_sample_enabled = false;
std::atomic<uint32_t> g_cpu_sample_mode{0};
std::atomic<bool> g_in_tick_cmd_active{false};
std::atomic<bool> g_in_autosave_active{false};
std::atomic<bool> g_sampler_started{false};
std::atomic<bool> g_sampler_stop{false};
HANDLE g_sampler_thread = nullptr;
HotFuncBucket g_hot_buckets[kHotFuncBuckets];
std::atomic<uint64_t> g_sample_rounds{0};
std::atomic<uint64_t> g_sample_sim_active{0};
std::atomic<uint64_t> g_sample_worker_active{0};
std::atomic<uint64_t> g_sample_other_active{0};
std::atomic<uint64_t> g_sample_worker_threads_tracked{0};

uint32_t g_burst_count = 0;
uint64_t g_burst_start_qpc = 0;
std::atomic<uint64_t> g_ticks_total{0};
std::atomic<uint64_t> g_ticks_from_main{0};
std::atomic<uint64_t> g_ticks_from_burst{0};
std::atomic<uint64_t> g_burst_aborted_on_entry{0};
std::atomic<uint64_t> g_5b03_suppressed{0};
std::atomic<uint64_t> g_5b03_forwarded{0};
std::atomic<uint64_t> g_stops_guard{0};
std::atomic<uint64_t> g_stops_autosave{0};
std::atomic<uint64_t> g_stops_intraday_18{0};
std::atomic<uint64_t> g_stops_max_ticks{0};
std::atomic<uint64_t> g_stops_budget{0};
int32_t g_run_until_hours = 0;
std::atomic<bool> g_near_run_until{false};
std::atomic<uint64_t> g_stops_run_until{0};
std::atomic<int> g_last_guard_reason{0};
std::atomic<int> g_first_speed_seen{-1};
std::atomic<int> g_first_hour_seen{-1};
std::atomic<int> g_last_hour_seen{-1};
std::atomic<int> g_diag_blk_24{-1};
std::atomic<int> g_diag_blk_0c{-1};
std::atomic<int> g_diag_blk_6c{-1};
std::atomic<int> g_diag_blk_byte{-1};
std::atomic<uint64_t> g_tick_first_qpc{0};
std::atomic<uint64_t> g_tick_last_qpc{0};
std::atomic<uint64_t> g_tick_exec_qpc_sum{0};
std::atomic<uint64_t> g_tick_exec_cycles_sum{0};
std::atomic<uint64_t> g_tick_midnight_qpc{0};
std::atomic<uint64_t> g_tick_non_midnight_qpc{0};
std::atomic<uint32_t> g_tick_cmd_tid{0};
std::atomic<uint32_t> g_event_cmd_tid{0};
std::atomic<uint32_t> g_post_msg_tid{0};
std::atomic<uint64_t> g_event_calls{0};
std::atomic<uint64_t> g_event_qpc_sum{0};
std::atomic<uint64_t> g_event_cycles_sum{0};
std::atomic<uint64_t> g_gap_midnight_cnt{0};
std::atomic<uint64_t> g_gap_midnight_qpc{0};
std::atomic<uint64_t> g_gap_midnight_cyc{0};
std::atomic<uint64_t> g_gap_non_midnight_cnt{0};
std::atomic<uint64_t> g_gap_non_midnight_qpc{0};
std::atomic<uint64_t> g_gap_non_midnight_cyc{0};
std::atomic<uint32_t> g_main_sync_tid{0};
std::atomic<uint64_t> g_main_sync_calls{0};
std::atomic<uint64_t> g_main_sync_qpc_sum{0};
std::atomic<uint64_t> g_main_sync_cycles_sum{0};
std::atomic<uint64_t> g_main_sync_sim_calls{0};
std::atomic<uint64_t> g_main_sync_sim_qpc_sum{0};
std::atomic<uint64_t> g_main_sync_sim_cycles_sum{0};
std::atomic<uint64_t> g_main_sync_sleeps{0};
std::atomic<uint32_t> g_autosave_tid{0};
std::atomic<uint64_t> g_autosave_calls{0};
std::atomic<uint64_t> g_autosave_qpc_sum{0};
std::atomic<uint64_t> g_autosave_cycles_sum{0};
std::atomic<uint64_t> g_gslock_sim_calls{0};
std::atomic<uint64_t> g_gslock_sim_hold_qpc{0};
std::atomic<uint64_t> g_gslock_sim_hold_cyc{0};
std::atomic<uint32_t> g_gslock_other_tid{0};
std::atomic<uint64_t> g_gslock_other_calls{0};
std::atomic<uint64_t> g_gslock_other_hold_qpc{0};
std::atomic<uint64_t> g_gslock_other_hold_cyc{0};

struct DiscoveredRow {
    std::string name;
    uint32_t vtable_rva = 0;
    uint32_t slot_rvas[kInspectVtableSlots]{};
};
std::vector<DiscoveredRow> g_discovered;

template <size_t I>
uintptr_t ProfileThunk(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    auto& s = g_slots[I];
    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = s.orig(a0, a1, a2, a3);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
    const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;

    s.calls.fetch_add(1, std::memory_order_relaxed);
    s.qpc_sum.fetch_add(dq, std::memory_order_relaxed);
    s.cycles_sum.fetch_add(dc, std::memory_order_relaxed);

    if (s.first_qpc.load(std::memory_order_relaxed) == 0) {
        uint64_t expected_zero = 0;
        s.first_qpc.compare_exchange_strong(expected_zero, t0_u, std::memory_order_relaxed);
    }

    uint64_t prev_max = s.qpc_max.load(std::memory_order_relaxed);
    while (dq > prev_max && !s.qpc_max.compare_exchange_weak(prev_max, dq, std::memory_order_relaxed)) {
    }

    uint64_t prev_last = s.last_qpc.load(std::memory_order_relaxed);
    while (t1_u > prev_last && !s.last_qpc.compare_exchange_weak(prev_last, t1_u, std::memory_order_relaxed)) {
    }

    return ret;
}

template <size_t... Is>
constexpr auto MakeThunkTableImpl(std::index_sequence<Is...>) {
    return std::array<GenericVcallFn, sizeof...(Is)>{ &ProfileThunk<Is>... };
}

constexpr auto kThunkTable = MakeThunkTableImpl(std::make_index_sequence<kMaxProfileSlots>{});

std::wstring ToLower(std::wstring s) {
    for (auto& ch : s) ch = static_cast<wchar_t>(std::towlower(ch));
    return s;
}

bool GetEnvW(const wchar_t* name, std::wstring& out) {
    DWORD need = GetEnvironmentVariableW(name, nullptr, 0);
    if (need == 0) return false;
    std::wstring buf(need, L'\0');
    DWORD got = GetEnvironmentVariableW(name, buf.data(), need);
    if (got == 0 || got >= need) return false;
    buf.resize(got);
    out = std::move(buf);
    return true;
}

bool GetCanonicalAllowedLogDir(std::wstring& out_dir) {
    std::wstring raw;
    if (!GetEnvW(L"V3OPT_PROTO_LOG_DIR", raw) || raw.empty()) return false;
    DWORD need = GetFullPathNameW(raw.c_str(), 0, nullptr, nullptr);
    if (need == 0) return false;
    std::wstring full(need, L'\0');
    DWORD got = GetFullPathNameW(raw.c_str(), need, full.data(), nullptr);
    if (got == 0 || got >= need) return false;
    full.resize(got);
    const std::wstring full_l = ToLower(full);
    // Safety constraint: never write logs inside the host game installation directory or Windows directory.
    wchar_t host_exe[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, host_exe, MAX_PATH) > 0) {
        std::wstring host_dir(host_exe);
        const size_t sep = host_dir.find_last_of(L"\\/");
        if (sep != std::wstring::npos) {
            host_dir = ToLower(host_dir.substr(0, sep + 1));
            if (full_l.rfind(host_dir, 0) == 0) {
                return false;
            }
        }
    }
    wchar_t win_dir[MAX_PATH]{};
    if (GetWindowsDirectoryW(win_dir, MAX_PATH) > 0) {
        std::wstring win_l = ToLower(win_dir);
        if (!win_l.empty() && win_l.back() != L'\\') win_l.push_back(L'\\');
        if (full_l.rfind(win_l, 0) == 0) {
            return false;
        }
    }
    CreateDirectoryW(full.c_str(), nullptr);
    out_dir = std::move(full);
    return true;
}

bool WriteTextFileWin32(const std::wstring& path, const std::string& content) {
    HANDLE hf = CreateFileW(
        path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    const char* ptr = content.data();
    size_t rem = content.size();
    bool ok = true;
    while (rem > 0) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(rem, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(hf, ptr, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        ptr += written;
        rem -= written;
    }
    CloseHandle(hf);
    return ok;
}

bool ReadHostPeInfo(HMODULE mod, uint64_t& base_out, uint32_t& size_out, uint32_t& ts_out) {
    if (!mod) return false;
    const auto* base = reinterpret_cast<const uint8_t*>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    base_out = reinterpret_cast<uint64_t>(base);
    size_out = nt->OptionalHeader.SizeOfImage;
    ts_out = nt->FileHeader.TimeDateStamp;

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    g_exec_range_count = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections && g_exec_range_count < kMaxExecRanges; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            const uint32_t span = std::max<uint32_t>(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
            if (span > 0) {
                g_exec_ranges[g_exec_range_count++] = ExecRange{
                    base_out + static_cast<uint64_t>(sec[i].VirtualAddress),
                    base_out + static_cast<uint64_t>(sec[i].VirtualAddress) + static_cast<uint64_t>(span)
                };
            }
        }
    }
    return true;
}

bool IsInExecutableSection(uintptr_t va) {
    const uint64_t addr = static_cast<uint64_t>(va);
    for (size_t i = 0; i < g_exec_range_count; ++i) {
        if (addr >= g_exec_ranges[i].start && addr < g_exec_ranges[i].end) {
            return true;
        }
    }
    return false;
}

bool IsReadableMemory(const void* ptr, size_t len) {
    if (!ptr) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    const DWORD p = mbi.Protect & 0xFF;
    if (p == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD)) return false;
    const auto start = reinterpret_cast<uintptr_t>(ptr);
    const auto region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return start + len <= region_end;
}

int32_t ParseRunUntilHoursFromCmdLine() {
    const wchar_t* cmd = GetCommandLineW();
    if (!cmd) return 0;
    const std::wstring low = ToLower(cmd);
    size_t pos = 0;
    while ((pos = low.find(L"run_until", pos)) != std::wstring::npos) {
        if (pos > 0 && low[pos - 1] == L'-') {
            size_t i = pos + 9;
            while (i < low.size() && (low[i] == L'=' || low[i] == L' ' || low[i] == L'\t' || low[i] == L'"')) {
                ++i;
            }
            const wchar_t* p = low.c_str() + i;
            wchar_t* e1 = nullptr;
            const unsigned long y = std::wcstoul(p, &e1, 10);
            if (e1 != p && *e1 == L'.') {
                wchar_t* e2 = nullptr;
                const unsigned long m = std::wcstoul(e1 + 1, &e2, 10);
                if (e2 != (e1 + 1) && *e2 == L'.') {
                    wchar_t* e3 = nullptr;
                    const unsigned long d = std::wcstoul(e2 + 1, &e3, 10);
                    if (e3 != (e2 + 1) && y >= 1ul && y <= 9999ul && m >= 1ul && m <= 12ul && d >= 1ul && d <= 31ul) {
                        static constexpr int32_t kMonthStartDay[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
                        return ((static_cast<int32_t>(y) + 5000) * 365 + kMonthStartDay[m - 1] + (static_cast<int32_t>(d) - 1)) * 24;
                    }
                }
            }
        }
        pos += 9;
    }
    return 0;
}

bool CanContinueSpeed5Burst(void*& out_gs, int32_t& out_hour, int32_t& out_raw_tick, int& out_reason) {
    out_gs = nullptr;
    out_hour = -1;
    out_raw_tick = 0;
    out_reason = 0;

    const auto* p_pause_cnt = reinterpret_cast<const int32_t*>(g_host_base + kRvaPauseCounter);
    const auto* p_step_lim = reinterpret_cast<const int32_t*>(g_host_base + kRvaStepLimit);
    if (!IsReadableMemory(p_pause_cnt, sizeof(int32_t)) || *p_pause_cnt > -1) {
        out_reason = 1;
        return false;
    }
    if (!IsReadableMemory(p_step_lim, sizeof(int32_t)) || *p_step_lim >= 0) {
        out_reason = 2;
        return false;
    }

    const auto* p_mp_state = reinterpret_cast<const uint8_t*>(g_host_base + kRvaMpStateByte);
    const auto* p_ingame = reinterpret_cast<const uint8_t*>(g_host_base + kRvaIsIngameByte);
    if (!IsReadableMemory(p_mp_state, 1) || (*p_mp_state & 0xFDu) != 0u) {
        out_reason = 3;
        return false;
    }
    if (!IsReadableMemory(p_ingame, 1) || *p_ingame == 0u) {
        out_reason = 4;
        return false;
    }

    const auto* pp_blocker = reinterpret_cast<void* const*>(g_host_base + kRvaBlockerGlobalPtr);
    if (IsReadableMemory(pp_blocker, sizeof(void*)) && *pp_blocker != nullptr) {
        const auto* blk = reinterpret_cast<const uint8_t*>(*pp_blocker);
        if (IsReadableMemory(blk, 0x70)) {
            int e1 = -1, e2 = -1, e3 = -1;
            g_diag_blk_24.compare_exchange_strong(e1, *reinterpret_cast<const int32_t*>(blk + 0x24), std::memory_order_relaxed);
            g_diag_blk_0c.compare_exchange_strong(e2, *reinterpret_cast<const int32_t*>(blk + 0x0C), std::memory_order_relaxed);
            g_diag_blk_6c.compare_exchange_strong(e3, *reinterpret_cast<const int32_t*>(blk + 0x6C), std::memory_order_relaxed);
        }
    }
    const auto* p_blk_byte = reinterpret_cast<const uint8_t*>(g_host_base + kRvaBlockerByte);
    if (IsReadableMemory(p_blk_byte, 1)) {
        int e4 = -1;
        g_diag_blk_byte.compare_exchange_strong(e4, static_cast<int>(*p_blk_byte), std::memory_order_relaxed);
    }

    const auto* pp_msg = reinterpret_cast<void* const*>(g_host_base + kRvaMsgDispGlobalPtr);
    if (!IsReadableMemory(pp_msg, sizeof(void*)) || *pp_msg == nullptr) {
        out_reason = 6;
        return false;
    }
    const auto* msg_bytes = reinterpret_cast<const uint8_t*>(*pp_msg);
    if (!IsReadableMemory(msg_bytes + 0x20, 1) || msg_bytes[0x20] != 0u) {
        out_reason = 7; // Paused
        return false;
    }

    const auto* pp_app = reinterpret_cast<void* const*>(g_host_base + kRvaAppGlobalPtr);
    if (!IsReadableMemory(pp_app, sizeof(void*)) || *pp_app == nullptr) {
        out_reason = 8;
        return false;
    }
    const auto* app_bytes = reinterpret_cast<const uint8_t*>(*pp_app);
    if (!IsReadableMemory(app_bytes + 0x574, sizeof(int32_t)) ||
        *reinterpret_cast<const int32_t*>(app_bytes + 0x574) > 1) {
        out_reason = 9; // Multiplayer
        return false;
    }

    auto get_gs = reinterpret_cast<GetGameStateFn>(g_host_base + kRvaGetGameState);
    void* gs = get_gs();
    if (!gs || !IsReadableMemory(gs, 0x78)) {
        out_reason = 10;
        return false;
    }
    const int32_t speed = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(gs) + 0x70);
    int expected_neg = -1;
    g_first_speed_seen.compare_exchange_strong(expected_neg, speed, std::memory_order_relaxed);
    if (speed != 4) {
        out_reason = 11; // Not Speed 5
        return false;
    }

    const int32_t raw_tick = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(gs) + 0x08);
    out_raw_tick = raw_tick;
    if (g_run_until_hours > 0 && raw_tick >= g_run_until_hours - 6) {
        g_near_run_until.store(true, std::memory_order_relaxed);
    }
    const int32_t rel = static_cast<int32_t>(static_cast<uint32_t>(raw_tick) + 0xFD63AA40u);
    int32_t hour = rel % 24;
    if (hour < 0) hour += 24;

    int exp_h = -1;
    g_first_hour_seen.compare_exchange_strong(exp_h, hour, std::memory_order_relaxed);
    g_last_hour_seen.store(hour, std::memory_order_relaxed);

    out_gs = gs;
    out_hour = hour;
    return true;
}

bool EnqueueNextTickCommand() {
    TickCmdTemplate tmpl{};
    tmpl.primary_vtable = g_host_base + kRvaTickCmdPrimaryVtable;
    tmpl.secondary_vtable = g_host_base + kRvaTickCmdVtableSlot;
    tmpl.f20 = 0xFFFFFFFFu;

    auto factory = reinterpret_cast<TickCmdFactoryFn>(g_host_base + kRvaTickCmdFactory);
    auto post_cmd = reinterpret_cast<TickCmdPostFn>(g_host_base + kRvaTickCmdPost);

    void* created = nullptr;
    void** slot_out = factory(&tmpl, &created);
    if (!slot_out || !*slot_out) {
        return false;
    }
    void* cmd = *slot_out;
    *slot_out = nullptr;
    post_cmd(&cmd, 7u);
    if (cmd != nullptr) {
        auto* vt = *reinterpret_cast<uintptr_t**>(cmd);
        auto dtor = reinterpret_cast<TickCmdDtorFn>(vt[0]);
        dtor(cmd, 1u);
    }
    return true;
}

int32_t ReadCurrentHourSafe() {
    auto get_gs = reinterpret_cast<GetGameStateFn>(g_host_base + kRvaGetGameState);
    void* gs = get_gs();
    if (!gs || !IsReadableMemory(gs, 0x78)) {
        return -1;
    }
    const int32_t raw_tick = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(gs) + 0x08);
    if (g_run_until_hours > 0 && raw_tick >= g_run_until_hours - 6) {
        g_near_run_until.store(true, std::memory_order_relaxed);
    }
    const int32_t rel = static_cast<int32_t>(static_cast<uint32_t>(raw_tick) + 0xFD63AA40u);
    int32_t hour = rel % 24;
    if (hour < 0) hour += 24;
    return hour;
}

uintptr_t PostMessageHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    if (!t_in_tick_cmd || static_cast<uint32_t>(a1) != kMsgTickDone) {
        return g_orig_post_msg(a0, a1, a2, a3);
    }
    {
        uint32_t expected_tid = 0u;
        g_post_msg_tid.compare_exchange_strong(expected_tid, GetCurrentThreadId(), std::memory_order_relaxed);
    }

    void* gs = nullptr;
    int32_t hour = -1;
    int32_t raw_tick = 0;
    int guard_reason = 0;
    bool allow_burst = CanContinueSpeed5Burst(gs, hour, raw_tick, guard_reason);
    if (!allow_burst) {
        g_stops_guard.fetch_add(1, std::memory_order_relaxed);
        g_last_guard_reason.store(guard_reason, std::memory_order_relaxed);
    }

    if (allow_burst) {
        auto should_autosave = reinterpret_cast<ShouldAutosaveFn>(g_host_base + kRvaShouldAutosave);
        if (should_autosave(gs)) {
            allow_burst = false;
            g_stops_autosave.fetch_add(1, std::memory_order_relaxed);
        }
    }

    if (allow_burst && g_run_until_hours > 0 && raw_tick >= g_run_until_hours) {
        allow_burst = false;
        g_near_run_until.store(true, std::memory_order_relaxed);
        g_stops_run_until.fetch_add(1, std::memory_order_relaxed);
    }

    if (allow_burst && g_burst_intraday_only && hour == 18) {
        allow_burst = false;
        g_stops_intraday_18.fetch_add(1, std::memory_order_relaxed);
    }

    if (allow_burst && g_burst_count >= g_burst_max_ticks) {
        allow_burst = false;
        g_stops_max_ticks.fetch_add(1, std::memory_order_relaxed);
    }

    if (allow_burst && g_qpc_freq > 0) {
        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        const uint64_t now_u = static_cast<uint64_t>(now.QuadPart);
        const double elapsed_ms = (now_u > g_burst_start_qpc)
            ? (static_cast<double>(now_u - g_burst_start_qpc) * 1000.0 / static_cast<double>(g_qpc_freq))
            : 0.0;
        if (elapsed_ms >= g_burst_budget_ms) {
            allow_burst = false;
            g_stops_budget.fetch_add(1, std::memory_order_relaxed);
        }
    }

    if (allow_burst) {
        ++g_burst_count;
        g_bursted_cmd_in_flight.store(true, std::memory_order_release);
        if (EnqueueNextTickCommand()) {
            g_speed5_burst_active.store(true, std::memory_order_relaxed);
            g_5b03_suppressed.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
        g_bursted_cmd_in_flight.store(false, std::memory_order_release);
        --g_burst_count;
    }

    g_speed5_burst_active.store(false, std::memory_order_relaxed);
    g_burst_count = 0;
    g_5b03_forwarded.fetch_add(1, std::memory_order_relaxed);
    return g_orig_post_msg(a0, a1, a2, a3);
}

void EnsurePostMessageHookInstalled() {
    if (g_post_msg_hooked.load(std::memory_order_acquire)) return;
    const auto* pp_msg = reinterpret_cast<void* const*>(g_host_base + kRvaMsgDispGlobalPtr);
    if (!IsReadableMemory(pp_msg, sizeof(void*)) || *pp_msg == nullptr) return;
    auto** obj = reinterpret_cast<uintptr_t**>(*pp_msg);
    if (!IsReadableMemory(obj, sizeof(uintptr_t*))) return;
    uintptr_t* vt = *obj;
    uintptr_t* slot19 = vt + 19; // +0x98
    if (!IsReadableMemory(slot19, sizeof(uintptr_t))) return;
    const uintptr_t orig_va = *slot19;
    if (!IsInExecutableSection(orig_va)) return;

    DWORD old_prot = 0;
    if (VirtualProtect(slot19, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
        g_orig_post_msg = reinterpret_cast<GenericVcallFn>(orig_va);
        g_post_msg_slot_ptr = slot19;
        *slot19 = reinterpret_cast<uintptr_t>(&PostMessageHook);
        DWORD tmp = 0;
        VirtualProtect(slot19, sizeof(uintptr_t), old_prot, &tmp);
        g_post_msg_hooked.store(true, std::memory_order_release);
    }
}

uintptr_t EventCommandExecuteHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    {
        uint32_t expected_tid = 0u;
        g_event_cmd_tid.compare_exchange_strong(expected_tid, GetCurrentThreadId(), std::memory_order_relaxed);
    }

    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = g_orig_event_cmd_exec(a0, a1, a2, a3);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    if (t1_u > t0_u) {
        g_event_qpc_sum.fetch_add(t1_u - t0_u, std::memory_order_relaxed);
    }
    if (c1 >= c0) {
        g_event_cycles_sum.fetch_add(static_cast<uint64_t>(c1 - c0), std::memory_order_relaxed);
    }
    g_event_calls.fetch_add(1, std::memory_order_relaxed);
    return ret;
}

uintptr_t MainThreadLoopSyncHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    const uint32_t cur_tid = static_cast<uint32_t>(GetCurrentThreadId());
    {
        uint32_t expected_tid = 0u;
        g_main_sync_tid.compare_exchange_strong(expected_tid, cur_tid, std::memory_order_relaxed);
    }

    const bool in_sim = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0);
    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = g_orig_main_sync(a0, a1, a2, a3);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
    const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;

    g_main_sync_calls.fetch_add(1, std::memory_order_relaxed);
    g_main_sync_qpc_sum.fetch_add(dq, std::memory_order_relaxed);
    g_main_sync_cycles_sum.fetch_add(dc, std::memory_order_relaxed);
    if (in_sim) {
        g_main_sync_sim_calls.fetch_add(1, std::memory_order_relaxed);
        g_main_sync_sim_qpc_sum.fetch_add(dq, std::memory_order_relaxed);
        g_main_sync_sim_cycles_sum.fetch_add(dc, std::memory_order_relaxed);
    }

    if (g_main_sync_sleep_ms > 0u && g_speed5_burst_active.load(std::memory_order_relaxed)) {
        const uint32_t sim_tid = g_tick_cmd_tid.load(std::memory_order_relaxed);
        if (sim_tid != 0u && cur_tid != sim_tid) {
            Sleep(g_main_sync_sleep_ms);
            g_main_sync_sleeps.fetch_add(1, std::memory_order_relaxed);
        }
    }
    return ret;
}

uintptr_t AutosaveCmdExecuteHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    {
        uint32_t expected_tid = 0u;
        g_autosave_tid.compare_exchange_strong(expected_tid, static_cast<uint32_t>(GetCurrentThreadId()), std::memory_order_relaxed);
    }

    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    g_in_autosave_active.store(true, std::memory_order_relaxed);
    const uintptr_t ret = g_orig_autosave_cmd_exec(a0, a1, a2, a3);
    g_in_autosave_active.store(false, std::memory_order_relaxed);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    if (t1_u > t0_u) {
        g_autosave_qpc_sum.fetch_add(t1_u - t0_u, std::memory_order_relaxed);
    }
    if (c1 >= c0) {
        g_autosave_cycles_sum.fetch_add(static_cast<uint64_t>(c1 - c0), std::memory_order_relaxed);
    }
    g_autosave_calls.fetch_add(1, std::memory_order_relaxed);
    return ret;
}

void WINAPI ReleaseSRWLockExclusiveHook(PSRWLOCK lock) {
    g_orig_rel_srw_excl(lock); // ALWAYS release SRWLock FIRST!
    if (lock != g_gamestate_srw_ptr) return;
    if (g_near_run_until.load(std::memory_order_relaxed)) return;
    const uint32_t pace_ms = g_main_lock_pace_ms.load(std::memory_order_relaxed);
    if (pace_ms == 0u) return;
    if (!g_speed5_burst_active.load(std::memory_order_relaxed)) return;
    const uint32_t sim_tid = g_tick_cmd_tid.load(std::memory_order_relaxed);
    if (sim_tid == 0u || static_cast<uint32_t>(GetCurrentThreadId()) == sim_tid) return;
    if (t_main_hold_accum_qpc >= g_pace_trigger_qpc) {
        t_main_hold_accum_qpc = 0;
        Sleep(pace_ms);
        g_main_lock_paces.fetch_add(1, std::memory_order_relaxed);
    }
}

bool IsUnpausedSpeed5Ingame() {
    if (g_tick_first_qpc.load(std::memory_order_relaxed) == 0u) return false;
    if (g_near_run_until.load(std::memory_order_relaxed)) return false;

    const auto* p_pause_cnt = reinterpret_cast<const int32_t*>(g_host_base + kRvaPauseCounter);
    if (!IsReadableMemory(p_pause_cnt, sizeof(int32_t)) || *p_pause_cnt > -1) return false;

    const auto* p_ingame = reinterpret_cast<const uint8_t*>(g_host_base + kRvaIsIngameByte);
    if (!IsReadableMemory(p_ingame, 1) || *p_ingame == 0u) return false;

    const auto* pp_msg = reinterpret_cast<void* const*>(g_host_base + kRvaMsgDispGlobalPtr);
    if (!IsReadableMemory(pp_msg, sizeof(void*)) || *pp_msg == nullptr) return false;
    const auto* msg_bytes = reinterpret_cast<const uint8_t*>(*pp_msg);
    if (!IsReadableMemory(msg_bytes + 0x20, 1) || msg_bytes[0x20] != 0u) return false;

    auto get_gs = reinterpret_cast<GetGameStateFn>(g_host_base + kRvaGetGameState);
    void* gs = get_gs();
    if (!gs || !IsReadableMemory(gs, 0x78)) return false;
    const int32_t speed = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(gs) + 0x70);
    return speed == 4;
}

uint8_t* AllocTrampolineBytes(size_t n) {
    const size_t aligned = (n + 15u) & ~static_cast<size_t>(15u);
    if (!g_trampoline_pool) {
        g_trampoline_pool = reinterpret_cast<uint8_t*>(
            VirtualAlloc(nullptr, kTrampolinePoolBytes, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!g_trampoline_pool) return nullptr;
    }
    if (g_trampoline_pool_used + aligned > kTrampolinePoolBytes) return nullptr;
    uint8_t* out = g_trampoline_pool + g_trampoline_pool_used;
    g_trampoline_pool_used += aligned;
    return out;
}

bool InstallInlinePatchRange(uint64_t rva, const uint8_t* expected, size_t len, void* target) {
    if (len < 14u || len > 24u || g_inline_patch_count >= kMaxInlinePatches) return false;
    auto* addr = reinterpret_cast<uint8_t*>(g_host_base + rva);
    if (!IsReadableMemory(addr, len) || std::memcmp(addr, expected, len) != 0) {
        return false;
    }
    DWORD old_prot = 0;
    if (!VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    auto& p = g_inline_patches[g_inline_patch_count++];
    p.addr = addr;
    p.len = len;
    std::memcpy(p.orig, addr, len);
    addr[0] = 0xFFu;
    addr[1] = 0x25u;
    addr[2] = 0x00u;
    addr[3] = 0x00u;
    addr[4] = 0x00u;
    addr[5] = 0x00u;
    const uint64_t tgt = reinterpret_cast<uint64_t>(target);
    std::memcpy(addr + 6, &tgt, sizeof(tgt));
    for (size_t i = 14u; i < len; ++i) {
        addr[i] = 0x90u;
    }
    FlushInstructionCache(GetCurrentProcess(), addr, len);
    DWORD tmp = 0;
    VirtualProtect(addr, len, old_prot, &tmp);
    p.active = true;
    return true;
}

bool InstallInlinePatchWithTrampoline(
    uint64_t rva, const uint8_t* expected, size_t prefix_len, void* target, void** out_trampoline) {
    if (prefix_len < 14u || prefix_len > 24u || g_inline_patch_count >= kMaxInlinePatches) return false;
    auto* addr = reinterpret_cast<uint8_t*>(g_host_base + rva);
    if (!IsReadableMemory(addr, prefix_len) || std::memcmp(addr, expected, prefix_len) != 0) {
        return false;
    }
    uint8_t* tramp = AllocTrampolineBytes(prefix_len + 14u);
    if (!tramp) return false;
    std::memcpy(tramp, addr, prefix_len);
    tramp[prefix_len + 0] = 0xFFu;
    tramp[prefix_len + 1] = 0x25u;
    tramp[prefix_len + 2] = 0x00u;
    tramp[prefix_len + 3] = 0x00u;
    tramp[prefix_len + 4] = 0x00u;
    tramp[prefix_len + 5] = 0x00u;
    const uint64_t cont = reinterpret_cast<uint64_t>(addr) + static_cast<uint64_t>(prefix_len);
    std::memcpy(tramp + prefix_len + 6, &cont, sizeof(cont));
    FlushInstructionCache(GetCurrentProcess(), tramp, prefix_len + 14u);
    if (out_trampoline) {
        *out_trampoline = tramp;
    }
    return InstallInlinePatchRange(rva, expected, prefix_len, target);
}

template <size_t I>
void* FastGetTxnScope() {
    auto* tls_arr = reinterpret_cast<uint8_t* const*>(__readgsqword(0x58));
    const uint8_t* tls = tls_arr[0];
    if ((*reinterpret_cast<const uint32_t*>(tls + 0x86B0ULL) & 1u) != 0u) {
        const int32_t idx = *reinterpret_cast<const int32_t*>(tls + 0x86F8ULL);
        if (static_cast<uint32_t>(idx) < 16u) {
            uint8_t* entry = g_txn_scope_slots[I].table_plus_18 + static_cast<size_t>(idx) * 16ULL;
            if (entry[8] != 0u) {
                return entry;
            }
        }
    }
    return g_txn_scope_slots[I].orig();
}

template <size_t... Is>
constexpr auto MakeTxnScopeThunkTableImpl(std::index_sequence<Is...>) {
    return std::array<GetTxnScopeFn, sizeof...(Is)>{ &FastGetTxnScope<Is>... };
}

constexpr auto kTxnScopeThunks = MakeTxnScopeThunkTableImpl(std::make_index_sequence<kMaxTxnScopeSlots>{});

bool FastIsValidCountryIndex(int32_t idx) {
    if (idx < 0) return false;
    auto* tls_arr = reinterpret_cast<uint8_t* const*>(__readgsqword(0x58));
    const uint8_t* tls = tls_arr[0];
    if ((*reinterpret_cast<const uint32_t*>(tls + 0x86B0ULL) & 1u) != 0u) {
        const int32_t sidx = *reinterpret_cast<const int32_t*>(tls + 0x86F8ULL);
        if (static_cast<uint32_t>(sidx) < 16u) {
            const uint8_t* entry = reinterpret_cast<const uint8_t*>(g_host_base + kRvaCountryDbTxnTablePlus18) +
                static_cast<size_t>(sidx) * 16ULL;
            if (entry[8] != 0u) {
                const uint8_t* db = *reinterpret_cast<const uint8_t* const*>(entry);
                if (db != nullptr && *reinterpret_cast<const int32_t*>(db + 0x0F08ULL) == 0) {
                    return idx < *reinterpret_cast<const int32_t*>(db + 0x8CULL);
                }
            }
        }
    }
    return g_orig_is_valid_country(idx);
}

ScopeObj* FastResolveEventTargetLink(
    const uint8_t* self, ScopeObj* out, const EventTargetCtx* ctx,
    const void* const* err_loc, int32_t mode, int32_t trim_tail) {
    const int32_t len = *reinterpret_cast<const int32_t*>(self + 0x0CULL);
    if (len == 0) {
        out->type = 0u;
        out->pad1 = 0u;
        out->pad2 = 0u;
        out->data = 0ULL;
        return out;
    }
    ScopeObj cur = *ctx->cur;
    const int32_t count = len - trim_tail;
    if (count <= 0) {
        *out = cur;
        return out;
    }

    const void* loc = *reinterpret_cast<const void* const*>(self + 0x70ULL);
    if (loc == nullptr) {
        loc = *err_loc;
    }
    EventTargetAdvanceCtx adv{};
    adv.cur = &cur;
    adv.f08 = ctx->f08;
    adv.f10 = ctx->f10;
    adv.f18 = ctx->f18;
    adv.err_loc = loc;
    adv.is_mode0 = (mode == 0) ? 1u : 0u;

    struct U128 {
        uint64_t lo;
        uint64_t hi;
    };
    using GetInMaskFn = const U128* (*)(const void*, U128*);
    using AdvanceFn = const ScopeObj* (*)(const void*, ScopeObj*, EventTargetAdvanceCtx*);
    using GetScopeRegFn = const uint8_t* const* (*)();
    using ValidateScopeFn = bool (*)(const ScopeObj*);

    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* entry = *reinterpret_cast<const uint8_t* const*>(self) + static_cast<size_t>(i) * 16ULL;
        adv.entry = entry;
        const void* link = *reinterpret_cast<const void* const*>(entry);
        const auto* vt = *reinterpret_cast<const uintptr_t* const*>(link);

        U128 tmp_mask{0ULL, 0ULL};
        const U128* allowed = reinterpret_cast<GetInMaskFn>(vt[6])(link, &tmp_mask);
        if ((allowed->lo | allowed->hi) != 0ULL && cur.type != 0u) {
            const uint32_t bit = static_cast<uint32_t>(cur.type - 1u);
            bool ok = false;
            if (bit < 64u) {
                ok = ((allowed->lo >> bit) & 1ULL) != 0ULL;
            } else if (bit < 128u) {
                ok = ((allowed->hi >> (bit - 64u)) & 1ULL) != 0ULL;
            }
            if (!ok) {
                return g_orig_resolve_event_target(self, out, ctx, err_loc, mode, trim_tail);
            }
        }

        ScopeObj next{};
        cur = *reinterpret_cast<AdvanceFn>(vt[5])(link, &next, &adv);
        if (cur.type == 0u) {
            if (mode == 0) {
                out->type = 0u;
                out->pad1 = 0u;
                out->pad2 = 0u;
                out->data = 0ULL;
                return out;
            }
            return g_orig_resolve_event_target(self, out, ctx, err_loc, mode, trim_tail);
        }
        if (mode == 2) {
            const uint8_t* reg_arr = *reinterpret_cast<GetScopeRegFn>(g_host_base + kRvaScopeTypeRegistryFn)();
            auto validator = *reinterpret_cast<const ValidateScopeFn*>(
                reg_arr + static_cast<size_t>(cur.type) * 0x50ULL + 0x10ULL);
            if (!validator(&cur)) {
                return g_orig_resolve_event_target(self, out, ctx, err_loc, mode, trim_tail);
            }
        }
    }

    *out = cur;
    return out;
}

void DeferredSwapStrDbArray(uint8_t* db, void* new_arr, int32_t new_cap, int32_t new_len) {
    void* old_arr = *reinterpret_cast<void**>(db + 0x30ULL);
    if (old_arr != nullptr) {
        AcquireSRWLockExclusive(&g_strdb_defer_srw);
        if (g_deferred_strdb_count < 128u) {
            g_deferred_strdb_bufs[g_deferred_strdb_count++] = old_arr;
        }
        ReleaseSRWLockExclusive(&g_strdb_defer_srw);
    }
    *reinterpret_cast<int32_t*>(db + 0x38ULL) = new_cap;
    reinterpret_cast<std::atomic<void*>*>(db + 0x30ULL)->store(new_arr, std::memory_order_release);
    reinterpret_cast<std::atomic<int32_t>*>(db + 0x3CULL)->store(new_len, std::memory_order_release);
    g_strdb_deferred_swaps.fetch_add(1, std::memory_order_relaxed);
}

const void* FastCStringDbLookup(const uint8_t* db, uint32_t id) {
    const uint32_t idx = id & 0xFFFFFFu;
    const int32_t len = reinterpret_cast<const std::atomic<int32_t>*>(db + 0x3CULL)->load(std::memory_order_acquire);
    if (static_cast<int32_t>(idx) < len) {
        const void* const* arr = reinterpret_cast<const std::atomic<const void* const*>*>(db + 0x30ULL)->load(
            std::memory_order_acquire);
        return arr[idx];
    }
    return g_orig_strdb_lookup(db, id);
}

size_t InstallAllObjRefGetLeafHooks() {
    static constexpr uint8_t kHead7[7] = {0x48, 0x83, 0xEC, 0x58, 0x48, 0x8B, 0x05};
    static constexpr uint8_t kMid7[7] = {0x8B, 0x11, 0x48, 0x85, 0xC0, 0x75, 0x67};
    static constexpr uint8_t kHotBody45[45] = {
        0x8B, 0xCA, 0x81, 0xE1, 0xFF, 0xFF, 0xFF, 0x00, 0x3B, 0x48, 0x2C, 0x73, 0x20,
        0x44, 0x8B, 0xC1, 0x49, 0xC1, 0xE0, 0x04, 0x4C, 0x03, 0x40, 0x20, 0x49, 0x8B,
        0x40, 0x08, 0x48, 0x85, 0xC0, 0x74, 0x0C, 0x81, 0xE2, 0x00, 0x00, 0x00, 0xFF,
        0x41, 0x39, 0x50, 0x04, 0x74, 0x07
    };
    static constexpr uint8_t kNullHead3[3] = {0x48, 0x8B, 0x05};
    static constexpr uint8_t kTail5[5] = {0x48, 0x83, 0xC4, 0x58, 0xC3};

    size_t installed = 0;
    for (size_t r = 0; r < g_exec_range_count && g_leaf_patch_count < kMaxLeafPatches; ++r) {
        const uint64_t start = g_exec_ranges[r].start;
        const uint64_t end = g_exec_ranges[r].end;
        if (end <= start + 0xB2ULL) continue;
        const uint64_t scan_end = end - 0xB2ULL;
        for (uint64_t va = (start + 15ULL) & ~15ULL; va <= scan_end && g_leaf_patch_count < kMaxLeafPatches; va += 16ULL) {
            auto* p = reinterpret_cast<uint8_t*>(va);
            if (p[0] != 0x48u || p[1] != 0x83u || p[2] != 0xECu || p[3] != 0x58u) continue;
            if (std::memcmp(p, kHead7, sizeof(kHead7)) != 0) continue;
            if (std::memcmp(p + 0x0B, kMid7, sizeof(kMid7)) != 0) continue;
            if (std::memcmp(p + 0x79, kHotBody45, sizeof(kHotBody45)) != 0) continue;
            if (std::memcmp(p + 0xA6, kNullHead3, sizeof(kNullHead3)) != 0) continue;
            if (std::memcmp(p + 0xAD, kTail5, sizeof(kTail5)) != 0) continue;

            int32_t old_db_disp = 0;
            int32_t old_null_disp = 0;
            std::memcpy(&old_db_disp, p + 0x07, sizeof(old_db_disp));
            std::memcpy(&old_null_disp, p + 0xA9, sizeof(old_null_disp));
            const int64_t g_db_va = static_cast<int64_t>(va + 0x0BULL) + static_cast<int64_t>(old_db_disp);
            const int64_t g_null_va = static_cast<int64_t>(va + 0xADULL) + static_cast<int64_t>(old_null_disp);

            const int64_t new_db_diff = g_db_va - static_cast<int64_t>(va + 0x07ULL);
            const int64_t new_null_diff = g_null_va - static_cast<int64_t>(va + 0x3FULL);
            if (new_db_diff < INT32_MIN || new_db_diff > INT32_MAX ||
                new_null_diff < INT32_MIN || new_null_diff > INT32_MAX) {
                continue;
            }
            const int32_t new_db_disp = static_cast<int32_t>(new_db_diff);
            const int32_t new_null_disp = static_cast<int32_t>(new_null_diff);

            // Exact 64-byte zero-stack leaf replacement (1 L1 I-cache line, 0 taken jumps on hit):
            //   0x00: 48 8B 05 <new_db_disp>     mov rax, [g_db]
            //   0x07: 8B 11                      mov edx, [rcx]
            //   0x09: 48 85 C0                   test rax, rax
            //   0x0C: 74 2A                      jz 0x38
            //   0x0E: 89 D1                      mov ecx, edx
            //   0x10: 81 E1 FF FF FF 00          and ecx, 0x00FFFFFF
            //   0x16: 3B 48 2C                   cmp ecx, [rax+0x2C]
            //   0x19: 73 1D                      jae 0x38
            //   0x1B: 48 C1 E1 04                shl rcx, 4
            //   0x1F: 48 03 48 20                add rcx, [rax+0x20]
            //   0x23: 48 8B 41 08                mov rax, [rcx+8]
            //   0x27: 48 85 C0                   test rax, rax
            //   0x2A: 74 0C                      jz 0x38
            //   0x2C: 81 E2 00 00 00 FF          and edx, 0xFF000000
            //   0x32: 39 51 04                   cmp [rcx+4], edx
            //   0x35: 75 01                      jne 0x38
            //   0x37: C3                         ret
            //   0x38: 48 8B 05 <new_null_disp>   mov rax, [g_null]
            //   0x3F: C3                         ret
            uint8_t code[64] = {
                0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,
                0x8B, 0x11,
                0x48, 0x85, 0xC0,
                0x74, 0x2A,
                0x89, 0xD1,
                0x81, 0xE1, 0xFF, 0xFF, 0xFF, 0x00,
                0x3B, 0x48, 0x2C,
                0x73, 0x1D,
                0x48, 0xC1, 0xE1, 0x04,
                0x48, 0x03, 0x48, 0x20,
                0x48, 0x8B, 0x41, 0x08,
                0x48, 0x85, 0xC0,
                0x74, 0x0C,
                0x81, 0xE2, 0x00, 0x00, 0x00, 0xFF,
                0x39, 0x51, 0x04,
                0x75, 0x01,
                0xC3,
                0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,
                0xC3
            };
            std::memcpy(code + 0x03, &new_db_disp, sizeof(new_db_disp));
            std::memcpy(code + 0x3B, &new_null_disp, sizeof(new_null_disp));

            DWORD old_prot = 0;
            if (!VirtualProtect(p, sizeof(code), PAGE_EXECUTE_READWRITE, &old_prot)) {
                continue;
            }
            auto& lp = g_leaf_patches[g_leaf_patch_count++];
            lp.addr = p;
            lp.len = sizeof(code);
            std::memcpy(lp.orig, p, sizeof(code));
            std::memcpy(p, code, sizeof(code));
            FlushInstructionCache(GetCurrentProcess(), p, sizeof(code));
            DWORD tmp = 0;
            VirtualProtect(p, sizeof(code), old_prot, &tmp);
            lp.active = true;
            ++installed;
        }
    }
    g_objref_get_hooks_count = installed;
    return installed;
}

void FastAiBudgetLoop(uint8_t* ai, uint8_t* out_tasks, uint8_t* out_weights, int32_t tick_num) {
    uint8_t* entry = *reinterpret_cast<uint8_t**>(ai + 0xF0ULL);
    const int64_t count = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(ai + 0xFCULL));
    uint8_t* const end = entry + count * 24;
    if (entry == end) return;

    const auto get_interval_fn = reinterpret_cast<GetAiBudgetIntervalFn>(g_host_base + kRvaGetAiBudgetIntervalFn);
    const auto* jump_tbl = reinterpret_cast<const uint8_t*>(g_host_base + kRvaAiBudgetJumpIndexTable);
    const float grow_factor = *reinterpret_cast<const float*>(g_host_base + kRvaAiBudgetGrowFloat);
    const auto swap_buf_fn = reinterpret_cast<void (*)(void*, void*, int32_t)>(g_host_base + kRvaAiBudgetSwapBufFn);
    const auto push_weight_fn = reinterpret_cast<void (*)(void*, const uint32_t*)>(g_host_base + kRvaAiBudgetPushWeightFn);

    uint16_t valid_mask = 0u;
    const void* cached_obj[12]{};
    int32_t cached_val[12]{};
    uint64_t local_hits = 0u;
    uint64_t local_misses = 0u;
    uint32_t idx = 0u;

    for (; entry != end; entry += 24, ++idx) {
        int32_t interval = 0;
        const uint32_t tt = *reinterpret_cast<const uint32_t*>(entry + 0x0CULL);
        if (tt <= 0x3Au) {
            const uint8_t jcase = jump_tbl[tt];
            if (jcase < 12u) {
                const void* ai_obj = *reinterpret_cast<const void* const*>(entry + 0x10ULL);
                const uint16_t bit = static_cast<uint16_t>(1u << jcase);
                if ((valid_mask & bit) != 0u && cached_obj[jcase] == ai_obj) {
                    interval = cached_val[jcase];
                    ++local_hits;
                } else {
                    interval = get_interval_fn(entry);
                    valid_mask |= bit;
                    cached_obj[jcase] = ai_obj;
                    cached_val[jcase] = interval;
                    ++local_misses;
                }
            } else {
                interval = get_interval_fn(entry);
            }
        } else {
            interval = get_interval_fn(entry);
        }

        const uint32_t base_id = *reinterpret_cast<const uint32_t*>(ai + 0x50ULL);
        const int32_t num = static_cast<int32_t>(base_id + idx + static_cast<uint32_t>(tick_num));
        if ((num % interval) == 0) {
            const int32_t len = *reinterpret_cast<const int32_t*>(out_tasks + 0x0CULL);
            const int32_t cap = *reinterpret_cast<const int32_t*>(out_tasks + 0x08ULL);
            if (len != cap) {
                uint8_t** buf = *reinterpret_cast<uint8_t***>(out_tasks);
                buf[len] = entry;
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = len + 1;
            } else {
                const int32_t min_cap = len + 1;
                const int32_t grown_cap = static_cast<int32_t>(static_cast<float>(cap) * grow_factor);
                const int32_t new_cap = (min_cap < grown_cap) ? grown_cap : min_cap;
                void* alloc = *reinterpret_cast<void**>(out_tasks + 0x10ULL);
                const auto* alloc_vt = *reinterpret_cast<const uintptr_t* const*>(alloc);
                using AllocFn = void* (*)(void*, size_t, uint32_t);
                auto* new_buf = reinterpret_cast<uint8_t**>(
                    reinterpret_cast<AllocFn>(alloc_vt[1])(alloc, static_cast<size_t>(static_cast<uint32_t>(new_cap)) * 8u, 8u));
                new_buf[len] = entry;
                uint8_t** old_buf = *reinterpret_cast<uint8_t***>(out_tasks);
                if (len > 0) {
                    std::memcpy(new_buf, old_buf, static_cast<size_t>(len) * 8u);
                }
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = 0;
                swap_buf_fn(out_tasks, new_buf, new_cap);
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = len + 1;
            }
            const uint32_t w = *reinterpret_cast<const uint32_t*>(entry + 0x08ULL);
            push_weight_fn(out_weights, &w);
        }
    }

    if (local_hits != 0u) {
        g_ai_budget_cache_hits.fetch_add(local_hits, std::memory_order_relaxed);
    }
    if (local_misses != 0u) {
        g_ai_budget_cache_misses.fetch_add(local_misses, std::memory_order_relaxed);
    }
}

inline ModScaleTlsStats* GetModScaleTls() noexcept {
    int32_t s = t_mod_scale_tls_slot;
    if (s < 0) {
        const uint32_t idx = g_mod_scale_tls_count.fetch_add(1, std::memory_order_relaxed);
        s = (idx < kMaxModScaleThreads)
            ? static_cast<int32_t>(idx)
            : static_cast<int32_t>(kMaxModScaleThreads - 1u);
        t_mod_scale_tls_slot = s;
    }
    return &g_mod_scale_tls[static_cast<size_t>(s)];
}

inline V17TlsCounters* GetV17Tls() noexcept {
    int32_t s = t_v17_tls_slot;
    if (s < 0) {
        const uint32_t idx = g_v17_tls_count.fetch_add(1, std::memory_order_relaxed);
        if (idx < kMaxV17TlsThreads) {
            s = static_cast<int32_t>(idx);
            t_v17_tls_slot = s;
        } else {
            s = static_cast<int32_t>(kMaxV17TlsThreads);
            t_v17_tls_slot = s;
            g_v17_tls_overflow_threads.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if (s < static_cast<int32_t>(kMaxV17TlsThreads)) {
        return &g_v17_tls[static_cast<size_t>(s)];
    }
    static thread_local V17TlsCounters t_v17_tls_overflow{};
    return &t_v17_tls_overflow;
}

__forceinline bool ModScaleDivideCorrected(uint64_t hi, uint64_t lo, bool neg, int64_t& out) noexcept {
    constexpr uint64_t d = 100000ULL;
    constexpr uint64_t c = 184467440737095ULL;
    constexpr uint64_t r = 51616ULL;
    static_assert(c * d + (r - 1ULL) == ~0ULL && r < d, "Reciprocal constants must match 100000");
    if (hi >= d / 2ULL) {
        if (hi != d / 2ULL || lo >= d || !neg) return false;
        out = (std::numeric_limits<int64_t>::min)();
        return true;
    }
    const uint64_t q0 = hi * c + __umulh(lo, c);
    const uint32_t residual = static_cast<uint32_t>(lo - q0 * d);
    const int64_t value = static_cast<int64_t>(q0 + static_cast<uint64_t>(residual / 100000u));
    out = neg ? -value : value;
    return true;
}

__forceinline bool ModScaleSignedProduct(int64_t a, int64_t scale, int64_t& out, bool& used_wide_128) noexcept {
    int64_t high = 0;
    const int64_t low = _mul128(a, scale, &high);
    if (high == (low < 0 ? -1LL : 0LL)) {
        out = low / 100000LL;
        used_wide_128 = false;
        return true;
    }
    used_wide_128 = true;
    const bool neg = high < 0;
    uint64_t upper = static_cast<uint64_t>(high);
    uint64_t lower = static_cast<uint64_t>(low);
    if (neg) {
        lower = 0ULL - lower;
        upper = ~upper + static_cast<uint64_t>(lower == 0ULL);
    }
    return ModScaleDivideCorrected(upper, lower, neg, out);
}

inline int64_t OriginalSlowFixedMulDiv(int64_t a, int64_t b) noexcept {
    const int64_t hi = (b < a) ? a : b;
    const int64_t lo = (b > a) ? a : b;
    const int64_t q = hi / 100000LL;
    const int64_t rem = hi - q * 100000LL;
    return q * lo + (rem * lo) / 100000LL;
}

__forceinline int32_t FastSafeMaxCount(int32_t mask, float lf) noexcept {
    if (mask <= 0 || lf <= 0.0f) return 0;
    const int32_t lim = static_cast<int32_t>(static_cast<float>(mask) * lf) - 1;
    return (lim > 0) ? lim : 0;
}

// Exact inline Robin Hood insertion with pre-write lookahead (zero rollback, respects max_dist & 0xFF sentinel).
// Returns: 0 = fallback needed, 1 = empty slot insert, 2 = 1-step steal, 3 = multi-slot chain insert.
__forceinline uint32_t TryInlineRobinHoodInsert(
    uint8_t* dst, uint8_t* entry, uint32_t h, uint8_t dist, uint16_t key, int64_t delta,
    uint8_t max_dist, int32_t& dst_count) noexcept {
    const uint8_t cur_d = entry[4];
    if (cur_d == 0u) {
        *reinterpret_cast<uint32_t*>(entry) = h;
        entry[4] = dist;
        *reinterpret_cast<uint16_t*>(entry + 8) = key;
        *reinterpret_cast<int64_t*>(entry + 0x10ULL) = delta;
        ++dst_count;
        *reinterpret_cast<int32_t*>(dst + 0x10ULL) = dst_count;
        return 1u;
    }
    if (cur_d == 0xFFu || max_dist >= 254u) {
        return 0u;
    }
    if (entry[0x1CULL] == 0u) {
        uint8_t* next_slot = entry + 24;
        *reinterpret_cast<uint32_t*>(next_slot) = *reinterpret_cast<const uint32_t*>(entry);
        next_slot[4] = static_cast<uint8_t>(cur_d + 1u);
        *reinterpret_cast<uint16_t*>(next_slot + 8) = *reinterpret_cast<const uint16_t*>(entry + 8);
        *reinterpret_cast<int64_t*>(next_slot + 0x10ULL) = *reinterpret_cast<const int64_t*>(entry + 0x10ULL);
        *reinterpret_cast<uint32_t*>(entry) = h;
        entry[4] = dist;
        *reinterpret_cast<uint16_t*>(entry + 8) = key;
        *reinterpret_cast<int64_t*>(entry + 0x10ULL) = delta;
        ++dst_count;
        *reinterpret_cast<int32_t*>(dst + 0x10ULL) = dst_count;
        return 2u;
    }

    // Multi-slot Robin Hood lookahead: verify an empty slot exists without exceeding max_dist or hitting 0xFF.
    uint8_t* scan = entry + 24;
    uint8_t sim_d = static_cast<uint8_t>(cur_d + 1u);
    while (scan[4] != 0u) {
        const uint8_t sd = scan[4];
        if (sd == 0xFFu || sim_d > max_dist) {
            return 0u;
        }
        if (sd < sim_d) {
            sim_d = static_cast<uint8_t>(sd + 1u);
        } else {
            ++sim_d;
        }
        scan += 24;
    }
    if (sim_d > max_dist) {
        return 0u;
    }

    // Commit exact Robin Hood carry-swap chain (guaranteed to terminate at scan with all dists <= max_dist).
    uint32_t c_h = *reinterpret_cast<const uint32_t*>(entry);
    uint8_t c_d = static_cast<uint8_t>(cur_d + 1u);
    uint16_t c_k = *reinterpret_cast<const uint16_t*>(entry + 8);
    int64_t c_v = *reinterpret_cast<const int64_t*>(entry + 0x10ULL);
    *reinterpret_cast<uint32_t*>(entry) = h;
    entry[4] = dist;
    *reinterpret_cast<uint16_t*>(entry + 8) = key;
    *reinterpret_cast<int64_t*>(entry + 0x10ULL) = delta;

    uint8_t* cur = entry + 24;
    for (;;) {
        const uint8_t sd = cur[4];
        if (sd == 0u) {
            *reinterpret_cast<uint32_t*>(cur) = c_h;
            cur[4] = c_d;
            *reinterpret_cast<uint16_t*>(cur + 8) = c_k;
            *reinterpret_cast<int64_t*>(cur + 0x10ULL) = c_v;
            break;
        }
        if (sd < c_d) {
            const uint32_t tmp_h = *reinterpret_cast<const uint32_t*>(cur);
            const uint16_t tmp_k = *reinterpret_cast<const uint16_t*>(cur + 8);
            const int64_t tmp_v = *reinterpret_cast<const int64_t*>(cur + 0x10ULL);
            *reinterpret_cast<uint32_t*>(cur) = c_h;
            cur[4] = c_d;
            *reinterpret_cast<uint16_t*>(cur + 8) = c_k;
            *reinterpret_cast<int64_t*>(cur + 0x10ULL) = c_v;
            c_h = tmp_h;
            c_d = static_cast<uint8_t>(sd + 1u);
            c_k = tmp_k;
            c_v = tmp_v;
        } else {
            ++c_d;
        }
        cur += 24;
    }
    ++dst_count;
    *reinterpret_cast<int32_t*>(dst + 0x10ULL) = dst_count;
    return 3u;
}

template <bool ProfileStats, bool FastEmptyCopy>
void FastModifierAddScaledImpl(uint8_t* dst, const uint8_t* src, const int64_t* scale_ptr) {
    ModScaleTlsStats* tls = nullptr;
    if constexpr (ProfileStats) {
        tls = GetModScaleTls();
        ++tls->calls;
    }

    const int32_t src_count = *reinterpret_cast<const int32_t*>(src + 0x10ULL);
    if (src_count <= 0) {
        if constexpr (ProfileStats) {
            ++tls->empty_src_calls;
            tls->cur_unit_run_calls = 0u;
        }
        return;
    }

    const int32_t init_dst_cap = *reinterpret_cast<const int32_t*>(dst + 0x14ULL) + 1;
    const float init_dst_lf = *reinterpret_cast<const float*>(dst + 0x1CULL);
    if constexpr (ProfileStats) {
        if (*reinterpret_cast<const int32_t*>(dst + 0x10ULL) == 0) {
            ++tls->dst_empty_calls;
        }
        if (init_dst_lf != 0.5f) {
            ++tls->dst_lf_non_half_calls;
        }
        if (init_dst_lf > 0.0f) {
            tls->dst_lf_x1000 = static_cast<uint64_t>(init_dst_lf * 1000.0f + 0.5f);
        }
    }

    const float c0 = *reinterpret_cast<const float*>(g_host_base + kRvaModReserveC0);
    const float c1 = *reinterpret_cast<const float*>(g_host_base + kRvaModReserveC1);
    bool skip_reserve = false;
    if constexpr (FastEmptyCopy) {
        if (init_dst_cap >= 8 && init_dst_lf >= 0.5f && c0 <= 1.0f && c1 <= 1.901f) {
            skip_reserve = (src_count <= static_cast<int32_t>(static_cast<float>(init_dst_cap - 1) / 1.9f));
        } else if (init_dst_cap >= 8 && init_dst_lf >= 0.5f && c0 <= 1.0f && c1 <= 2.0f) {
            skip_reserve = (src_count <= ((init_dst_cap - 1) >> 1));
        }
    } else {
        skip_reserve = (init_dst_cap >= 8 && init_dst_lf >= 0.5f && c0 <= 1.0f && c1 <= 2.0f &&
            src_count <= ((init_dst_cap - 1) >> 1));
    }
    if (skip_reserve) {
        if constexpr (ProfileStats) {
            ++tls->reserve_skipped;
        }
    } else {
        if constexpr (ProfileStats) {
            ++tls->reserve_called;
        }
        const auto reserve_fn = reinterpret_cast<ModReserveFn>(g_host_base + kRvaModifierReserveFn);
        reserve_fn(dst, static_cast<uint32_t>(src_count));
    }

    uint8_t* dst_table = *reinterpret_cast<uint8_t**>(dst + 0x08ULL);
    int32_t dst_mask32 = *reinterpret_cast<const int32_t*>(dst + 0x14ULL);
    int64_t dst_mask = static_cast<int64_t>(dst_mask32);
    uint8_t dst_max_dist = dst[0x18ULL];
    int32_t dst_count = *reinterpret_cast<const int32_t*>(dst + 0x10ULL);
    float dst_lf = *reinterpret_cast<const float*>(dst + 0x1CULL);
    const int64_t default_val = *reinterpret_cast<const int64_t*>(g_host_base + kRvaModifierDefaultVal);

    const uintptr_t sp_u = reinterpret_cast<uintptr_t>(scale_ptr);
    const uintptr_t dt_u = reinterpret_cast<uintptr_t>(dst_table);
    const size_t dt_bytes = static_cast<size_t>(dst_mask + static_cast<int64_t>(dst_max_dist) + 2) * 24u;
    const bool scale_in_dst = (sp_u >= dt_u && sp_u < dt_u + dt_bytes);

    int64_t scale_hoisted = 0;
    if (!scale_in_dst) {
        scale_hoisted = *scale_ptr;
        if (scale_hoisted == 0LL && default_val == 0LL) {
            if constexpr (ProfileStats) {
                ++tls->scale_zero_calls;
                tls->scale_zero_entries += static_cast<uint64_t>(src_count);
                tls->cur_unit_run_calls = 0u;
            }
            return;
        }
        if constexpr (ProfileStats) {
            if (scale_hoisted == 100000LL) {
                ++tls->unit_calls;
                ++tls->cur_unit_run_calls;
                if (tls->cur_unit_run_calls >= 2u) {
                    ++tls->consec_unit_calls;
                }
                if (tls->cur_unit_run_calls > tls->max_unit_run_calls) {
                    tls->max_unit_run_calls = tls->cur_unit_run_calls;
                }
            } else {
                tls->cur_unit_run_calls = 0u;
            }
        }
    } else if constexpr (ProfileStats) {
        ++tls->scale_aliased_calls;
        tls->cur_unit_run_calls = 0u;
    }

    const uint8_t* const src_table = *reinterpret_cast<const uint8_t* const*>(src + 0x08ULL);
    int32_t safe_max_count = FastSafeMaxCount(dst_mask32, dst_lf);

    if constexpr (FastEmptyCopy) {
        if (dst_count == 0 && src_count >= 6 && !scale_in_dst && scale_hoisted == 100000LL &&
            default_val == 0LL && dst_table != src_table) {
            const int32_t src_mask32 = *reinterpret_cast<const int32_t*>(src + 0x14ULL);
            const uint8_t src_max_dist = src[0x18ULL];
            if (dst_mask32 == src_mask32 && dst_max_dist == src_max_dist &&
                src_count <= safe_max_count) {
                bool src_has_zero = false;
                const size_t n_check = static_cast<size_t>(
                    static_cast<int64_t>(src_mask32) + static_cast<int64_t>(src_max_dist) + 1);
                for (size_t si = 0; si < n_check; ++si) {
                    const uint8_t* const sl = src_table + si * 24u;
                    if (sl[4] != 0u && *reinterpret_cast<const int64_t*>(sl + 16) == 0LL) {
                        src_has_zero = true;
                        break;
                    }
                }
                if (!src_has_zero) {
                    const size_t copy_bytes = static_cast<size_t>(
                        static_cast<int64_t>(src_mask32) + static_cast<int64_t>(src_max_dist) + 2) * 24u;
                    std::memcpy(dst_table, src_table, copy_bytes);
                    *reinterpret_cast<int32_t*>(dst + 0x10ULL) = src_count;
                    ++GetV17Tls()->mod_empty_memcpy_calls;
                    if constexpr (ProfileStats) {
                        tls->entries += static_cast<uint64_t>(src_count);
                        tls->scale_pos100k_entries += static_cast<uint64_t>(src_count);
                        if (tls->cur_unit_run_calls >= 2u) {
                            tls->consec_unit_entries += static_cast<uint64_t>(src_count);
                        }
                        tls->empty_slot_inserts += static_cast<uint64_t>(src_count);
                    }
                    return;
                }
                ++GetV17Tls()->mod_empty_memcpy_zero_fallbacks;
            }
        }
    }

    const uint8_t* rbx = src_table;
    while (rbx[4] == 0u) {
        rbx += 24;
    }
    const int64_t src_span = static_cast<int64_t>(
        *reinterpret_cast<const int32_t*>(src + 0x14ULL) +
        static_cast<int32_t>(src[0x18ULL]) + 1);
    const uint8_t* const src_end = src_table + src_span * 24;
    if (rbx == src_end) return;

    const auto find_or_insert_fn = reinterpret_cast<ModFindOrInsertFn>(g_host_base + kRvaModifierFindOrInsertFn);

    // Outer unit-scale specialized loop (96.45% of non-empty calls / 99.31% of all entries):
    // zero per-entry scale branches, multiplies, or divides!
    if (!scale_in_dst && scale_hoisted == 100000LL) {
        do {
            if constexpr (ProfileStats) {
                ++tls->entries;
                ++tls->scale_pos100k_entries;
                if (tls->cur_unit_run_calls >= 2u) {
                    ++tls->consec_unit_entries;
                }
            }
            const auto* key_ptr = reinterpret_cast<const uint16_t*>(rbx + 8);
            const uint16_t key = *key_ptr;
            const auto* src_val_ptr = reinterpret_cast<const int64_t*>(rbx + 16);
            const int64_t delta = *src_val_ptr;

            uint32_t h = (static_cast<uint32_t>(key & 0xFFu) ^ 0x811C9DC5u) * 0x01000193u;
            h = (h ^ static_cast<uint32_t>(key >> 8)) * 0x01000193u;

            uint8_t* entry = dst_table + (static_cast<int64_t>(static_cast<int32_t>(h)) & dst_mask) * 24;
            uint8_t dist = 1u;
            bool hit = false;
            while (entry[4] >= dist) {
                if (*reinterpret_cast<const uint16_t*>(entry + 8) == key) {
                    hit = true;
                    break;
                }
                entry += 24;
                ++dist;
            }

            bool need_zero_check = false;
            if (hit) {
                if constexpr (ProfileStats) {
                    ++tls->hits;
                }
                const int64_t new_val = *reinterpret_cast<const int64_t*>(entry + 0x10ULL) + delta;
                *reinterpret_cast<int64_t*>(entry + 0x10ULL) = new_val;
                need_zero_check = (new_val == 0LL);
            } else if (default_val == 0LL && dist <= dst_max_dist && dst_count < safe_max_count) {
                if (delta == 0LL) {
                    if constexpr (ProfileStats) {
                        ++tls->zero_delta_skips;
                    }
                } else {
                    const uint32_t ins = TryInlineRobinHoodInsert(
                        dst, entry, h, dist, key, delta, dst_max_dist, dst_count);
                    if (ins != 0u) {
                        if constexpr (ProfileStats) {
                            if (ins == 1u) ++tls->empty_slot_inserts;
                            else if (ins == 2u) ++tls->rh_steal1_inserts;
                            else ++tls->rh_chain_inserts;
                        }
                    } else {
                        goto unit_fallback_insert;
                    }
                }
            } else {
            unit_fallback_insert:
                if constexpr (ProfileStats) {
                    ++tls->fallback_inserts;
                }
                ModScalePair pair{scale_ptr, src_val_ptr};
                const ModScalePair* pair_ptr = &pair;
                ModFindOrInsertResult res{};
                find_or_insert_fn(dst, &res, h, key_ptr, 0u, &pair_ptr);
                entry = res.entry;
                dst_table = *reinterpret_cast<uint8_t**>(dst + 0x08ULL);
                dst_mask32 = *reinterpret_cast<const int32_t*>(dst + 0x14ULL);
                dst_mask = static_cast<int64_t>(dst_mask32);
                dst_max_dist = dst[0x18ULL];
                dst_count = *reinterpret_cast<const int32_t*>(dst + 0x10ULL);
                dst_lf = *reinterpret_cast<const float*>(dst + 0x1CULL);
                safe_max_count = FastSafeMaxCount(dst_mask32, dst_lf);
                if (res.inserted == 0u) {
                    *reinterpret_cast<int64_t*>(entry + 0x10ULL) += delta;
                }
                need_zero_check = (*reinterpret_cast<const int64_t*>(entry + 0x10ULL) == 0LL);
            }

            if (need_zero_check) {
                if constexpr (ProfileStats) {
                    ++tls->zero_erases;
                }
                uint8_t* cur = entry;
                uint8_t* next = entry + 24;
                while (next[4] > 1u) {
                    *reinterpret_cast<uint32_t*>(cur) = *reinterpret_cast<const uint32_t*>(next);
                    cur[4] = static_cast<uint8_t>(next[4] - 1u);
                    *reinterpret_cast<uint16_t*>(cur + 8) = *reinterpret_cast<const uint16_t*>(next + 8);
                    *reinterpret_cast<int64_t*>(cur + 0x10ULL) = *reinterpret_cast<const int64_t*>(next + 0x10ULL);
                    cur += 24;
                    next += 24;
                }
                cur[4] = 0u;
                --dst_count;
                *reinterpret_cast<int32_t*>(dst + 0x10ULL) = dst_count;
            }

            do {
                rbx += 24;
            } while (rbx[4] == 0u);
        } while (rbx != src_end);
        return;
    }

    do {
        if constexpr (ProfileStats) {
            ++tls->entries;
        }
        const auto* key_ptr = reinterpret_cast<const uint16_t*>(rbx + 8);
        const uint16_t key = *key_ptr;
        const auto* src_val_ptr = reinterpret_cast<const int64_t*>(rbx + 16);
        const int64_t src_val = *src_val_ptr;
        const int64_t cur_scale = scale_in_dst ? *scale_ptr : scale_hoisted;

        int64_t delta = 0;
        if (cur_scale == 100000LL) {
            delta = src_val;
            if constexpr (ProfileStats) {
                ++tls->scale_pos100k_entries;
            }
        } else if (cur_scale == -100000LL) {
            delta = (src_val != (std::numeric_limits<int64_t>::min)())
                ? -src_val
                : OriginalSlowFixedMulDiv(src_val, cur_scale);
            if constexpr (ProfileStats) {
                ++tls->scale_neg100k_entries;
            }
        } else if (cur_scale == 0LL) {
            delta = 0LL;
            if constexpr (ProfileStats) {
                ++tls->scale_zero_entries;
            }
        } else {
            bool wide128 = false;
            const bool ok = ModScaleSignedProduct(src_val, cur_scale, delta, wide128);
            if (!ok) {
                delta = OriginalSlowFixedMulDiv(src_val, cur_scale);
            }
            if constexpr (ProfileStats) {
                constexpr uint64_t kHalfLim = 0x00000000B504F333ULL;
                constexpr uint64_t kFullLim = 0x000000016A09E666ULL;
                const bool in_orig_thresh =
                    (static_cast<uint64_t>(src_val) + kHalfLim) <= kFullLim &&
                    (static_cast<uint64_t>(cur_scale) + kHalfLim) <= kFullLim;
                if (!ok) {
                    ++tls->scale_overflow_entries;
                } else if (wide128) {
                    ++tls->scale_wide_128_entries;
                } else if (in_orig_thresh) {
                    ++tls->scale_small_fit_entries;
                } else {
                    ++tls->scale_above_thresh_fit_i64_entries;
                }
            }
        }

        uint32_t h = (static_cast<uint32_t>(key & 0xFFu) ^ 0x811C9DC5u) * 0x01000193u;
        h = (h ^ static_cast<uint32_t>(key >> 8)) * 0x01000193u;

        uint8_t* entry = dst_table + (static_cast<int64_t>(static_cast<int32_t>(h)) & dst_mask) * 24;
        uint8_t dist = 1u;
        bool hit = false;
        while (entry[4] >= dist) {
            if (*reinterpret_cast<const uint16_t*>(entry + 8) == key) {
                hit = true;
                break;
            }
            entry += 24;
            ++dist;
        }

        bool need_zero_check = false;
        if (hit) {
            if constexpr (ProfileStats) {
                ++tls->hits;
            }
            const int64_t new_val = *reinterpret_cast<const int64_t*>(entry + 0x10ULL) + delta;
            *reinterpret_cast<int64_t*>(entry + 0x10ULL) = new_val;
            need_zero_check = (new_val == 0LL);
        } else if (default_val == 0LL && dist <= dst_max_dist && dst_count < safe_max_count) {
            if (delta == 0LL) {
                if constexpr (ProfileStats) {
                    ++tls->zero_delta_skips;
                }
            } else {
                const uint32_t ins = TryInlineRobinHoodInsert(
                    dst, entry, h, dist, key, delta, dst_max_dist, dst_count);
                if (ins != 0u) {
                    if constexpr (ProfileStats) {
                        if (ins == 1u) ++tls->empty_slot_inserts;
                        else if (ins == 2u) ++tls->rh_steal1_inserts;
                        else ++tls->rh_chain_inserts;
                    }
                } else {
                    goto fallback_insert;
                }
            }
        } else {
        fallback_insert:
            if constexpr (ProfileStats) {
                ++tls->fallback_inserts;
            }
            ModScalePair pair{scale_ptr, src_val_ptr};
            const ModScalePair* pair_ptr = &pair;
            ModFindOrInsertResult res{};
            find_or_insert_fn(dst, &res, h, key_ptr, 0u, &pair_ptr);
            entry = res.entry;
            dst_table = *reinterpret_cast<uint8_t**>(dst + 0x08ULL);
            dst_mask32 = *reinterpret_cast<const int32_t*>(dst + 0x14ULL);
            dst_mask = static_cast<int64_t>(dst_mask32);
            dst_max_dist = dst[0x18ULL];
            dst_count = *reinterpret_cast<const int32_t*>(dst + 0x10ULL);
            dst_lf = *reinterpret_cast<const float*>(dst + 0x1CULL);
            safe_max_count = FastSafeMaxCount(dst_mask32, dst_lf);
            if (res.inserted == 0u) {
                *reinterpret_cast<int64_t*>(entry + 0x10ULL) += delta;
            }
            need_zero_check = (*reinterpret_cast<const int64_t*>(entry + 0x10ULL) == 0LL);
        }

        if (need_zero_check) {
            if constexpr (ProfileStats) {
                ++tls->zero_erases;
            }
            uint8_t* cur = entry;
            uint8_t* next = entry + 24;
            while (next[4] > 1u) {
                *reinterpret_cast<uint32_t*>(cur) = *reinterpret_cast<const uint32_t*>(next);
                cur[4] = static_cast<uint8_t>(next[4] - 1u);
                *reinterpret_cast<uint16_t*>(cur + 8) = *reinterpret_cast<const uint16_t*>(next + 8);
                *reinterpret_cast<int64_t*>(cur + 0x10ULL) = *reinterpret_cast<const int64_t*>(next + 0x10ULL);
                cur += 24;
                next += 24;
            }
            cur[4] = 0u;
            --dst_count;
            *reinterpret_cast<int32_t*>(dst + 0x10ULL) = dst_count;
        }

        do {
            rbx += 24;
        } while (rbx[4] == 0u);
    } while (rbx != src_end);
}

__forceinline bool CallVt0Bool(const void* obj) noexcept {
    using VtBoolFn = bool (*)(const void*);
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<VtBoolFn>(vt[0])(obj);
}

__forceinline bool CallVt1Bool(const void* obj) noexcept {
    using VtBoolFn = bool (*)(const void*);
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<VtBoolFn>(vt[1])(obj);
}

__forceinline const void* InlineLookupAiInterestMap(
    const uint8_t* map, uint64_t key_u64, const void* def_val) noexcept {
    if (*reinterpret_cast<const int32_t*>(map + 0x10ULL) <= 0) {
        return def_val;
    }
    const uint8_t* const table = *reinterpret_cast<const uint8_t* const*>(map + 0x08ULL);
    if (table == nullptr) {
        return def_val;
    }
    const int64_t mask = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(map + 0x14ULL));
    uint32_t h = 0x811C9DC5u;
    uint64_t k = key_u64;
    for (int b = 0; b < 8; ++b) {
        h = (h ^ static_cast<uint32_t>(k & 0xFFu)) * 0x01000193u;
        k >>= 8;
    }
    const uint8_t* entry = table + (static_cast<int64_t>(static_cast<int32_t>(h)) & mask) * 24;
    uint8_t dist = 1u;
    for (;;) {
        const uint8_t pd = entry[4];
        if (pd < dist || pd == 0xFFu) {
            return def_val;
        }
        if (*reinterpret_cast<const uint64_t*>(entry + 8) == key_u64) {
            return *reinterpret_cast<const void* const*>(entry + 0x10ULL);
        }
        entry += 24;
        ++dist;
    }
}

template <bool ProfileStats>
void FastSyncedAiCall3Impl(uint8_t* ai, void* rng_pair) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    auto finish_time = [&]() {
        if constexpr (ProfileStats) {
            if (do_time) {
                LARGE_INTEGER t1{};
                ULONG64 c1 = 0;
                QueryThreadCycleTime(GetCurrentThread(), &c1);
                QueryPerformanceCounter(&t1);
                const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
                const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
                const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
                const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
                auto& s = g_xray_slots[10];
                if (in_uac) {
                    s.in_calls.fetch_add(1, std::memory_order_relaxed);
                    s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                    s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                    uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                    while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
                } else {
                    s.out_calls.fetch_add(1, std::memory_order_relaxed);
                    s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                    s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                    uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                    while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
                }
            }
        }
    };

    const auto get_country = reinterpret_cast<uint8_t* (*)(const uint32_t*)>(g_host_base + kRvaGetCountryByIdFn);
    uint8_t* const country = get_country(reinterpret_cast<const uint32_t*>(ai + 0x50ULL));
    const auto get_def_holder = reinterpret_cast<uint8_t* const* (*)()>(g_host_base + kRvaGetDefaultInterestStateHolderFn);
    const uint8_t* const def_holder = *get_def_holder();
    if (country == nullptr || def_holder == nullptr) {
        if constexpr (ProfileStats) {
            g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
        }
        g_orig_synced_ai_call3(ai, rng_pair);
        finish_time();
        return;
    }

    const void* const default_interest_state = *reinterpret_cast<const void* const*>(def_holder + 0x0F60ULL);
    const void* const default_map_val = *reinterpret_cast<const void* const*>(g_host_base + kRvaAiInterestDefaultMapVal);
    if (default_map_val != nullptr && default_map_val != default_interest_state && CallVt0Bool(default_map_val)) {
        if constexpr (ProfileStats) {
            g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
        }
        g_orig_synced_ai_call3(ai, rng_pair);
        finish_time();
        return;
    }

    const uint8_t* const ai_map = ai + 0xC8ULL;
    const int32_t ai_map_count = *reinterpret_cast<const int32_t*>(ai_map + 0x10ULL);
    const int32_t n_int = *reinterpret_cast<const int32_t*>(country + 0x046CULL);
    if (n_int == 0 && ai_map_count == 0) {
        if constexpr (ProfileStats) {
            g_sai3_empty_skips.fetch_add(1, std::memory_order_relaxed);
            g_sai3_fast_skips.fetch_add(1, std::memory_order_relaxed);
        }
        finish_time();
        return;
    }

    if (n_int < 0 || n_int > 128) {
        if constexpr (ProfileStats) {
            g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
        }
        g_orig_synced_ai_call3(ai, rng_pair);
        finish_time();
        return;
    }

    uint64_t cur_sr[128];
    uint8_t* cur_rbx[128];
    const void* cur_st[128];
    bool any_cur_mismatch = false;
    const auto get_interest = reinterpret_cast<uint8_t* (*)(const uint32_t*)>(g_host_base + kRvaGetInterestByIdFn);
    if (n_int > 0) {
        const uint32_t* const ids = *reinterpret_cast<const uint32_t* const*>(country + 0x0460ULL);
        if (ids == nullptr) {
            if constexpr (ProfileStats) {
                g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
            }
            g_orig_synced_ai_call3(ai, rng_pair);
            finish_time();
            return;
        }
        for (int32_t j = 0; j < n_int; ++j) {
            const uint32_t id = ids[j];
            uint8_t* const obj = get_interest(&id);
            if (obj == nullptr) {
                if constexpr (ProfileStats) {
                    g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
                }
                g_orig_synced_ai_call3(ai, rng_pair);
                finish_time();
                return;
            }
            const uint64_t sr_u = *reinterpret_cast<const uint64_t*>(obj + 0x18ULL);
            const uint32_t id2 = *reinterpret_cast<const uint32_t*>(obj + 0x08ULL);
            uint8_t* const rbx = (id2 == id) ? obj : get_interest(&id2);
            if (rbx == nullptr || !CallVt1Bool(rbx)) {
                if constexpr (ProfileStats) {
                    g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
                }
                g_orig_synced_ai_call3(ai, rng_pair);
                finish_time();
                return;
            }
            for (int32_t k = 0; k < j; ++k) {
                if (cur_sr[k] == sr_u) {
                    if constexpr (ProfileStats) {
                        g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
                    }
                    g_orig_synced_ai_call3(ai, rng_pair);
                    finish_time();
                    return;
                }
            }
            const void* const st = *reinterpret_cast<const void* const*>(rbx + 0x28ULL);
            const void* const desired = InlineLookupAiInterestMap(ai_map, sr_u, default_map_val);
            if (st != desired) {
                any_cur_mismatch = true;
            }
            cur_sr[j] = sr_u;
            cur_rbx[j] = rbx;
            cur_st[j] = st;
        }
    }

    bool any_want_missing = false;
    if (ai_map_count > 0) {
        const uint8_t* const ai_table = *reinterpret_cast<const uint8_t* const*>(ai_map + 0x08ULL);
        const int64_t mspan = static_cast<int64_t>(
            *reinterpret_cast<const int32_t*>(ai_map + 0x14ULL) +
            static_cast<int32_t>(ai_map[0x18ULL]) + 1);
        if (ai_table == nullptr || mspan <= 0) {
            if constexpr (ProfileStats) {
                g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
            }
            g_orig_synced_ai_call3(ai, rng_pair);
            finish_time();
            return;
        }
        if (!any_cur_mismatch) {
            const uint8_t* p = ai_table;
            const uint8_t* const p_end = ai_table + mspan * 24;
            for (; p < p_end; p += 24) {
                const uint8_t pd = p[4];
                if (pd == 0u || pd == 0xFFu) continue;
                const void* const desired = *reinterpret_cast<const void* const*>(p + 0x10ULL);
                if (desired == nullptr || desired == default_interest_state || !CallVt0Bool(desired)) {
                    continue;
                }
                const uint64_t sr_u = *reinterpret_cast<const uint64_t*>(p + 8);
                bool found = false;
                for (int32_t k = 0; k < n_int; ++k) {
                    if (cur_sr[k] == sr_u) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    any_want_missing = true;
                    break;
                }
            }
        }
    }

    if (!any_cur_mismatch && !any_want_missing) {
        if constexpr (ProfileStats) {
            g_sai3_fast_skips.fetch_add(1, std::memory_order_relaxed);
        }
        finish_time();
        return;
    }

    // Restored to exact v14 semantics so --fast-hooks 3327 matches frozen v14 control.
    if constexpr (ProfileStats) {
        g_sai3_fallbacks.fetch_add(1, std::memory_order_relaxed);
    }
    g_orig_synced_ai_call3(ai, rng_pair);
    finish_time();
}

// ============================================================================
// v16 Universal Native PdxParallelFor (Normal Worker Pool, Zero Allocation)
// ============================================================================
using PdxParRangeFn = void (*)(int32_t begin, int32_t end, void* ctx);

#pragma warning(push)
#pragma warning(disable : 4324)
struct PdxParState {
    PdxParRangeFn fn = nullptr;
    void* ctx = nullptr;
    int32_t total = 0;
    int32_t grain = 1;
    alignas(64) std::atomic<int32_t> next_idx{0};
};
#pragma warning(pop)

void RunPdxParWorker(PdxParState* st) {
    for (;;) {
        const int32_t b = st->next_idx.fetch_add(st->grain, std::memory_order_relaxed);
        if (b >= st->total) break;
        const int32_t e = (b + st->grain < st->total) ? (b + st->grain) : st->total;
        st->fn(b, e, st->ctx);
    }
}

struct PdxFuncVtable {
    void* (*copy)(const void* self, void* dst);
    void* (*move)(void* self, void* dst);
    void (*call)(void* self);
    const void* (*target_type)(const void* self);
    void (*del)(void* self, bool dealloc);
    const void* (*get)(const void* self);
};

struct PdxFuncBox {
    const PdxFuncVtable* vt;
    PdxParState* state;
    uint64_t pad[5];
    void* self_ptr;
};
static_assert(sizeof(PdxFuncBox) == 64, "PdxFuncBox must be 64 bytes");
static_assert(offsetof(PdxFuncBox, self_ptr) == 0x38, "PdxFuncBox::self_ptr must be at +0x38");

void* PdxFuncCopyMove(void* self, void* dst) {
    const auto* src = reinterpret_cast<const PdxFuncBox*>(self);
    auto* out = reinterpret_cast<PdxFuncBox*>(dst);
    out->vt = src->vt;
    out->state = src->state;
    return dst;
}

void* PdxFuncCopy(const void* self, void* dst) {
    return PdxFuncCopyMove(const_cast<void*>(self), dst);
}

void PdxFuncCall(void* self) {
    auto* box = reinterpret_cast<PdxFuncBox*>(self);
    RunPdxParWorker(box->state);
}

const void* PdxFuncTargetType(const void*) {
    return nullptr;
}

void PdxFuncDel(void*, bool) {
}

const void* PdxFuncGet(const void* self) {
    return reinterpret_cast<const uint8_t*>(self) + 8;
}

const PdxFuncVtable kPdxFuncVtable = {
    &PdxFuncCopy,
    &PdxFuncCopyMove,
    &PdxFuncCall,
    &PdxFuncTargetType,
    &PdxFuncDel,
    &PdxFuncGet,
};

struct PdxParMeta {
    uint32_t line;
    uint32_t kind;
    uint64_t s1;
    uint64_t s2;
};
static_assert(sizeof(PdxParMeta) == 0x18, "PdxParMeta must be 0x18 bytes");

void PdxParallelFor(int32_t total, int32_t grain, PdxParRangeFn fn, void* ctx) {
    if (total <= 0) return;
    if (grain < 1) grain = 1;
    if (total <= grain) {
        fn(0, total, ctx);
        return;
    }

    const uint8_t mt_enabled = *reinterpret_cast<const uint8_t*>(g_host_base + kRvaPdxMtEnabledByte);
    uint8_t* const tm = *reinterpret_cast<uint8_t* const*>(g_host_base + kRvaPdxTaskMgrGlobalPtr);
    if (mt_enabled == 0u || tm == nullptr) {
        fn(0, total, ctx);
        return;
    }

    const int32_t n_norm = *reinterpret_cast<const int32_t*>(tm + 0x648ULL);
    if (n_norm <= 0) {
        fn(0, total, ctx);
        return;
    }

    const int32_t max_w = n_norm + 1;
    int32_t n_tasks = (total + grain - 1) / grain;
    if (n_tasks > max_w) n_tasks = max_w;
    if (n_tasks <= 1) {
        fn(0, total, ctx);
        return;
    }

    uint8_t* const global_alloc = *reinterpret_cast<uint8_t* const*>(tm + 0x658ULL);
    if (global_alloc == nullptr) {
        fn(0, total, ctx);
        return;
    }
    uint8_t* const ring_q = global_alloc + 0x80ULL;

    const auto* tls_arr = reinterpret_cast<uint8_t* const*>(__readgsqword(0x58));
    uint8_t* const tls0 = (tls_arr != nullptr) ? tls_arr[0] : nullptr;
    if (tls0 == nullptr) {
        fn(0, total, ctx);
        return;
    }

    bool is_worker = false;
    uint8_t* task_alloc = global_alloc;
    if (tls0[0x6180ULL] != 0u) {
        uint8_t* const worker = *reinterpret_cast<uint8_t* const*>(tls0 + 0x6188ULL);
        if (worker != nullptr && *reinterpret_cast<const int32_t*>(worker + 0x3CULL) == 1) {
            const int32_t widx = *reinterpret_cast<const int32_t*>(worker + 0x38ULL);
            if (widx >= 0 && widx < n_norm) {
                uint8_t* const slot_w = *reinterpret_cast<uint8_t* const*>(
                    tm + 0x3C0ULL + 0x88ULL + static_cast<size_t>(widx) * 8u);
                if (slot_w == worker) {
                    is_worker = true;
                    task_alloc = worker + 0x80ULL;
                }
            }
        }
    }

    // Propagate TLS txn scope exactly as 0x140A0A469..49B
    uint32_t* const tls_flags = reinterpret_cast<uint32_t*>(tls0 + 0x86B0ULL);
    uint64_t* const tls_txn_slot = reinterpret_cast<uint64_t*>(tls0 + 0x86F8ULL);
    if ((*tls_flags & 1u) == 0u) {
        *tls_flags |= 1u;
        const auto txn_init_fn = reinterpret_cast<void (*)(uint64_t*)>(g_host_base + kRvaPdxTlsTxnInitFn);
        txn_init_fn(tls_txn_slot);
    }
    const uint64_t txn_id = *tls_txn_slot;

    using QueuePrepFn = bool (*)(void*);
    const auto prep_global_fn = reinterpret_cast<QueuePrepFn>(g_host_base + kRvaPdxQueuePrepGlobalFn);
    const auto prep_worker_fn = reinterpret_cast<QueuePrepFn>(g_host_base + kRvaPdxQueuePrepWorkerFn);
    const bool need_wake = is_worker ? prep_worker_fn(ring_q) : prep_global_fn(ring_q);

    int32_t n_sub = n_tasks - 1;
    if (n_sub > 32) n_sub = 32;

    PdxParState state{};
    state.fn = fn;
    state.ctx = ctx;
    state.total = total;
    state.grain = grain;
    state.next_idx.store(0, std::memory_order_relaxed);

    PdxParMeta meta{0x683u, 2u, g_host_base + kRvaS20MetaStr1, g_host_base + kRvaS20MetaStr2};
    using EnqueueFn = void** (*)(void**, void*, const void*, uintptr_t, const PdxParMeta*, void*, const uint64_t*);
    const auto enqueue_fn = reinterpret_cast<EnqueueFn>(g_host_base + kRvaPdxEnqueueTaskFn);

    void* handles[32]{};
    PdxFuncBox box{};
    box.vt = &kPdxFuncVtable;
    box.state = &state;
    for (int32_t hi = 0; hi < n_sub; ++hi) {
        box.self_ptr = &box;
        enqueue_fn(&handles[hi], task_alloc, &box, 0u, &meta, ring_q, &txn_id);
    }

    if (need_wake) {
        const auto wake_fn = reinterpret_cast<void (*)(void*, int32_t)>(g_host_base + kRvaPdxWakeWorkersFn);
        wake_fn(tm + 0x3C0ULL, n_sub);
    }

    // Calling thread participates in work stealing immediately
    RunPdxParWorker(&state);

    // Drain reverse (vt[1]) then wait forward (vt[2]) then release handles (0x140798890)
    using HandleVtFn = void (*)(void*);
    for (int32_t hi = n_sub - 1; hi >= 0; --hi) {
        if (handles[hi] != nullptr) {
            const auto* vt = *reinterpret_cast<const uintptr_t* const*>(handles[hi]);
            reinterpret_cast<HandleVtFn>(vt[1])(handles[hi]);
        }
    }
    for (int32_t hi = 0; hi < n_sub; ++hi) {
        if (handles[hi] != nullptr) {
            const auto* vt = *reinterpret_cast<const uintptr_t* const*>(handles[hi]);
            reinterpret_cast<HandleVtFn>(vt[2])(handles[hi]);
        }
    }
    const auto release_h_fn = reinterpret_cast<void (*)(void**)>(g_host_base + kRvaPdxReleaseHandleFn);
    for (int32_t hi = 0; hi < n_sub; ++hi) {
        if (handles[hi] != nullptr) {
            release_h_fn(&handles[hi]);
        }
    }
}

template <bool ProfileStats>
uint8_t* FastRenderFrameGuardCtorImpl(
    uint8_t* guard, uint8_t enabled, uint8_t check_min_ms, const void* name_sv) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    auto init_fast_guard = [&](uint8_t b3, int64_t ms_val) noexcept {
        guard[0] = 0u;
        guard[1] = *reinterpret_cast<const uint8_t*>(g_host_base + kRvaRfGuardStateByte);
        guard[2] = 0u;
        guard[3] = b3;
        *reinterpret_cast<int64_t*>(guard + 8) = ms_val;
        *reinterpret_cast<uint32_t*>(guard + 0x10ULL) = 3u;
        *reinterpret_cast<uint64_t*>(guard + 0x18ULL) = 0ULL;
        guard[0x48ULL] = 0u;
        // Valid empty MSVC std::string at guard + 0x50 (SSO cap=15, size=0, buf[0]=0) -- zero alloc/memcpy
        guard[0x50ULL] = 0u;
        *reinterpret_cast<uint64_t*>(guard + 0x60ULL) = 0ULL;
        *reinterpret_cast<uint64_t*>(guard + 0x68ULL) = 15ULL;
    };

    uint8_t* ret = guard;
    if (enabled == 0u || *reinterpret_cast<const uint8_t*>(g_host_base + kRvaCvarRenderFrameByte) == 0u) {
        init_fast_guard(0u, 0LL);
        g_rf_guard_fast_exits.fetch_add(1, std::memory_order_relaxed);
    } else {
        bool timer_fast_exit = false;
        if (check_min_ms != 0u) {
            const uint8_t* const timer = *reinterpret_cast<const uint8_t* const*>(
                g_host_base + kRvaRfGuardTimerGlobalPtr);
            if (timer != nullptr && timer[0x10ULL] == 0u) {
                const auto elapsed_fn = reinterpret_cast<double (*)(const void*)>(
                    g_host_base + kRvaRfGuardTimerElapsedFn);
                const double scale_ms = *reinterpret_cast<const double*>(
                    g_host_base + kRvaRfGuardMsScaleDouble);
                const int64_t ms = static_cast<int64_t>(elapsed_fn(timer) * scale_ms);
                const int64_t min_ms = static_cast<int64_t>(
                    *reinterpret_cast<const int32_t*>(g_host_base + kRvaCvarMinLockMsInt));
                if (ms < min_ms) {
                    init_fast_guard(1u, ms);
                    g_rf_guard_timer_exits.fetch_add(1, std::memory_order_relaxed);
                    timer_fast_exit = true;
                }
            }
        }
        if (!timer_fast_exit) {
            ret = g_orig_rf_guard_ctor(guard, enabled, check_min_ms, name_sv);
        }
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[23];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
    return ret;
}

template <bool ProfileStats>
void FastRenderFrameGuardDtorImpl(uint8_t* guard) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    if (guard[0] != 0u || guard[0x48ULL] != 0u ||
        *reinterpret_cast<const uint64_t*>(guard + 0x68ULL) > 15ULL) {
        g_orig_rf_guard_dtor(guard);
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[24];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
}

struct S20C3Item {
    uint8_t* rbx;
    uint32_t cid;
    uint32_t cur_epoch;
    uint32_t new_val;
};

struct S20C3WorkerCtx {
    S20C3Item* items;
    void* (*build_fn)(uint8_t*, void*);
    void (*eval_fn)(void*, uint32_t);
    void (*destroy_fn)(void*);
};

void S20C3EvalWorker(int32_t begin, int32_t end, void* raw_ctx) {
    auto* wctx = reinterpret_cast<S20C3WorkerCtx*>(raw_ctx);
    for (int32_t k = begin; k < end; ++k) {
        auto& it = wctx->items[k];
        alignas(16) uint8_t obj[0x50]{};
        wctx->build_fn(it.rbx, obj);
        wctx->eval_fn(obj, it.cid);
        it.new_val = *reinterpret_cast<const uint32_t*>(obj + 0x44ULL);
        wctx->destroy_fn(obj);
    }
}

template <bool ProfileStats>
void FastUacStage20Impl(uint8_t* mgr) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    auto finish_time = [&]() {
        if constexpr (ProfileStats) {
            if (do_time) {
                LARGE_INTEGER t1{};
                ULONG64 c1 = 0;
                QueryThreadCycleTime(GetCurrentThread(), &c1);
                QueryPerformanceCounter(&t1);
                const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
                const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
                auto& s = g_xray_slots[19];
                if (in_uac) {
                    s.in_calls.fetch_add(1, std::memory_order_relaxed);
                    s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                    s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                    uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                    while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
                } else {
                    s.out_calls.fetch_add(1, std::memory_order_relaxed);
                    s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                    s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                    uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                    while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
                }
            }
        }
    };

    const uint8_t* const gs_app = *reinterpret_cast<const uint8_t* const*>(g_host_base + kRvaAppGlobalPtr);
    const uint8_t* const gs = (gs_app != nullptr) ? *reinterpret_cast<const uint8_t* const*>(gs_app + 0x608ULL) : nullptr;
    const uint8_t* const gs_db = (gs != nullptr) ? *reinterpret_cast<const uint8_t* const*>(gs + 0x120ULL) : nullptr;
    if (mgr == nullptr || gs_db == nullptr) {
        g_orig_uac_stage20(mgr);
        finish_time();
        return;
    }

    const bool bit14_par_c3 = (g_fast_hooks_mask.load(std::memory_order_relaxed) & 16384u) != 0u;
    const int32_t cur_raw_tick = *reinterpret_cast<const int32_t*>(gs + 0x08ULL);
    const uint64_t gs_date_u64 = *reinterpret_cast<const uint64_t*>(gs + 0x08ULL);
    const int32_t rel = static_cast<int32_t>(static_cast<uint32_t>(cur_raw_tick) + 0xFD63AA40u);
    int32_t hour = rel % 24;
    if (hour < 0) hour += 24;
    const bool is_midnight = (hour == 0);
    const int64_t c4_def = *reinterpret_cast<const int64_t*>(g_host_base + kRvaS20C4DefaultVal);

    const auto get_country = reinterpret_cast<uint8_t* (*)(const uint32_t*)>(g_host_base + kRvaGetCountryByIdFn);
    const auto c1_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20C1Fn);
    const auto c2_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20C2Fn);
    const auto c3_fn = reinterpret_cast<void (*)(uint8_t*, uint8_t)>(g_host_base + kRvaS20C3Fn);
    const auto h902930_fn = reinterpret_cast<void* (*)(uint8_t*)>(g_host_base + kRvaS20Helper902930Fn);
    const auto h181f240_fn = reinterpret_cast<uint64_t* (*)(void*, uint64_t*, uint8_t*)>(g_host_base + kRvaS20Helper181F240Fn);
    const auto c5_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20C5Fn);
    const auto c6_fn = reinterpret_cast<void (*)(uint8_t*, uint8_t)>(g_host_base + kRvaS20C6Fn);
    const auto c7_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20C7Fn);
    const auto c8_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20C8Fn);
    const auto c9_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20C9Fn);

    auto timed_sub = [&](size_t slot, auto&& fn) {
        (void)slot;
        if constexpr (ProfileStats) {
            if (do_time) {
                LARGE_INTEGER st0{}, st1{};
                QueryPerformanceCounter(&st0);
                fn();
                QueryPerformanceCounter(&st1);
                g_s20_sub[slot].calls.fetch_add(1, std::memory_order_relaxed);
                if (st1.QuadPart > st0.QuadPart) {
                    g_s20_sub[slot].qpc.fetch_add(
                        static_cast<uint64_t>(st1.QuadPart - st0.QuadPart), std::memory_order_relaxed);
                }
                return;
            }
        }
        fn();
    };

    uint8_t* const* const countries = *reinterpret_cast<uint8_t* const* const*>(mgr + 0x80ULL);
    const int32_t n_countries = *reinterpret_cast<const int32_t*>(mgr + 0x8CULL);

    uint8_t* dirty_stack[1024];
    std::vector<uint8_t*> dirty_heap;
    int32_t dirty_count = 0;

    auto push_dirty_508 = [&](uint8_t* rbx_item) {
        if (dirty_count < 1024) {
            dirty_stack[dirty_count++] = rbx_item;
        } else {
            if (dirty_heap.empty()) {
                dirty_heap.reserve(2048);
                dirty_heap.assign(dirty_stack, dirty_stack + 1024);
            }
            dirty_heap.push_back(rbx_item);
            ++dirty_count;
        }
    };

    auto run_c4_for = [&](uint8_t* rbx_item, uint32_t cid_val, int32_t idx_for_stat) {
        (void)idx_for_stat;
        uint8_t* const* const c4_arr = *reinterpret_cast<uint8_t* const* const*>(gs_db + 0x2868ULL);
        const int32_t c4_n = *reinterpret_cast<const int32_t*>(gs_db + 0x2874ULL);
        if constexpr (ProfileStats) {
            if (do_time && idx_for_stat == 0 && c4_n > 0) {
                g_s20_c4_list_len_sum.fetch_add(static_cast<uint64_t>(c4_n), std::memory_order_relaxed);
            }
        }
        if (c4_n <= 0 || c4_arr == nullptr) {
            *reinterpret_cast<int64_t*>(rbx_item + 0x58ULL) = c4_def;
        } else {
            timed_sub(4, [&]() {
                int64_t best = c4_def;
                for (int32_t pi = 0; pi < c4_n; ++pi) {
                    const uint8_t* const item = c4_arr[pi];
                    const uint8_t* e = *reinterpret_cast<const uint8_t* const*>(item + 0x20ULL);
                    const int32_t en = *reinterpret_cast<const int32_t*>(item + 0x2CULL);
                    const uint8_t* const e_end = e + static_cast<size_t>(en) * 0x40ULL;
                    for (; e < e_end; e += 0x40) {
                        if (*reinterpret_cast<const uint32_t*>(e + 0x0CULL) == cid_val) {
                            const int64_t v = *reinterpret_cast<const int64_t*>(e + 0x18ULL);
                            if (v < best) best = v;
                            break;
                        }
                    }
                }
                *reinterpret_cast<int64_t*>(rbx_item + 0x58ULL) = best;
            });
        }
    };

    auto run_country_serial = [&](int32_t idx_c) {
        uint8_t* const rbx = countries[idx_c];
        uint32_t cid = *reinterpret_cast<const uint32_t*>(rbx + 0x18ULL);
        const uint8_t* const country = get_country(&cid);

        auto country_epoch_val = [&](uint32_t off) noexcept -> uint32_t {
            const uint32_t idx = *reinterpret_cast<const uint32_t*>(rbx + off);
            const uint32_t nep = *reinterpret_cast<const uint32_t*>(country + 0x75CULL);
            return (idx < nep) ? (*reinterpret_cast<const uint32_t* const*>(country + 0x750ULL))[idx] : 1u;
        };
        auto country_epoch_dirty = [&](uint32_t off) noexcept -> bool {
            return country_epoch_val(off) != *reinterpret_cast<const uint32_t*>(rbx + off + 4u);
        };

        if (country_epoch_dirty(0x4B8u)) {
            timed_sub(0, [&]() { c1_fn(rbx); });
        }
        if (country_epoch_dirty(0x4C8u)) {
            timed_sub(1, [&]() { c2_fn(rbx); });
        }
        {
            const uint32_t d4c = *reinterpret_cast<const uint32_t*>(rbx + 0x4CULL);
            const bool date_dirty = (d4c == 0x029C3388u || d4c == 0x029C9A30u ||
                (is_midnight && (cur_raw_tick - static_cast<int32_t>(d4c)) >= 0));
            if (date_dirty || country_epoch_dirty(0x4D8u)) {
                timed_sub(2, [&]() { c3_fn(rbx, 0u); });
                g_s20_c3_serial_items.fetch_add(1, std::memory_order_relaxed);
            }
        }
        {
            const uint32_t cur_4b0 = country_epoch_val(0x4B0u);
            const uint32_t prev_4b0 = *reinterpret_cast<const uint32_t*>(rbx + 0x4B4ULL);
            if (cur_4b0 != prev_4b0) {
                *reinterpret_cast<uint32_t*>(rbx + 0x4B4ULL) = cur_4b0;
                timed_sub(3, [&]() {
                    void* const obj = h902930_fn(rbx);
                    uint64_t tmp = 0;
                    uint64_t* const res = h181f240_fn(obj, &tmp, rbx);
                    *reinterpret_cast<uint64_t*>(rbx + 0x40ULL) = *res;
                });
            }
        }
        run_c4_for(rbx, cid, idx_c);
        {
            const uint32_t gidx = *reinterpret_cast<const uint32_t*>(rbx + 0x4A8ULL);
            const uint32_t gs_nep = *reinterpret_cast<const uint32_t*>(gs + 0x114ULL);
            const uint32_t gcur = (gidx < gs_nep)
                ? (*reinterpret_cast<const uint32_t* const*>(gs + 0x108ULL))[gidx]
                : 1u;
            const bool gdirty = (gcur != *reinterpret_cast<const uint32_t*>(rbx + 0x4ACULL));
            if (gdirty || country_epoch_dirty(0x4E0u)) {
                timed_sub(5, [&]() { c5_fn(rbx); });
            }
        }
        if (country_epoch_dirty(0x4E8u)) {
            timed_sub(6, [&]() { c6_fn(rbx, 0u); });
        }
        if (country_epoch_dirty(0x4F0u)) {
            timed_sub(7, [&]() { c7_fn(rbx); });
        }
        if (country_epoch_dirty(0x4F8u)) {
            timed_sub(8, [&]() { c8_fn(rbx); });
        }
        if (country_epoch_dirty(0x500u)) {
            timed_sub(9, [&]() { c9_fn(rbx); });
        }
        {
            const uint32_t cur_508 = country_epoch_val(0x508u);
            const uint32_t prev_508 = *reinterpret_cast<const uint32_t*>(rbx + 0x50CULL);
            if (cur_508 != prev_508) {
                *reinterpret_cast<uint32_t*>(rbx + 0x50CULL) = cur_508;
                push_dirty_508(rbx);
            }
        }
    };

    if (countries != nullptr && n_countries > 0) {
        if (!bit14_par_c3) {
            for (int32_t i = 0; i < n_countries; ++i) {
                run_country_serial(i);
            }
        } else {
            const auto build_obj_fn = reinterpret_cast<void* (*)(uint8_t*, void*)>(g_host_base + kRvaS20C3BuildObjFn);
            const auto eval_obj_fn = reinterpret_cast<void (*)(void*, uint32_t)>(g_host_base + kRvaS20C3EvalObjFn);
            const auto destroy_obj_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaS20C3DestroyObjFn);
            const auto get_tbl_holder_fn = reinterpret_cast<const void* const* (*)()>(g_host_base + kRvaS20C3GetTableHolderFn);
            const auto lookup_entry_fn = reinterpret_cast<const uint8_t* (*)(const void*, uint32_t)>(g_host_base + kRvaS20C3LookupEntryFn);
            const auto get_mod_mask_fn = reinterpret_cast<const uint64_t* (*)(const void*, uint64_t*)>(g_host_base + kRvaS20C3GetModMaskFn);
            const auto mark_dirty_fn = reinterpret_cast<void (*)(uint8_t*, uint64_t)>(g_host_base + kRvaS20C3MarkDirtyFn);

            std::vector<S20C3Item> c3_list;
            c3_list.reserve(static_cast<size_t>(n_countries));

            auto flush_clean_segment = [&](int32_t seg_a, int32_t seg_b) {
                if (seg_a >= seg_b) return;
                c3_list.clear();
                for (int32_t si = seg_a; si < seg_b; ++si) {
                    uint8_t* const rbx = countries[si];
                    uint32_t cid = *reinterpret_cast<const uint32_t*>(rbx + 0x18ULL);
                    const uint8_t* const country = get_country(&cid);
                    const uint32_t ep_idx = *reinterpret_cast<const uint32_t*>(rbx + 0x4D8ULL);
                    const uint32_t nep = *reinterpret_cast<const uint32_t*>(country + 0x75CULL);
                    const uint32_t cur_ep = (ep_idx < nep)
                        ? (*reinterpret_cast<const uint32_t* const*>(country + 0x750ULL))[ep_idx]
                        : 1u;
                    const bool ep_dirty = (cur_ep != *reinterpret_cast<const uint32_t*>(rbx + 0x4DCULL));
                    const uint32_t d4c = *reinterpret_cast<const uint32_t*>(rbx + 0x4CULL);
                    const bool date_dirty = (d4c == 0x029C3388u || d4c == 0x029C9A30u ||
                        (is_midnight && (cur_raw_tick - static_cast<int32_t>(d4c)) >= 0));
                    if (date_dirty || ep_dirty) {
                        c3_list.push_back(S20C3Item{rbx, cid, cur_ep, 0u});
                    }
                }

                const int32_t c3_count = static_cast<int32_t>(c3_list.size());
                if (c3_count > 0) {
                    const int32_t gs_flag = *reinterpret_cast<const int32_t*>(g_host_base + kRvaS20C3GsFlagInt);
                    const void* const c3_tbl = *get_tbl_holder_fn();
                    if (c3_count >= 8 && gs_flag != 0 && c3_tbl != nullptr) {
                        timed_sub(2, [&]() {
                            // Warm up item 0 serially (lazy singleton & allocator caches)
                            c3_fn(c3_list[0].rbx, 0u);
                            g_s20_c3_serial_items.fetch_add(1, std::memory_order_relaxed);

                            // Parallel evaluate items [1 .. c3_count - 1]
                            S20C3WorkerCtx wctx{c3_list.data() + 1, build_obj_fn, eval_obj_fn, destroy_obj_fn};
                            PdxParallelFor(c3_count - 1, 8, &S20C3EvalWorker, &wctx);

                            // Serial commit in exact ascending order
                            for (int32_t k = 1; k < c3_count; ++k) {
                                const auto& it = c3_list[static_cast<size_t>(k)];
                                uint8_t* const rbx = it.rbx;
                                *reinterpret_cast<uint32_t*>(rbx + 0x4DCULL) = it.cur_epoch;
                                *reinterpret_cast<uint64_t*>(rbx + 0x4CULL) = gs_date_u64;
                                const uint32_t old_val = *reinterpret_cast<const uint32_t*>(rbx + 0x48ULL);
                                *reinterpret_cast<uint32_t*>(rbx + 0x48ULL) = it.new_val;
                                if (old_val != it.new_val) {
                                    const uint8_t* const old_p = lookup_entry_fn(c3_tbl, old_val);
                                    const uint8_t* const new_p = lookup_entry_fn(c3_tbl, it.new_val);
                                    if (old_p != new_p) {
                                        uint64_t m1 = 0ULL;
                                        uint64_t m2 = 0ULL;
                                        get_mod_mask_fn(*reinterpret_cast<const void* const*>(old_p + 0x80ULL), &m1);
                                        const uint64_t* const pm2 = get_mod_mask_fn(
                                            *reinterpret_cast<const void* const*>(new_p + 0x80ULL), &m2);
                                        mark_dirty_fn(rbx, m1 | (*pm2));
                                        g_s20_c3_dirty_marks.fetch_add(1, std::memory_order_relaxed);
                                    }
                                }
                            }
                            g_s20_c3_par_batches.fetch_add(1, std::memory_order_relaxed);
                            g_s20_c3_par_items.fetch_add(
                                static_cast<uint64_t>(c3_count - 1), std::memory_order_relaxed);
                        });
                    } else {
                        for (int32_t k = 0; k < c3_count; ++k) {
                            timed_sub(2, [&]() { c3_fn(c3_list[static_cast<size_t>(k)].rbx, 0u); });
                        }
                        g_s20_c3_serial_items.fetch_add(
                            static_cast<uint64_t>(c3_count), std::memory_order_relaxed);
                    }
                }

                // Run lightweight C4 and +0x508 over [seg_a, seg_b) in exact order
                for (int32_t si = seg_a; si < seg_b; ++si) {
                    uint8_t* const rbx = countries[si];
                    uint32_t cid = *reinterpret_cast<const uint32_t*>(rbx + 0x18ULL);
                    run_c4_for(rbx, cid, si);
                    const uint8_t* const country = get_country(&cid);
                    const uint32_t idx_508 = *reinterpret_cast<const uint32_t*>(rbx + 0x508ULL);
                    const uint32_t nep = *reinterpret_cast<const uint32_t*>(country + 0x75CULL);
                    const uint32_t cur_508 = (idx_508 < nep)
                        ? (*reinterpret_cast<const uint32_t* const*>(country + 0x750ULL))[idx_508]
                        : 1u;
                    if (cur_508 != *reinterpret_cast<const uint32_t*>(rbx + 0x50CULL)) {
                        *reinterpret_cast<uint32_t*>(rbx + 0x50CULL) = cur_508;
                        push_dirty_508(rbx);
                    }
                }
            };

            const uint32_t gs_nep = *reinterpret_cast<const uint32_t*>(gs + 0x114ULL);
            const uint32_t* const gs_epochs = *reinterpret_cast<const uint32_t* const*>(gs + 0x108ULL);
            int32_t seg_a = 0;
            for (int32_t i = 0; i < n_countries; ++i) {
                uint8_t* const rbx = countries[i];
                uint32_t cid = *reinterpret_cast<const uint32_t*>(rbx + 0x18ULL);
                const uint8_t* const country = get_country(&cid);
                const uint32_t nep = *reinterpret_cast<const uint32_t*>(country + 0x75CULL);
                const uint32_t* const ep_arr = *reinterpret_cast<const uint32_t* const*>(country + 0x750ULL);
                auto ep_dirty = [&](uint32_t off) noexcept -> bool {
                    const uint32_t idx = *reinterpret_cast<const uint32_t*>(rbx + off);
                    const uint32_t cur = (idx < nep) ? ep_arr[idx] : 1u;
                    return cur != *reinterpret_cast<const uint32_t*>(rbx + off + 4u);
                };
                const uint32_t gidx = *reinterpret_cast<const uint32_t*>(rbx + 0x4A8ULL);
                const uint32_t gcur = (gidx < gs_nep) ? gs_epochs[gidx] : 1u;
                const bool gdirty = (gcur != *reinterpret_cast<const uint32_t*>(rbx + 0x4ACULL));
                const bool has_barrier =
                    ep_dirty(0x4B8u) || ep_dirty(0x4C8u) || ep_dirty(0x4B0u) ||
                    gdirty || ep_dirty(0x4E0u) ||
                    ep_dirty(0x4E8u) || ep_dirty(0x4F0u) || ep_dirty(0x4F8u) || ep_dirty(0x500u);
                if (has_barrier) {
                    flush_clean_segment(seg_a, i);
                    run_country_serial(i);
                    seg_a = i + 1;
                }
            }
            flush_clean_segment(seg_a, n_countries);
        }
    }

    if (dirty_count > 0) {
        if constexpr (ProfileStats) {
            if (do_time) {
                g_s20_dirty_par_items_sum.fetch_add(static_cast<uint64_t>(dirty_count), std::memory_order_relaxed);
            }
        }
        struct S20VecHdr {
            uint8_t** ptr;
            int32_t cap;
            int32_t len;
        };
        struct S20ParCtx {
            S20VecHdr* vec;
            uint64_t pad;
        };
        struct S20ParDesc {
            void* mgr;
            uint32_t flags;
            int32_t start;
            int32_t end;
            int32_t max_w;
            int32_t grain;
            int32_t mode;
        };
        struct S20ParMeta {
            uint32_t line;
            uint32_t kind;
            uint64_t s1;
            uint64_t s2;
        };
        static_assert(sizeof(S20ParDesc) == 0x20, "S20ParDesc must be 0x20 bytes");
        static_assert(sizeof(S20ParCtx) == 0x10, "S20ParCtx must be 0x10 bytes");
        static_assert(sizeof(S20ParMeta) == 0x18, "S20ParMeta must be 0x18 bytes");

        S20VecHdr vhdr{
            dirty_heap.empty() ? dirty_stack : dirty_heap.data(),
            dirty_heap.empty() ? 1024 : static_cast<int32_t>(dirty_heap.capacity()),
            dirty_count
        };
        S20ParCtx pctx{&vhdr, 0ULL};
        void* const tm = *reinterpret_cast<void* const*>(g_host_base + kRvaPdxTaskMgrGlobalPtr);
        const int32_t mw = (tm != nullptr)
            ? (*reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(tm) + 0x648ULL) + 1)
            : 1;
        int32_t grain = (dirty_count / mw) / 3;
        if (grain < 1) grain = 1;
        S20ParDesc desc{tm, 1u, 0, dirty_count, mw, grain, 1};
        S20ParMeta meta{0x683u, 2u, g_host_base + kRvaS20MetaStr1, g_host_base + kRvaS20MetaStr2};
        using S20ParFn = void (*)(const S20ParDesc*, const S20ParCtx*, uintptr_t, uintptr_t, const S20ParMeta*);
        const auto par_fn = reinterpret_cast<S20ParFn>(g_host_base + kRvaS20Par99B360Fn);
        timed_sub(10, [&]() { par_fn(&desc, &pctx, 0u, 0u, &meta); });
    }

    // Global epoch +0x2A8 -> 0x008EED00
    {
        const uint32_t g2a8 = *reinterpret_cast<const uint32_t*>(mgr + 0x2A8ULL);
        const uint32_t gs_nep = *reinterpret_cast<const uint32_t*>(gs + 0x114ULL);
        const uint32_t gcur = (g2a8 < gs_nep)
            ? (*reinterpret_cast<const uint32_t* const*>(gs + 0x108ULL))[g2a8]
            : 1u;
        const uint32_t gprev = *reinterpret_cast<const uint32_t*>(mgr + 0x2ACULL);
        *reinterpret_cast<uint32_t*>(mgr + 0x2ACULL) = gcur;
        if (gcur != gprev) {
            const auto gfn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaS20Global8EED00Fn);
            timed_sub(11, [&]() { gfn(mgr); });
        }
    }
    finish_time();
}

// ============================================================================
// v16 Bit 15: Segmented Parallel Pre-Screen + Pre-Indexed + Hoisted CTopScope
//             SyncedAIPostUpdate (vtable slot 7 hook on 0x0165CFA0)
// ============================================================================
struct SaiCandGroup {
    const void* desired = nullptr;
    std::vector<const uint8_t*> cands;
};

SRWLOCK g_sai_cand_idx_srw = SRWLOCK_INIT;
const uint8_t* g_sai_cand_idx_tbl = nullptr;
int32_t g_sai_cand_idx_n = 0;
std::vector<SaiCandGroup> g_sai_cand_groups;

void EnsureSaiCandIndex(const uint8_t* cand_tbl) {
    uint8_t* const* const cand_arr = *reinterpret_cast<uint8_t* const* const*>(cand_tbl + 0x80ULL);
    const int32_t n_cand = *reinterpret_cast<const int32_t*>(cand_tbl + 0x8CULL);
    if (g_sai_cand_idx_tbl == cand_tbl && g_sai_cand_idx_n == n_cand) return;

    AcquireSRWLockExclusive(&g_sai_cand_idx_srw);
    if (g_sai_cand_idx_tbl != cand_tbl || g_sai_cand_idx_n != n_cand) {
        g_sai_cand_groups.clear();
        if (cand_arr != nullptr && n_cand > 0) {
            for (int32_t ci = 0; ci < n_cand; ++ci) {
                const uint8_t* const obj = cand_arr[ci];
                if (obj == nullptr) continue;
                const void* const* const allowed = *reinterpret_cast<const void* const* const*>(obj + 0x40ULL);
                const int32_t n_allowed = *reinterpret_cast<const int32_t*>(obj + 0x4CULL);
                if (allowed == nullptr || n_allowed <= 0) continue;
                for (int32_t ai = 0; ai < n_allowed; ++ai) {
                    const void* const d = allowed[ai];
                    if (d == nullptr) continue;
                    // Dedup obj per desired key while preserving exact ascending ci order
                    SaiCandGroup* grp = nullptr;
                    for (auto& g : g_sai_cand_groups) {
                        if (g.desired == d) {
                            grp = &g;
                            break;
                        }
                    }
                    if (grp == nullptr) {
                        g_sai_cand_groups.push_back(SaiCandGroup{d, {}});
                        grp = &g_sai_cand_groups.back();
                    }
                    if (grp->cands.empty() || grp->cands.back() != obj) {
                        grp->cands.push_back(obj);
                    }
                }
            }
        }
        g_sai_cand_idx_tbl = cand_tbl;
        g_sai_cand_idx_n = n_cand;
    }
    ReleaseSRWLockExclusive(&g_sai_cand_idx_srw);
}

const SaiCandGroup* FindSaiCandGroup(const void* desired) noexcept {
    for (const auto& g : g_sai_cand_groups) {
        if (g.desired == desired) return &g;
    }
    return nullptr;
}

bool HasSyncedAiCall2Work(const uint8_t* ai) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(ai + 0xB0ULL);
    if (count <= 0) return false;
    const uint8_t* const tbl = *reinterpret_cast<const uint8_t* const*>(ai + 0xA8ULL);
    const int64_t span = static_cast<int64_t>(
        *reinterpret_cast<const int32_t*>(ai + 0xB4ULL) +
        static_cast<int32_t>(ai[0xB8ULL]) + 1);
    if (tbl == nullptr || span <= 0) return true;
    const uint8_t* const end = tbl + span * 0x100LL;
    for (const uint8_t* p = tbl; p < end; p += 0x100) {
        const uint8_t pd = p[4];
        if (pd == 0u || pd == 0xFFu) continue;
        if (p[0xE4ULL] != 0u || p[0xE5ULL] != 0u) return true;
    }
    return false;
}

void InitTopScope(uint8_t* S) {
    *reinterpret_cast<uint32_t*>(S + 0x00ULL) = 0u;
    *reinterpret_cast<uint64_t*>(S + 0x08ULL) = 0ULL;
    *reinterpret_cast<uint32_t*>(S + 0x10ULL) = 0u;
    const auto init_buf_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaTopScopeInitBufFn);
    const auto init_vec_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaTopScopeInitVecFn);
    init_buf_fn(S + 0x18ULL);
    init_vec_fn(S + 0x100ULL);
    *reinterpret_cast<uint64_t*>(S + 0x118ULL) = g_host_base + kRvaTopScopeVtable;
    *reinterpret_cast<uint64_t*>(S + 0x120ULL) = 0ULL;
    *reinterpret_cast<uint64_t*>(S + 0x128ULL) = 0ULL;
    *reinterpret_cast<uint64_t*>(S + 0x130ULL) = 0ULL;
}

bool IsTopScopeClean(const uint8_t* S) noexcept {
    return (*reinterpret_cast<const uint64_t*>(S + 0x120ULL) == 0ULL) &&
        (*reinterpret_cast<const uint64_t*>(S + 0x128ULL) == 0ULL) &&
        (*reinterpret_cast<const uint64_t*>(S + 0x130ULL) == 0ULL) &&
        (*reinterpret_cast<const int32_t*>(S + 0x10CULL) == 0) &&
        (*reinterpret_cast<const int32_t*>(S + 0x24ULL) == 2) &&
        (*reinterpret_cast<const uint32_t*>(S + 0x10ULL) == 0u);
}

void DestroyTopScope(uint8_t* S) {
    *reinterpret_cast<uint64_t*>(S + 0x118ULL) = g_host_base + kRvaTopScopeVtable;
    const auto clear_arr1_fn = reinterpret_cast<void (*)(void*, uint32_t, int32_t)>(g_host_base + kRvaTopScopeClearArr1Fn);
    const auto clear_arr2_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaTopScopeClearArr2Fn);
    const auto host_free_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaHostFreeFn);
    using AllocFreeFn = void (*)(void*, void*);
    using VirtDtorFn = void (*)(void*, uint32_t);

    // Stage 1: S + 0x130 (arr1)
    uint8_t* const p130 = *reinterpret_cast<uint8_t**>(S + 0x130ULL);
    if (p130 != nullptr) {
        void* const data = *reinterpret_cast<void**>(p130);
        if (data != nullptr) {
            const int32_t len = *reinterpret_cast<const int32_t*>(p130 + 0x0CULL);
            clear_arr1_fn(p130, 0u, len);
            *reinterpret_cast<int32_t*>(p130 + 0x0CULL) = 0;
            void* const alloc = *reinterpret_cast<void**>(p130 + 0x10ULL);
            const auto* avt = *reinterpret_cast<const uintptr_t* const*>(alloc);
            reinterpret_cast<AllocFreeFn>(avt[2])(alloc, data);
            *reinterpret_cast<void**>(p130) = nullptr;
            *reinterpret_cast<int32_t*>(p130 + 0x08ULL) = 0;
        }
        host_free_fn(p130);
        *reinterpret_cast<uint64_t*>(S + 0x130ULL) = 0ULL;
    }

    // Stage 2: S + 0x128 (arr2)
    uint8_t* const p128 = *reinterpret_cast<uint8_t**>(S + 0x128ULL);
    if (p128 != nullptr) {
        void* const data = *reinterpret_cast<void**>(p128);
        if (data != nullptr) {
            clear_arr2_fn(p128);
            void* const alloc = *reinterpret_cast<void**>(p128 + 0x10ULL);
            const auto* avt = *reinterpret_cast<const uintptr_t* const*>(alloc);
            reinterpret_cast<AllocFreeFn>(avt[2])(alloc, data);
            *reinterpret_cast<void**>(p128) = nullptr;
            *reinterpret_cast<int32_t*>(p128 + 0x08ULL) = 0;
        }
        host_free_fn(p128);
        *reinterpret_cast<uint64_t*>(S + 0x128ULL) = 0ULL;
    }

    // Stage 3: S + 0x120 (virtual dtor)
    void* const p120 = *reinterpret_cast<void**>(S + 0x120ULL);
    if (p120 != nullptr) {
        const auto* vt = *reinterpret_cast<const uintptr_t* const*>(p120);
        reinterpret_cast<VirtDtorFn>(vt[0])(p120, 1u);
        *reinterpret_cast<uint64_t*>(S + 0x120ULL) = 0ULL;
    }

    // Stage 4: S + 0x100 (inline vector)
    void* const d100 = *reinterpret_cast<void**>(S + 0x100ULL);
    if (d100 != nullptr) {
        clear_arr2_fn(S + 0x100ULL);
        void* const alloc = *reinterpret_cast<void**>(S + 0x110ULL);
        const auto* avt = *reinterpret_cast<const uintptr_t* const*>(alloc);
        reinterpret_cast<AllocFreeFn>(avt[2])(alloc, d100);
        *reinterpret_cast<void**>(S + 0x100ULL) = nullptr;
        *reinterpret_cast<int32_t*>(S + 0x108ULL) = 0;
    }

    // Stage 5: S + 0x18 (saved scopes array)
    void* const d18 = *reinterpret_cast<void**>(S + 0x18ULL);
    if (d18 != nullptr) {
        *reinterpret_cast<int32_t*>(S + 0x24ULL) = 0;
        void* const alloc = *reinterpret_cast<void**>(S + 0x28ULL);
        const auto* avt = *reinterpret_cast<const uintptr_t* const*>(alloc);
        reinterpret_cast<AllocFreeFn>(avt[2])(alloc, d18);
        *reinterpret_cast<void**>(S + 0x18ULL) = nullptr;
    }
}

struct SaiPreScreenQuery {
    int32_t ai_idx;
    uint32_t country_id_18;
    uint8_t* ai;
    uint64_t sr;
    const void* desired;
    const SaiCandGroup* grp;
    uint8_t has_positive;
};

struct SaiPreScreenCtx {
    SaiPreScreenQuery* queries;
    uint32_t key_region;
    uint32_t key_desired;
    void (*add_saved_fn)(void*, uint32_t, const ScopeObj*);
    bool (*trig_valid_fn)(const void*, void*);
    int64_t* (*sv_eval_fn)(const void*, int64_t*, void*, uintptr_t, const uint64_t*);
};

void SaiPreScreenWorker(int32_t begin, int32_t end, void* raw_ctx) {
    auto* wctx = reinterpret_cast<SaiPreScreenCtx*>(raw_ctx);
    alignas(16) uint8_t S[0x138];
    InitTopScope(S);
    bool scope_primed = false;

    auto set_query_scope = [&](uint32_t cid18, uint64_t sr_u, const void* des_p) {
        if (scope_primed && !IsTopScopeClean(S)) {
            DestroyTopScope(S);
            InitTopScope(S);
            scope_primed = false;
            g_sai_scope_resets.fetch_add(1, std::memory_order_relaxed);
        }
        *reinterpret_cast<uint16_t*>(S + 0x00ULL) = 5u;
        *reinterpret_cast<uint16_t*>(S + 0x02ULL) = 0u;
        *reinterpret_cast<uint32_t*>(S + 0x04ULL) = 0u;
        *reinterpret_cast<uint64_t*>(S + 0x08ULL) = static_cast<uint64_t>(cid18);
        const auto* sr_ptr = reinterpret_cast<const uint8_t*>(sr_u);
        const auto* des_ptr = reinterpret_cast<const uint8_t*>(des_p);
        ScopeObj sr_sc{0x52u, 0u, 0u,
            static_cast<uint64_t>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(sr_ptr + 0x10ULL)))};
        ScopeObj des_sc{0x68u, 0u, 0u,
            static_cast<uint64_t>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(des_ptr + 0x10ULL)))};
        wctx->add_saved_fn(S + 0x18ULL, wctx->key_region, &sr_sc);
        wctx->add_saved_fn(S + 0x18ULL, wctx->key_desired, &des_sc);
        scope_primed = true;
    };

    for (int32_t qi = begin; qi < end; ++qi) {
        auto& q = wctx->queries[qi];
        q.has_positive = 0u;
        if (q.grp == nullptr || q.grp->cands.empty()) continue;

        set_query_scope(q.country_id_18, q.sr, q.desired);
        const size_t nc = q.grp->cands.size();
        for (size_t ci = 0; ci < nc; ++ci) {
            const uint8_t* const obj = q.grp->cands[ci];
            if (!IsTopScopeClean(S)) {
                set_query_scope(q.country_id_18, q.sr, q.desired);
            }
            if (!wctx->trig_valid_fn(obj + 0x58ULL, S)) {
                continue;
            }
            if (!IsTopScopeClean(S)) {
                set_query_scope(q.country_id_18, q.sr, q.desired);
            }
            int64_t score = 0;
            const uint64_t zero_err = 0ULL;
            wctx->sv_eval_fn(obj + 0x388ULL, &score, S, 0u, &zero_err);
            if (score > 0) {
                q.has_positive = 1u;
                break;
            }
        }
    }
    DestroyTopScope(S);
}

template <bool ProfileStats>
uintptr_t FastSyncedAiPostUpdateImpl(uintptr_t a0_task, uintptr_t a1_ctx, uintptr_t a2, uintptr_t a3) {
    // Validate ALL pointers BEFORE seeding RNG (0x1437AD7C0) so fallback is 100% RNG-pristine.
    if (a0_task == 0u || a1_ctx == 0u) {
        return g_orig_synced_ai_post(a0_task, a1_ctx, a2, a3);
    }
    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(a1_ctx + 0x08ULL);
    uint8_t* const gs_db = (gs != nullptr) ? *reinterpret_cast<uint8_t* const*>(gs + 0x120ULL) : nullptr;
    if (gs_db == nullptr) {
        return g_orig_synced_ai_post(a0_task, a1_ctx, a2, a3);
    }

    uint8_t* const* const ai_arr = *reinterpret_cast<uint8_t* const* const*>(gs_db + 0x25F8ULL);
    const int32_t n_ai = *reinterpret_cast<const int32_t*>(gs_db + 0x2604ULL);
    if (n_ai <= 0) {
        // Still seed RNG? Wait: original 0x14165CFA0 calls 0x1437AD7C0 before checking n_ai == 0.
        return g_orig_synced_ai_post(a0_task, a1_ctx, a2, a3);
    }
    if (ai_arr == nullptr) {
        return g_orig_synced_ai_post(a0_task, a1_ctx, a2, a3);
    }

    const auto get_regions_holder = reinterpret_cast<const uint8_t* const* (*)()>(
        g_host_base + kRvaGetStrategicRegionsHolderFn);
    const auto get_def_holder = reinterpret_cast<uint8_t* const* (*)()>(
        g_host_base + kRvaGetDefaultInterestStateHolderFn);
    const auto get_cand_holder = reinterpret_cast<const uint8_t* const* (*)()>(
        g_host_base + kRvaSaiCandTableHolderFn);
    const uint8_t* const regions_holder = *get_regions_holder();
    const uint8_t* const def_holder = *get_def_holder();
    const uint8_t* const cand_tbl = *get_cand_holder();
    if (regions_holder == nullptr || def_holder == nullptr || cand_tbl == nullptr) {
        return g_orig_synced_ai_post(a0_task, a1_ctx, a2, a3);
    }

    const uint64_t* const regions = *reinterpret_cast<const uint64_t* const*>(regions_holder + 0x0F60ULL);
    const int32_t n_regions = *reinterpret_cast<const int32_t*>(regions_holder + 0x0F6CULL);
    const void* const default_interest_state = *reinterpret_cast<const void* const*>(def_holder + 0x0F60ULL);
    const void* const default_map_val = *reinterpret_cast<const void* const*>(g_host_base + kRvaAiInterestDefaultMapVal);
    const void* const default_cand = *reinterpret_cast<const void* const*>(g_host_base + kRvaSaiDefaultCandGlobalPtr);
    uint8_t* const* const cand_arr = *reinterpret_cast<uint8_t* const* const*>(cand_tbl + 0x80ULL);
    const int32_t n_cand = *reinterpret_cast<const int32_t*>(cand_tbl + 0x8CULL);

    if (regions == nullptr || n_regions <= 0 || cand_arr == nullptr || n_cand <= 0 ||
        default_cand == nullptr || CallVt0Bool(default_cand) ||
        (default_map_val != nullptr && default_map_val != default_interest_state && CallVt0Bool(default_map_val))) {
        return g_orig_synced_ai_post(a0_task, a1_ctx, a2, a3);
    }

    EnsureSaiCandIndex(cand_tbl);

    // Seed RNG identically to 0x14165CFA0..CFEE
    struct SaiRngMeta {
        uint32_t f00;
        uint32_t f04;
        uint64_t s1;
        uint64_t s2;
    };
    static_assert(sizeof(SaiRngMeta) == 0x18, "SaiRngMeta must be 0x18 bytes");
    const SaiRngMeta rng_meta{
        0x24Fu, 0x19u, g_host_base + kRvaSyncedAiMetaStr1, g_host_base + kRvaSyncedAiMetaStr2
    };
    const auto rng_seed_fn = reinterpret_cast<uint32_t (*)(uintptr_t, const void*)>(
        g_host_base + kRvaSyncedAiRngSeedFn);
    const uint32_t seed = rng_seed_fn(a0_task, &rng_meta);
    uint32_t rng_pair[2] = {seed, 0x5EA6BA9Fu - seed};

    const auto call1_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaSyncedAiCall1);
    const auto call2_fn = reinterpret_cast<void (*)(uint8_t*)>(g_host_base + kRvaSyncedAiCall2);
    const SyncedAiCall3Fn call3_orig_fn = (g_orig_synced_ai_call3 != nullptr)
        ? g_orig_synced_ai_call3
        : reinterpret_cast<SyncedAiCall3Fn>(g_host_base + kRvaSyncedAiCall3);
    const auto get_country = reinterpret_cast<uint8_t* (*)(const uint32_t*)>(g_host_base + kRvaGetCountryByIdFn);
    const auto get_interest = reinterpret_cast<uint8_t* (*)(const uint32_t*)>(g_host_base + kRvaGetInterestByIdFn);
    const auto select_cand_fn = reinterpret_cast<uint8_t* (*)(uint8_t*, uint64_t, const void*, void*)>(
        g_host_base + kRvaSai3SelectCandFn);
    const auto refresh_existing_fn = reinterpret_cast<void (*)(const uint32_t*)>(
        g_host_base + kRvaSai3RefreshExistingFn);
    const auto create_int_fn = reinterpret_cast<void* (*)(void*, const uint32_t*, uint64_t, void*, const void*)>(
        g_host_base + kRvaSai3CreateInterestFn);
    const auto register_int_fn = reinterpret_cast<void (*)(void*, void**)>(g_host_base + kRvaSai3RegisterInterestFn);
    const auto attach_int_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaSai3AttachInterestFn);
    const auto notify_int_fn = reinterpret_cast<void (*)(void*, void*, void*)>(g_host_base + kRvaSai3NotifyInterestFn);

    const uint32_t key_region = *reinterpret_cast<const uint32_t*>(g_host_base + kRvaTopScopeKeyRegion);
    const uint32_t key_desired = *reinterpret_cast<const uint32_t*>(g_host_base + kRvaTopScopeKeyDesired);
    const auto add_saved_fn = reinterpret_cast<void (*)(void*, uint32_t, const ScopeObj*)>(
        g_host_base + kRvaTopScopeAddSavedFn);
    const auto trig_valid_fn = reinterpret_cast<bool (*)(const void*, void*)>(
        g_host_base + kRvaTriggerIsValidFn);
    const auto sv_eval_fn = reinterpret_cast<int64_t* (*)(const void*, int64_t*, void*, uintptr_t, const uint64_t*)>(
        g_host_base + kRvaScriptValEvalFn);

    std::vector<SaiPreScreenQuery> queries;
    queries.reserve(256);

    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    int32_t pos = 0;
    while (pos < n_ai) {
        queries.clear();
        int32_t seg_start = pos;
        int32_t seg_end = pos;
        int32_t barrier_idx = -1;

        for (int32_t idx = seg_start; idx < n_ai; ++idx) {
            uint8_t* const ai = ai_arr[idx];
            const bool has_c1 = ((ai[0x6CULL] | ai[0x84ULL] | ai[0x9CULL]) != 0u);
            const bool has_c2 = HasSyncedAiCall2Work(ai);
            if (has_c1 || has_c2) {
                barrier_idx = idx;
                break;
            }

            uint32_t cid = *reinterpret_cast<const uint32_t*>(ai + 0x50ULL);
            uint8_t* const country = get_country(&cid);
            if (country == nullptr) {
                barrier_idx = idx;
                break;
            }
            const uint8_t* const ai_map = ai + 0xC8ULL;
            const int32_t ai_map_count = *reinterpret_cast<const int32_t*>(ai_map + 0x10ULL);
            const int32_t n_int = *reinterpret_cast<const int32_t*>(country + 0x046CULL);
            if (n_int == 0 && ai_map_count == 0) {
                seg_end = idx + 1;
                continue;
            }
            if (n_int < 0 || n_int > 128) {
                barrier_idx = idx;
                break;
            }

            uint64_t cur_sr[128];
            bool need_barrier = false;
            if (n_int > 0) {
                const uint32_t* const ids = *reinterpret_cast<const uint32_t* const*>(country + 0x0460ULL);
                if (ids == nullptr) {
                    need_barrier = true;
                } else {
                    for (int32_t j = 0; j < n_int; ++j) {
                        const uint32_t id = ids[j];
                        uint8_t* const obj = get_interest(&id);
                        if (obj == nullptr) {
                            need_barrier = true;
                            break;
                        }
                        const uint64_t sr_u = *reinterpret_cast<const uint64_t*>(obj + 0x18ULL);
                        const uint32_t id2 = *reinterpret_cast<const uint32_t*>(obj + 0x08ULL);
                        uint8_t* const rbx = (id2 == id) ? obj : get_interest(&id2);
                        if (rbx == nullptr || !CallVt1Bool(rbx)) {
                            need_barrier = true;
                            break;
                        }
                        for (int32_t k = 0; k < j; ++k) {
                            if (cur_sr[k] == sr_u) {
                                need_barrier = true;
                                break;
                            }
                        }
                        if (need_barrier) break;
                        const void* const st = *reinterpret_cast<const void* const*>(rbx + 0x28ULL);
                        const void* const desired = InlineLookupAiInterestMap(ai_map, sr_u, default_map_val);
                        if (st != desired) {
                            need_barrier = true;
                            break;
                        }
                        cur_sr[j] = sr_u;
                    }
                }
            }
            if (need_barrier) {
                barrier_idx = idx;
                break;
            }

            // Collect missing-interest queries for this AI in exact regions[] order
            if (ai_map_count > 0) {
                const uint32_t cid18 = *reinterpret_cast<const uint32_t*>(country + 0x18ULL);
                for (int32_t ri = 0; ri < n_regions; ++ri) {
                    const uint64_t sr_u = regions[ri];
                    const void* const desired = InlineLookupAiInterestMap(ai_map, sr_u, default_map_val);
                    if (desired == nullptr || desired == default_interest_state || !CallVt0Bool(desired)) {
                        continue;
                    }
                    bool already_has = false;
                    for (int32_t k = 0; k < n_int; ++k) {
                        if (cur_sr[k] == sr_u) {
                            already_has = true;
                            break;
                        }
                    }
                    if (!already_has) {
                        const SaiCandGroup* const grp = FindSaiCandGroup(desired);
                        queries.push_back(SaiPreScreenQuery{idx, cid18, ai, sr_u, desired, grp, 0u});
                    }
                }
            }
            seg_end = idx + 1;
        }

        // Process clean segment [seg_start, seg_end)
        int32_t committed_end = seg_end;
        const int32_t n_q = static_cast<int32_t>(queries.size());
        if (n_q > 0) {
            SaiPreScreenCtx wctx{queries.data(), key_region, key_desired, add_saved_fn, trig_valid_fn, sv_eval_fn};
            PdxParallelFor(n_q, 16, &SaiPreScreenWorker, &wctx);
            g_sai_par_batches.fetch_add(1, std::memory_order_relaxed);
            g_sai_par_queries.fetch_add(static_cast<uint64_t>(n_q), std::memory_order_relaxed);

            int32_t mutated_ai_idx = -1;
            uint64_t skipped_cnt = 0;
            uint64_t pos_hits_cnt = 0;
            for (int32_t qi = 0; qi < n_q; ++qi) {
                const auto& q = queries[static_cast<size_t>(qi)];
                if (mutated_ai_idx >= 0 && q.ai_idx != mutated_ai_idx) {
                    committed_end = mutated_ai_idx + 1;
                    break;
                }
                if (mutated_ai_idx < 0 && q.has_positive == 0u) {
                    ++skipped_cnt;
                    continue;
                }
                if (q.has_positive != 0u) {
                    ++pos_hits_cnt;
                }
                uint8_t* const cand = select_cand_fn(q.ai, q.sr, q.desired, rng_pair);
                if (cand == nullptr || !CallVt0Bool(cand)) {
                    continue;
                }
                // Mutating gamestate: execute exact create/refresh sequence and mark mutated_ai_idx
                uint32_t cid = *reinterpret_cast<const uint32_t*>(q.ai + 0x50ULL);
                uint8_t* const cur_c = get_country(&cid);
                uint32_t ex_id = 0xFFFFFFFFu;
                if (cur_c != nullptr) {
                    const uint32_t* const ids2 = *reinterpret_cast<const uint32_t* const*>(cur_c + 0x0460ULL);
                    const int32_t n2 = *reinterpret_cast<const int32_t*>(cur_c + 0x046CULL);
                    if (ids2 != nullptr && n2 > 0) {
                        for (int32_t k = 0; k < n2; ++k) {
                            uint32_t tid = ids2[k];
                            uint8_t* const tobj = get_interest(&tid);
                            if (tobj != nullptr && *reinterpret_cast<const uint64_t*>(tobj + 0x18ULL) == q.sr) {
                                ex_id = *reinterpret_cast<const uint32_t*>(tobj + 0x08ULL);
                                break;
                            }
                        }
                    }
                }
                uint8_t* const ex_obj = get_interest(&ex_id);
                if (ex_obj != nullptr && CallVt1Bool(ex_obj)) {
                    refresh_existing_fn(&ex_id);
                } else {
                    void* new_int = create_int_fn(gs_db + 0x5EB0ULL, &cid, q.sr, cand, q.desired);
                    register_int_fn(gs_db + 0x5F08ULL, &new_int);
                    attach_int_fn(new_int);
                    notify_int_fn(new_int, cand + 0x2B0ULL, new_int);
                }
                mutated_ai_idx = q.ai_idx;
            }
            if (mutated_ai_idx >= 0 && committed_end > mutated_ai_idx + 1) {
                committed_end = mutated_ai_idx + 1;
            }
            if (skipped_cnt > 0u) {
                g_sai_par_skipped.fetch_add(skipped_cnt, std::memory_order_relaxed);
            }
            if (pos_hits_cnt > 0u) {
                g_sai_par_pos_hits.fetch_add(pos_hits_cnt, std::memory_order_relaxed);
            }
        }

        // Count Call1/Call2 skips ONLY for countries actually committed in this segment
        if (committed_end > seg_start) {
            const uint64_t n_clean = static_cast<uint64_t>(committed_end - seg_start);
            g_sai_c1_skipped.fetch_add(n_clean, std::memory_order_relaxed);
            g_sai_c2_skipped.fetch_add(n_clean, std::memory_order_relaxed);
        }

        if (committed_end < seg_end) {
            // Early mutation stopped segment commit: re-scan from mutated_ai_idx + 1
            pos = committed_end;
            continue;
        }

        // If we stopped at a barrier country, execute it serially in exact original order
        if (barrier_idx >= 0) {
            uint8_t* const bai = ai_arr[barrier_idx];
            if ((bai[0x6CULL] | bai[0x84ULL] | bai[0x9CULL]) != 0u) {
                call1_fn(bai);
            } else {
                g_sai_c1_skipped.fetch_add(1, std::memory_order_relaxed);
            }
            if (HasSyncedAiCall2Work(bai)) {
                call2_fn(bai);
            } else {
                g_sai_c2_skipped.fetch_add(1, std::memory_order_relaxed);
            }
            call3_orig_fn(bai, rng_pair);
            pos = barrier_idx + 1;
        } else {
            pos = seg_end;
        }
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[10];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
    return 0;
}

void FastRecalcModKernel(uint8_t* ctx, const int32_t* range) {
    int32_t i = range[0];
    const int32_t end = range[1];
    if (i == end) return;
    const auto get_tls = reinterpret_cast<const uint8_t* (*)()>(g_host_base + kRvaRecalcModTlsGetFn);
    if ((get_tls()[0x38ULL] & 1u) != 0u) {
        g_orig_recalc_mod_kernel(ctx, range);
        return;
    }
    const uint32_t* const ids = *reinterpret_cast<const uint32_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x40ULL));
    const uint8_t* const* mgr_ptr = reinterpret_cast<const uint8_t* const*>(ctx + 0x48ULL);
    const auto recalc_node_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaRecalcModNodeFn);
    for (; i != end; ++i) {
        const uint32_t nid = ids[i];
        const uint32_t idx = nid & 0xFFFFFu;
        const uint8_t* const tbl_hdr = *mgr_ptr;
        if (idx < *reinterpret_cast<const uint32_t*>(tbl_hdr + 0x0CULL)) {
            const uint8_t* const slot = *reinterpret_cast<const uint8_t* const*>(tbl_hdr) +
                static_cast<size_t>(idx) * 24u;
            if (*reinterpret_cast<const uint32_t*>(slot) == nid) {
                uint8_t* const node = *reinterpret_cast<uint8_t* const*>(slot + 8);
                if (node != nullptr &&
                    *reinterpret_cast<const int32_t*>(node + 8) != -1 &&
                    node[0x58ULL] != 0u) {
                    recalc_node_fn(node);
                }
            }
        }
    }
}

// ============================================================================
// Phase M Part 6 (v17): Minimal Diagnostic VEH Crash RVA Logger
// ============================================================================
LONG CALLBACK V3OptCrashVeh(EXCEPTION_POINTERS* ep) {
    if (ep == nullptr || ep->ExceptionRecord == nullptr || ep->ContextRecord == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    const bool is_fatal =
        (code == EXCEPTION_ACCESS_VIOLATION) ||
        (code == EXCEPTION_ILLEGAL_INSTRUCTION) ||
        (code == EXCEPTION_STACK_OVERFLOW) ||
        (code == EXCEPTION_INT_DIVIDE_BY_ZERO) ||
        (code == EXCEPTION_PRIV_INSTRUCTION);
    if (!is_fatal) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (!g_log_dir.empty() && !g_crash_logged.test_and_set(std::memory_order_acq_rel)) {
        const uint64_t rip = static_cast<uint64_t>(ep->ContextRecord->Rip);
        const uint64_t exc_addr = reinterpret_cast<uint64_t>(ep->ExceptionRecord->ExceptionAddress);
        const uint64_t rva = (rip >= g_host_base && (rip - g_host_base) < g_host_size)
            ? (rip - g_host_base)
            : 0ULL;
        const uint64_t av_addr = (code == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2)
            ? static_cast<uint64_t>(ep->ExceptionRecord->ExceptionInformation[1])
            : 0ULL;
        const uint64_t av_rw = (code == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 1)
            ? static_cast<uint64_t>(ep->ExceptionRecord->ExceptionInformation[0])
            : 0ULL;
        char msg[512];
        const int n = std::snprintf(msg, sizeof(msg),
            "code=0x%08lX\nrip=0x%016llX\nrva=0x%08llX\nexc_addr=0x%016llX\nav_rw=%llu\nav_addr=0x%016llX\ntid=%lu\nfast_hooks_installed=%u\n",
            static_cast<unsigned long>(code),
            static_cast<unsigned long long>(rip),
            static_cast<unsigned long long>(rva),
            static_cast<unsigned long long>(exc_addr),
            static_cast<unsigned long long>(av_rw),
            static_cast<unsigned long long>(av_addr),
            static_cast<unsigned long>(GetCurrentThreadId()),
            static_cast<unsigned>(g_fast_hooks_installed.load(std::memory_order_relaxed)));
        if (n > 0) {
            wchar_t path_buf[MAX_PATH + 64]{};
            const size_t dlen = g_log_dir.size();
            if (dlen + 26u < (sizeof(path_buf) / sizeof(path_buf[0]))) {
                std::memcpy(path_buf, g_log_dir.c_str(), dlen * sizeof(wchar_t));
                static constexpr wchar_t kCrashFile[] = L"\\v3opt_proto_crash.txt";
                std::memcpy(path_buf + dlen, kCrashFile, sizeof(kCrashFile));
                HANDLE hf = CreateFileW(path_buf, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD written = 0;
                    WriteFile(hf, msg, static_cast<DWORD>(n), &written, nullptr);
                    CloseHandle(hf);
                }
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// ============================================================================
// Phase M Part 6 (v17) Bit 16: Pure PdxTaskManager::WakeWorkers 156-Lock Bug Fix
// Calls untouched host 0x03E1F700 / 0x03E1F5D0 (100% identical mutex/CV semantics).
// ============================================================================
void FastWakeWorkers(uint8_t* pool, int32_t n_wake) {
    auto* const vtls = GetV17Tls();
    ++vtls->pdx_wake_workers_calls;
    if (n_wake <= 0) return;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(pool + 0x18ULL);
    if (cnt <= 0) return;
    uint8_t* const base_s = *reinterpret_cast<uint8_t* const*>(pool);
    const auto wake_single_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaPdxWakeSingleFn);
    if (n_wake >= cnt) {
        for (int32_t i = 0; i < cnt; ++i) {
            wake_single_fn(base_s + static_cast<size_t>(i) * 0xA0u);
        }
        vtls->pdx_wake_bug_avoided += static_cast<uint64_t>(n_wake) * static_cast<uint64_t>(cnt);
        return;
    }
    const auto wake_one_or_all_fn = reinterpret_cast<void (*)(void*, int32_t)>(g_host_base + kRvaPdxWakeOneOrAllFn);
    for (int32_t k = 0; k < n_wake; ++k) {
        int32_t found = -1;
        for (int32_t i = 0; i < cnt; ++i) {
            if (base_s[static_cast<size_t>(i) * 0xA0u + 0x98u] == 1u) {
                found = i;
                break;
            }
        }
        if (found >= 0) {
            wake_single_fn(base_s + static_cast<size_t>(found) * 0xA0u);
        } else {
            wake_one_or_all_fn(pool, 1);
            if (k + 1 < n_wake) {
                vtls->pdx_wake_bug_avoided += static_cast<uint64_t>(n_wake - 1 - k) * static_cast<uint64_t>(cnt);
            }
            return;
        }
    }
}

// ============================================================================
// Phase M Part 6 (v17) Bit 17: Parallel CTickTask_UpdateAI::Prepare + FastAiBudgetLoopV17
// ============================================================================
constexpr uint64_t UaiRecipFactor(uint32_t d) noexcept {
    return d ? (0xFFFFFFFFFFFFFFFFULL / static_cast<uint64_t>(d) + 1ULL) : 0ULL;
}

constexpr std::array<uint64_t, 257> MakeUaiPeriodFactors() noexcept {
    std::array<uint64_t, 257> out{};
    for (uint32_t d = 1u; d <= 256u; ++d) {
        out[d] = UaiRecipFactor(d);
    }
    return out;
}

constexpr auto kUaiPeriodFactors = MakeUaiPeriodFactors();
constexpr uint64_t kUaiConstFactor[12] = {
    UaiRecipFactor(10u), UaiRecipFactor(20u), UaiRecipFactor(50u), UaiRecipFactor(4u),
    UaiRecipFactor(200u), 0ULL, 0ULL, 0ULL,
    UaiRecipFactor(100u), UaiRecipFactor(30u), 0ULL, UaiRecipFactor(5u)
};

__forceinline bool UaiDueFactor(int32_t index, uint64_t f) noexcept {
    const uint32_t u = static_cast<uint32_t>(index);
    const uint32_t s = 0u - (u >> 31u);
    const uint32_t mag = (u ^ s) - s;
    return static_cast<uint64_t>(mag) * f <= (f - 1ULL);
}

__forceinline bool UaiDuePeriod(int32_t index, int32_t period) noexcept {
    const uint32_t d = static_cast<uint32_t>(period);
    if (d - 1u < 256u) {
        return UaiDueFactor(index, kUaiPeriodFactors[d]);
    }
    return (period > 0) && ((index % period) == 0);
}

#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(64) UaiPerAiOut {
    std::vector<uint8_t*> tasks;
    std::vector<uint32_t> weights;
    uint64_t entries = 0;
    uint64_t const_hits = 0;
    uint64_t objref_hits = 0;
    uint64_t cid_hits = 0;
    uint64_t cid_misses = 0;
};
#pragma warning(pop)

struct UaiPrepWorkerCtx {
    uint8_t* const* active_ais = nullptr;
    UaiPerAiOut* per_ai = nullptr;
    int32_t tick_num = 0;
    const uint8_t* jump_tbl = nullptr;
    GetAiBudgetIntervalFn get_interval_fn = nullptr;
    const uint8_t* objref_db = nullptr;
    const uint8_t* objref_null = nullptr;
};

void UpdateAiPrepWorker(int32_t begin, int32_t end, void* raw_ctx) {
    auto* const w = reinterpret_cast<UaiPrepWorkerCtx*>(raw_ctx);
    const uint8_t* const objref_db = w->objref_db;
    const uint8_t* const objref_null = w->objref_null;
    const uint32_t objref_len = (objref_db != nullptr) ? *reinterpret_cast<const uint32_t*>(objref_db + 0x2CULL) : 0u;
    const uint8_t* const objref_arr = (objref_db != nullptr) ? *reinterpret_cast<const uint8_t* const*>(objref_db + 0x20ULL) : nullptr;

    for (int32_t i = begin; i < end; ++i) {
        uint8_t* const ai = w->active_ais[i];
        UaiPerAiOut& out = w->per_ai[i];
        out.tasks.clear();
        out.weights.clear();
        uint64_t l_entries = 0;
        uint64_t l_const = 0;
        uint64_t l_objref = 0;
        uint64_t l_cid_hits = 0;
        uint64_t l_cid_misses = 0;

        uint8_t* entry = *reinterpret_cast<uint8_t**>(ai + 0xF0ULL);
        const int64_t cnt = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(ai + 0xFCULL));
        if (cnt > 0 && entry != nullptr) {
            const uint32_t base_id = *reinterpret_cast<const uint32_t*>(ai + 0x50ULL);
            const uint32_t base_plus_tick = base_id + static_cast<uint32_t>(w->tick_num);
            uint32_t c5_ref_id = 0xFFFFFFFFu;
            uint8_t c5_flag = 0u;
            bool c5_valid = false;
            uint32_t c6_cid = 0xFFFFFFFFu;
            int32_t c6_val = 0;
            bool c6_valid = false;
            uint32_t c7_cid = 0xFFFFFFFFu;
            int32_t c7_val = 0;
            bool c7_valid = false;

            const uint32_t ucnt = static_cast<uint32_t>(cnt);
            for (uint32_t idx = 0u; idx < ucnt; ++idx, entry += 24) {
                ++l_entries;
                const int32_t num = static_cast<int32_t>(base_plus_tick + idx);
                bool due = false;
                const uint32_t tt = *reinterpret_cast<const uint32_t*>(entry + 0x0CULL);
                if (tt > 0x3Au) {
                    due = UaiDueFactor(num, kUaiConstFactor[0]);
                    ++l_const;
                } else {
                    const uint8_t jcase = w->jump_tbl[tt];
                    const uint64_t cf = (jcase < 12u) ? kUaiConstFactor[jcase] : 0ULL;
                    if (cf != 0ULL) {
                        due = UaiDueFactor(num, cf);
                        ++l_const;
                    } else if (jcase == 5u || jcase == 10u) {
                        if (objref_db != nullptr && objref_arr != nullptr) {
                            const uint8_t* const ai_obj = *reinterpret_cast<const uint8_t* const*>(entry + 0x10ULL);
                            const uint32_t ref_id = *reinterpret_cast<const uint32_t*>(ai_obj + 0x48ULL);
                            if (!c5_valid || ref_id != c5_ref_id) {
                                const uint32_t idx24 = ref_id & 0xFFFFFFu;
                                const uint8_t* obj = objref_null;
                                if (idx24 < objref_len) {
                                    const uint8_t* const slot = objref_arr + static_cast<size_t>(idx24) * 16u;
                                    const uint8_t* const ptr = *reinterpret_cast<const uint8_t* const*>(slot + 8);
                                    if (ptr != nullptr &&
                                        *reinterpret_cast<const uint32_t*>(slot + 4) == (ref_id & 0xFF000000u)) {
                                        obj = ptr;
                                    }
                                }
                                c5_flag = obj[0x1E1ULL];
                                c5_ref_id = ref_id;
                                c5_valid = true;
                            }
                            due = (c5_flag != 0u)
                                ? true
                                : UaiDueFactor(num, (jcase == 5u) ? kUaiPeriodFactors[30] : kUaiPeriodFactors[12]);
                            ++l_objref;
                        } else {
                            due = UaiDuePeriod(num, w->get_interval_fn(entry));
                        }
                    } else if (jcase == 6u) {
                        const uint8_t* const ai_obj = *reinterpret_cast<const uint8_t* const*>(entry + 0x10ULL);
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(ai_obj + 0x50ULL);
                        int32_t interval = 0;
                        if (c6_valid && cid == c6_cid) {
                            interval = c6_val;
                            ++l_cid_hits;
                        } else {
                            interval = w->get_interval_fn(entry);
                            c6_cid = cid;
                            c6_val = interval;
                            c6_valid = true;
                            ++l_cid_misses;
                        }
                        due = UaiDuePeriod(num, interval);
                    } else if (jcase == 7u) {
                        const uint8_t* const ai_obj = *reinterpret_cast<const uint8_t* const*>(entry + 0x10ULL);
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(ai_obj + 0x50ULL);
                        int32_t interval = 0;
                        if (c7_valid && cid == c7_cid) {
                            interval = c7_val;
                            ++l_cid_hits;
                        } else {
                            interval = w->get_interval_fn(entry);
                            c7_cid = cid;
                            c7_val = interval;
                            c7_valid = true;
                            ++l_cid_misses;
                        }
                        due = UaiDuePeriod(num, interval);
                    } else {
                        due = UaiDuePeriod(num, w->get_interval_fn(entry));
                    }
                }

                if (due) {
                    out.tasks.push_back(entry);
                    out.weights.push_back(*reinterpret_cast<const uint32_t*>(entry + 0x08ULL));
                }
            }
        }
        out.entries = l_entries;
        out.const_hits = l_const;
        out.objref_hits = l_objref;
        out.cid_hits = l_cid_hits;
        out.cid_misses = l_cid_misses;
    }
}

void FastAiBudgetLoopV17(uint8_t* ai, uint8_t* out_tasks, uint8_t* out_weights, int32_t tick_num) {
    uint8_t* entry = *reinterpret_cast<uint8_t**>(ai + 0xF0ULL);
    const int64_t count = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(ai + 0xFCULL));
    if (count <= 0 || entry == nullptr) return;

    const auto get_interval_fn = reinterpret_cast<GetAiBudgetIntervalFn>(g_host_base + kRvaGetAiBudgetIntervalFn);
    const auto* jump_tbl = reinterpret_cast<const uint8_t*>(g_host_base + kRvaAiBudgetJumpIndexTable);
    const float grow_factor = *reinterpret_cast<const float*>(g_host_base + kRvaAiBudgetGrowFloat);
    const auto swap_buf_fn = reinterpret_cast<void (*)(void*, void*, int32_t)>(g_host_base + kRvaAiBudgetSwapBufFn);
    const auto push_weight_fn = reinterpret_cast<void (*)(void*, const uint32_t*)>(g_host_base + kRvaAiBudgetPushWeightFn);
    const bool gs_ok = (*reinterpret_cast<const int32_t*>(g_host_base + kRvaS20C3GsFlagInt) != 0);
    const uint8_t* const objref_db = gs_ok ? *reinterpret_cast<const uint8_t* const*>(g_host_base + kRvaObjRef989430DbPtr) : nullptr;
    const uint8_t* const objref_null = gs_ok ? *reinterpret_cast<const uint8_t* const*>(g_host_base + kRvaObjRef989430NullPtr) : nullptr;
    const uint32_t objref_len = (objref_db != nullptr) ? *reinterpret_cast<const uint32_t*>(objref_db + 0x2CULL) : 0u;
    const uint8_t* const objref_arr = (objref_db != nullptr) ? *reinterpret_cast<const uint8_t* const*>(objref_db + 0x20ULL) : nullptr;

    const uint32_t base_id = *reinterpret_cast<const uint32_t*>(ai + 0x50ULL);
    const uint32_t base_plus_tick = base_id + static_cast<uint32_t>(tick_num);
    uint32_t c5_ref_id = 0xFFFFFFFFu;
    uint8_t c5_flag = 0u;
    bool c5_valid = false;
    uint32_t c6_cid = 0xFFFFFFFFu;
    int32_t c6_val = 0;
    bool c6_valid = false;
    uint32_t c7_cid = 0xFFFFFFFFu;
    int32_t c7_val = 0;
    bool c7_valid = false;
    uint64_t l_const = 0;
    uint64_t l_objref = 0;
    uint64_t l_cid_misses = 0;

    const uint32_t ucnt = static_cast<uint32_t>(count);
    for (uint32_t idx = 0u; idx < ucnt; ++idx, entry += 24) {
        const int32_t num = static_cast<int32_t>(base_plus_tick + idx);
        bool due = false;
        if (!gs_ok) {
            due = UaiDuePeriod(num, get_interval_fn(entry));
        } else {
            const uint32_t tt = *reinterpret_cast<const uint32_t*>(entry + 0x0CULL);
            if (tt > 0x3Au) {
                due = UaiDueFactor(num, kUaiConstFactor[0]);
                ++l_const;
            } else {
                const uint8_t jcase = jump_tbl[tt];
                const uint64_t cf = (jcase < 12u) ? kUaiConstFactor[jcase] : 0ULL;
                if (cf != 0ULL) {
                    due = UaiDueFactor(num, cf);
                    ++l_const;
                } else if (jcase == 5u || jcase == 10u) {
                    if (objref_db != nullptr && objref_arr != nullptr) {
                        const uint8_t* const ai_obj = *reinterpret_cast<const uint8_t* const*>(entry + 0x10ULL);
                        const uint32_t ref_id = *reinterpret_cast<const uint32_t*>(ai_obj + 0x48ULL);
                        if (!c5_valid || ref_id != c5_ref_id) {
                            const uint32_t idx24 = ref_id & 0xFFFFFFu;
                            const uint8_t* obj = objref_null;
                            if (idx24 < objref_len) {
                                const uint8_t* const slot = objref_arr + static_cast<size_t>(idx24) * 16u;
                                const uint8_t* const ptr = *reinterpret_cast<const uint8_t* const*>(slot + 8);
                                if (ptr != nullptr &&
                                    *reinterpret_cast<const uint32_t*>(slot + 4) == (ref_id & 0xFF000000u)) {
                                    obj = ptr;
                                }
                            }
                            c5_flag = obj[0x1E1ULL];
                            c5_ref_id = ref_id;
                            c5_valid = true;
                        }
                        due = (c5_flag != 0u)
                            ? true
                            : UaiDueFactor(num, (jcase == 5u) ? kUaiPeriodFactors[30] : kUaiPeriodFactors[12]);
                        ++l_objref;
                    } else {
                        due = UaiDuePeriod(num, get_interval_fn(entry));
                    }
                } else if (jcase == 6u) {
                    const uint8_t* const ai_obj = *reinterpret_cast<const uint8_t* const*>(entry + 0x10ULL);
                    const uint32_t cid = *reinterpret_cast<const uint32_t*>(ai_obj + 0x50ULL);
                    int32_t interval = 0;
                    if (c6_valid && cid == c6_cid) {
                        interval = c6_val;
                    } else {
                        interval = get_interval_fn(entry);
                        c6_cid = cid;
                        c6_val = interval;
                        c6_valid = true;
                        ++l_cid_misses;
                    }
                    due = UaiDuePeriod(num, interval);
                } else if (jcase == 7u) {
                    const uint8_t* const ai_obj = *reinterpret_cast<const uint8_t* const*>(entry + 0x10ULL);
                    const uint32_t cid = *reinterpret_cast<const uint32_t*>(ai_obj + 0x50ULL);
                    int32_t interval = 0;
                    if (c7_valid && cid == c7_cid) {
                        interval = c7_val;
                    } else {
                        interval = get_interval_fn(entry);
                        c7_cid = cid;
                        c7_val = interval;
                        c7_valid = true;
                        ++l_cid_misses;
                    }
                    due = UaiDuePeriod(num, interval);
                } else {
                    due = UaiDuePeriod(num, get_interval_fn(entry));
                }
            }
        }

        if (due) {
            const int32_t len = *reinterpret_cast<const int32_t*>(out_tasks + 0x0CULL);
            const int32_t cap = *reinterpret_cast<const int32_t*>(out_tasks + 0x08ULL);
            if (len != cap) {
                uint8_t** buf = *reinterpret_cast<uint8_t***>(out_tasks);
                buf[len] = entry;
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = len + 1;
            } else {
                const int32_t min_cap = len + 1;
                const int32_t grown_cap = static_cast<int32_t>(static_cast<float>(cap) * grow_factor);
                const int32_t new_cap = (min_cap < grown_cap) ? grown_cap : min_cap;
                void* alloc = *reinterpret_cast<void**>(out_tasks + 0x10ULL);
                const auto* alloc_vt = *reinterpret_cast<const uintptr_t* const*>(alloc);
                using AllocFn = void* (*)(void*, size_t, uint32_t);
                auto* new_buf = reinterpret_cast<uint8_t**>(
                    reinterpret_cast<AllocFn>(alloc_vt[1])(alloc, static_cast<size_t>(static_cast<uint32_t>(new_cap)) * 8u, 8u));
                new_buf[len] = entry;
                uint8_t** old_buf = *reinterpret_cast<uint8_t***>(out_tasks);
                if (len > 0) {
                    std::memcpy(new_buf, old_buf, static_cast<size_t>(len) * 8u);
                }
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = 0;
                swap_buf_fn(out_tasks, new_buf, new_cap);
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = len + 1;
            }
            const uint32_t w = *reinterpret_cast<const uint32_t*>(entry + 0x08ULL);
            push_weight_fn(out_weights, &w);
        }
    }

    g_uai_loop_v17_entries.fetch_add(static_cast<uint64_t>(ucnt), std::memory_order_relaxed);
    if (l_const != 0u) g_uai_loop_v17_const_hits.fetch_add(l_const, std::memory_order_relaxed);
    if (l_objref != 0u) g_uai_loop_v17_objref_hits.fetch_add(l_objref, std::memory_order_relaxed);
    if (l_cid_misses != 0u) g_uai_loop_v17_cid_misses.fetch_add(l_cid_misses, std::memory_order_relaxed);
}

uintptr_t FastUpdateAiPrepare(uintptr_t a0_task, uintptr_t a1_ctx, uintptr_t a2, uintptr_t a3) {
    if (*reinterpret_cast<const int32_t*>(g_host_base + kRvaS20C3GsFlagInt) == 0) {
        return g_orig_update_ai_prep(a0_task, a1_ctx, a2, a3);
    }

    uint8_t* const rsi = reinterpret_cast<uint8_t*>(a0_task);
    uint8_t* const ctx = reinterpret_cast<uint8_t*>(a1_ctx);
    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(ctx + 0x08ULL);
    const int32_t tick_num = *reinterpret_cast<const int32_t*>(gs + 0x08ULL) / 6;
    const uint8_t* const gs_db = *reinterpret_cast<const uint8_t* const*>(gs + 0x120ULL);
    uint8_t* const* const ai_arr = *reinterpret_cast<uint8_t* const* const*>(gs_db + 0x25F8ULL);
    const int32_t n_ai = *reinterpret_cast<const int32_t*>(gs_db + 0x2604ULL);
    const uint8_t allow_player_ai = gs_db[0x27F8ULL];
    const uint32_t player_map_len = *reinterpret_cast<const uint32_t*>(gs + 0xECULL);
    const uint32_t* const player_map = *reinterpret_cast<const uint32_t* const*>(gs + 0xE0ULL);

    static std::vector<uint8_t*> s_uai_active_ais;
    static std::vector<UaiPerAiOut> s_uai_per_ai;
    s_uai_active_ais.clear();
    if (n_ai > 0 && ai_arr != nullptr) {
        if (s_uai_active_ais.capacity() < static_cast<size_t>(n_ai)) {
            s_uai_active_ais.reserve(static_cast<size_t>(n_ai));
        }
        for (int32_t i = 0; i < n_ai; ++i) {
            uint8_t* const ai = ai_arr[i];
            if (ai[0x158ULL] == 0u) continue;
            const uint32_t cid_idx = (*reinterpret_cast<const uint32_t*>(ai + 0x50ULL)) & 0xFFFFFFu;
            const bool non_player = (cid_idx < player_map_len) && (player_map[cid_idx] == 0u);
            if (non_player || allow_player_ai != 0u) {
                s_uai_active_ais.push_back(ai);
            }
        }
    }

    const int32_t n_active = static_cast<int32_t>(s_uai_active_ais.size());
    if (n_active > 0) {
        if (s_uai_per_ai.size() < static_cast<size_t>(n_active)) {
            s_uai_per_ai.resize(static_cast<size_t>(n_active));
        }
        UaiPrepWorkerCtx wctx{};
        wctx.active_ais = s_uai_active_ais.data();
        wctx.per_ai = s_uai_per_ai.data();
        wctx.tick_num = tick_num;
        wctx.jump_tbl = reinterpret_cast<const uint8_t*>(g_host_base + kRvaAiBudgetJumpIndexTable);
        wctx.get_interval_fn = reinterpret_cast<GetAiBudgetIntervalFn>(g_host_base + kRvaGetAiBudgetIntervalFn);
        wctx.objref_db = *reinterpret_cast<const uint8_t* const*>(g_host_base + kRvaObjRef989430DbPtr);
        wctx.objref_null = *reinterpret_cast<const uint8_t* const*>(g_host_base + kRvaObjRef989430NullPtr);

        if (n_active > 8) {
            PdxParallelFor(n_active, 8, &UpdateAiPrepWorker, &wctx);
        } else {
            UpdateAiPrepWorker(0, n_active, &wctx);
        }

        int32_t total_added = 0;
        uint64_t sum_entries = 0, sum_const = 0, sum_objref = 0, sum_cid_h = 0, sum_cid_m = 0;
        for (int32_t i = 0; i < n_active; ++i) {
            const auto& o = s_uai_per_ai[static_cast<size_t>(i)];
            total_added += static_cast<int32_t>(o.tasks.size());
            sum_entries += o.entries;
            sum_const += o.const_hits;
            sum_objref += o.objref_hits;
            sum_cid_h += o.cid_hits;
            sum_cid_m += o.cid_misses;
        }
        g_uai_par_batches.fetch_add(1, std::memory_order_relaxed);
        g_uai_active_ais.fetch_add(static_cast<uint64_t>(n_active), std::memory_order_relaxed);
        g_uai_entries_total.fetch_add(sum_entries, std::memory_order_relaxed);
        g_uai_const_hits.fetch_add(sum_const, std::memory_order_relaxed);
        g_uai_objref_hits.fetch_add(sum_objref, std::memory_order_relaxed);
        g_uai_cid_cache_hits.fetch_add(sum_cid_h, std::memory_order_relaxed);
        g_uai_cid_cache_misses.fetch_add(sum_cid_m, std::memory_order_relaxed);

        if (total_added > 0) {
            uint8_t* const out_tasks = rsi + 0x10ULL;
            const int32_t base_tlen = *reinterpret_cast<const int32_t*>(out_tasks + 0x0CULL);
            const int32_t tcap = *reinterpret_cast<const int32_t*>(out_tasks + 0x08ULL);
            const int32_t need_tlen = base_tlen + total_added;
            if (need_tlen > tcap) {
                const float grow_factor = *reinterpret_cast<const float*>(g_host_base + kRvaAiBudgetGrowFloat);
                const int32_t grown = static_cast<int32_t>(static_cast<float>(tcap) * grow_factor);
                const int32_t new_cap = (need_tlen < grown) ? grown : need_tlen;
                void* alloc = *reinterpret_cast<void**>(out_tasks + 0x10ULL);
                const auto* alloc_vt = *reinterpret_cast<const uintptr_t* const*>(alloc);
                using AllocFn = void* (*)(void*, size_t, uint32_t);
                auto* new_buf = reinterpret_cast<uint8_t**>(
                    reinterpret_cast<AllocFn>(alloc_vt[1])(
                        alloc, static_cast<size_t>(static_cast<uint32_t>(new_cap)) * 8u, 8u));
                uint8_t** const old_buf = *reinterpret_cast<uint8_t***>(out_tasks);
                if (base_tlen > 0 && old_buf != nullptr) {
                    std::memcpy(new_buf, old_buf, static_cast<size_t>(base_tlen) * 8u);
                }
                *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = 0;
                const auto swap_buf_fn = reinterpret_cast<void (*)(void*, void*, int32_t)>(
                    g_host_base + kRvaAiBudgetSwapBufFn);
                swap_buf_fn(out_tasks, new_buf, new_cap);
            }
            uint8_t** tdst = *reinterpret_cast<uint8_t***>(out_tasks) + base_tlen;
            for (int32_t i = 0; i < n_active; ++i) {
                const auto& tv = s_uai_per_ai[static_cast<size_t>(i)].tasks;
                if (!tv.empty()) {
                    std::memcpy(tdst, tv.data(), tv.size() * sizeof(uint8_t*));
                    tdst += tv.size();
                }
            }
            *reinterpret_cast<int32_t*>(out_tasks + 0x0CULL) = need_tlen;

            uint8_t* const out_weights = rsi + 0x28ULL;
            const int32_t base_wlen = *reinterpret_cast<const int32_t*>(out_weights + 0x0CULL);
            const int32_t wcap = *reinterpret_cast<const int32_t*>(out_weights + 0x08ULL);
            const int32_t need_wlen = base_wlen + total_added;
            if (need_wlen <= wcap) {
                uint32_t* wdst = *reinterpret_cast<uint32_t**>(out_weights) + base_wlen;
                for (int32_t i = 0; i < n_active; ++i) {
                    const auto& wv = s_uai_per_ai[static_cast<size_t>(i)].weights;
                    if (!wv.empty()) {
                        std::memcpy(wdst, wv.data(), wv.size() * sizeof(uint32_t));
                        wdst += wv.size();
                    }
                }
                *reinterpret_cast<int32_t*>(out_weights + 0x0CULL) = need_wlen;
            } else {
                const auto push_weight_fn = reinterpret_cast<void (*)(void*, const uint32_t*)>(
                    g_host_base + kRvaAiBudgetPushWeightFn);
                for (int32_t i = 0; i < n_active; ++i) {
                    const auto& wv = s_uai_per_ai[static_cast<size_t>(i)].weights;
                    for (uint32_t wval : wv) {
                        push_weight_fn(out_weights, &wval);
                    }
                }
            }
        }
    }

    const int32_t r14d = *reinterpret_cast<const int32_t*>(rsi + 0x1CULL);
    if (*reinterpret_cast<const int32_t*>(rsi + 0x4CULL) < r14d) {
        const auto resize_fn = reinterpret_cast<void (*)(void*, int32_t)>(g_host_base + kRvaUpdateAiResizeFn);
        const auto init_vec_fn = reinterpret_cast<void (*)(void*)>(g_host_base + kRvaTopScopeInitVecFn);
        resize_fn(rsi + 0x40ULL, r14d);
        const int32_t old_len = *reinterpret_cast<const int32_t*>(rsi + 0x4CULL);
        const int32_t add_n = r14d - old_len;
        if (add_n > 0) {
            uint8_t* slot = *reinterpret_cast<uint8_t**>(rsi + 0x40ULL) + static_cast<size_t>(old_len) * 24u;
            for (int32_t k = 0; k < add_n; ++k, slot += 24) {
                std::memset(slot, 0, 24u);
                init_vec_fn(slot);
            }
        }
        *reinterpret_cast<int32_t*>(rsi + 0x4CULL) = r14d;
    }

    *reinterpret_cast<uint32_t*>(ctx) |= 3u;
    *reinterpret_cast<int32_t*>(ctx + 0x94ULL) = r14d;
    uint8_t* const w_ptr = *reinterpret_cast<uint8_t**>(rsi + 0x28ULL);
    const int64_t w_len = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(rsi + 0x34ULL));
    *reinterpret_cast<uint8_t**>(ctx + 0xA0ULL) = w_ptr;
    *reinterpret_cast<uint8_t**>(ctx + 0xA8ULL) = w_ptr + w_len * 4;
    if (ctx[0xB0ULL] == 0u) {
        ctx[0xB0ULL] = 1u;
    }

    struct alignas(8) UpdateAiExecBox {
        uint64_t vt;
        uint8_t* self_task;
        uint64_t pad[5];
        void* self_ptr;
    };
    static_assert(sizeof(UpdateAiExecBox) == 64, "UpdateAiExecBox must be 64 bytes");
    UpdateAiExecBox ebox{};
    ebox.vt = g_host_base + kRvaUpdateAiExecVtable;
    ebox.self_task = rsi;
    ebox.self_ptr = &ebox;
    const auto set_exec_fn = reinterpret_cast<void (*)(void*, void*)>(g_host_base + kRvaUpdateAiSetExecFn);
    set_exec_fn(&ebox, ctx + 0x50ULL);
    if (ebox.self_ptr != nullptr) {
        const auto* vt = *reinterpret_cast<const uintptr_t* const*>(ebox.self_ptr);
        reinterpret_cast<void (*)(void*, uint8_t)>(vt[4])(
            ebox.self_ptr, (ebox.self_ptr != &ebox) ? 1u : 0u);
    }
    return 0;
}

// ============================================================================
// Phase M Part 6 (v17) Bit 18: uac_stage5_par4 Read-Only Dirty Pre-Scan Filter
// ============================================================================
__forceinline uint32_t ReadObjEpoch(const uint8_t* obj, uint64_t arr_off, uint64_t len_off, uint32_t idx) noexcept {
    if (idx < *reinterpret_cast<const uint32_t*>(obj + len_off)) {
        return (*reinterpret_cast<const uint32_t* const*>(obj + arr_off))[idx];
    }
    return 1u;
}

__forceinline bool CallObjVt1Bool(uint8_t* obj) {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<bool (*)(void*)>(vt[1])(obj);
}

template <bool ProfileStats>
void FastUacStage5Impl(uint8_t force_flag) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    const int32_t f1 = *reinterpret_cast<const int32_t*>(g_host_base + kRvaS20C3GsFlagInt);
    const int32_t f2 = *reinterpret_cast<const int32_t*>(g_host_base + kRvaUac5GsFlag2Int);
    if (force_flag != 0u || (f1 != 2 && f2 != 1)) {
        g_orig_uac_stage5(force_flag);
    } else {
        const uint8_t* const app = *reinterpret_cast<const uint8_t* const*>(g_host_base + kRvaAppGlobalPtr);
        const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(app + 0x608ULL);
        uint8_t* const gs_db = *reinterpret_cast<uint8_t* const*>(gs + 0x120ULL);
        uint8_t* const state_vec = gs_db + 0x1C78ULL;
        uint8_t* const market_vec = gs_db + 0x0448ULL;

        using ObjGetFn = uint8_t* (*)(const void*);
        using Uac5CbFn = void (*)(uint8_t*, uint8_t);
        using Uac5ParFn = void (*)(const uint8_t*, const void*, void*);
        const auto get_state_fn = reinterpret_cast<ObjGetFn>(g_host_base + kRvaObjRefStateGetFn);
        const auto get_market_fn = reinterpret_cast<ObjGetFn>(g_host_base + kRvaObjRefMarketGetFn);
        const auto get_country_fn = reinterpret_cast<ObjGetFn>(g_host_base + kRvaGetCountryByIdFn);
        const auto par_state_fn = reinterpret_cast<Uac5ParFn>(g_host_base + kRvaUac5ParStateFn);
        const auto par_market_fn = reinterpret_cast<Uac5ParFn>(g_host_base + kRvaUac5ParMarketFn);
        const auto cb1_fn = reinterpret_cast<Uac5CbFn>(g_host_base + kRvaUac5Cb1Fn);
        const auto cb2_fn = reinterpret_cast<Uac5CbFn>(g_host_base + kRvaUac5Cb2Fn);
        const auto cb3_fn = reinterpret_cast<Uac5CbFn>(g_host_base + kRvaUac5Cb3Fn);
        const auto cb4_fn = reinterpret_cast<Uac5CbFn>(g_host_base + kRvaUac5Cb4Fn);

        static std::vector<uint8_t*> s_uac5_dirty;
        struct Uac5VecHdr {
            uint8_t** ptr;
            int32_t cap;
            int32_t len;
        };

        auto dispatch_dirty = [&](Uac5CbFn cb, Uac5ParFn par_fn) {
            const int32_t n_dirty = static_cast<int32_t>(s_uac5_dirty.size());
            if (n_dirty == 0) {
                g_uac5_stage_skips.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            g_uac5_dirty_items.fetch_add(static_cast<uint64_t>(n_dirty), std::memory_order_relaxed);
            if (n_dirty <= 1) {
                g_uac5_stage_serial.fetch_add(1, std::memory_order_relaxed);
                for (int32_t k = 0; k < n_dirty; ++k) {
                    cb(s_uac5_dirty[static_cast<size_t>(k)] + 0x18ULL, 0u);
                }
            } else {
                g_uac5_stage_par.fetch_add(1, std::memory_order_relaxed);
                Uac5VecHdr vh{ s_uac5_dirty.data(), n_dirty, n_dirty };
                uint8_t zflag = 0u;
                par_fn(&zflag, &vh, reinterpret_cast<void*>(cb));
            }
        };

        // Stage 1: CB1 on state_vec
        {
            s_uac5_dirty.clear();
            uint8_t* const* const ptr = *reinterpret_cast<uint8_t* const* const*>(state_vec);
            const int32_t len = *reinterpret_cast<const int32_t*>(state_vec + 0x0CULL);
            for (int32_t i = 0; i < len; ++i) {
                uint8_t* const raw = ptr[i];
                uint8_t* const item = raw + 0x18ULL;
                uint8_t* const state = get_state_fn(item + 8);
                if (!CallObjVt1Bool(state)) continue;
                bool dirty = false;
                if (ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x0CULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x10ULL) ||
                    ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x14ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x18ULL) ||
                    ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x24ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x28ULL) ||
                    ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x1CULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x20ULL)) {
                    dirty = true;
                } else {
                    const uint32_t cid_tmp = *reinterpret_cast<const uint32_t*>(state + 0xEB0ULL);
                    const uint8_t* const country = get_country_fn(&cid_tmp);
                    if (ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x2CULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x30ULL)) {
                        dirty = true;
                    }
                }
                if (dirty) s_uac5_dirty.push_back(raw);
            }
            dispatch_dirty(cb1_fn, par_state_fn);
        }

        // Stage 2: CB2 on market_vec
        {
            s_uac5_dirty.clear();
            uint8_t* const* const ptr = *reinterpret_cast<uint8_t* const* const*>(market_vec);
            const int32_t len = *reinterpret_cast<const int32_t*>(market_vec + 0x0CULL);
            for (int32_t i = 0; i < len; ++i) {
                uint8_t* const raw = ptr[i];
                uint8_t* const item = raw + 0x18ULL;
                uint8_t* const market = get_market_fn(item + 8);
                uint8_t* const country = get_country_fn(market + 0x848ULL);
                if (!CallObjVt1Bool(country + 0x10ULL)) continue;
                if (ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x0CULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x10ULL) ||
                    ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x14ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x18ULL) ||
                    ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x1CULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x20ULL)) {
                    s_uac5_dirty.push_back(raw);
                }
            }
            dispatch_dirty(cb2_fn, par_market_fn);
        }

        // Stage 3: CB3 on market_vec
        {
            s_uac5_dirty.clear();
            uint8_t* const* const ptr = *reinterpret_cast<uint8_t* const* const*>(market_vec);
            const int32_t len = *reinterpret_cast<const int32_t*>(market_vec + 0x0CULL);
            for (int32_t i = 0; i < len; ++i) {
                uint8_t* const raw = ptr[i];
                uint8_t* const item = raw + 0x18ULL;
                uint8_t* const market = get_market_fn(item + 8);
                if (!CallObjVt1Bool(market)) continue;
                uint8_t* const country = get_country_fn(market + 0x848ULL);
                if (!CallObjVt1Bool(country + 0x10ULL)) continue;
                if (ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x6C8ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x6CCULL) ||
                    ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x6D0ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x6D4ULL) ||
                    ReadObjEpoch(country, 0x750ULL, 0x75CULL, *reinterpret_cast<const uint32_t*>(item + 0x6D8ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x6DCULL)) {
                    s_uac5_dirty.push_back(raw);
                }
            }
            dispatch_dirty(cb3_fn, par_market_fn);
        }

        // Stage 4: CB4 on state_vec
        {
            s_uac5_dirty.clear();
            uint8_t* const* const ptr = *reinterpret_cast<uint8_t* const* const*>(state_vec);
            const int32_t len = *reinterpret_cast<const int32_t*>(state_vec + 0x0CULL);
            for (int32_t i = 0; i < len; ++i) {
                uint8_t* const raw = ptr[i];
                uint8_t* const item = raw + 0x18ULL;
                uint8_t* const state = get_state_fn(item + 8);
                if (!CallObjVt1Bool(state)) continue;
                if (ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x9B8ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x9BCULL) ||
                    ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x9C0ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x9C4ULL) ||
                    ReadObjEpoch(state, 0x1DE8ULL, 0x1DF4ULL, *reinterpret_cast<const uint32_t*>(item + 0x9C8ULL)) !=
                        *reinterpret_cast<const uint32_t*>(item + 0x9CCULL)) {
                    s_uac5_dirty.push_back(raw);
                }
            }
            dispatch_dirty(cb4_fn, par_state_fn);
        }
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[1];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
}

// ============================================================================
// Phase M Part 6 (v17) Bit 19: Zero-Atomic Ultra-Thin rf_guard_ctor/dtor
// ============================================================================
template <bool ProfileStats>
uint8_t* FastRenderFrameGuardCtorV17Impl(
    uint8_t* guard, uint8_t enabled, uint8_t check_min_ms, const void* name_sv) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    auto init_fast_guard_v17 = [&](uint8_t b3, int64_t ms_val) noexcept {
        guard[0] = 0u;
        guard[1] = *reinterpret_cast<const uint8_t*>(g_host_base + kRvaRfGuardStateByte);
        guard[2] = 0u;
        guard[3] = b3;
        *reinterpret_cast<int64_t*>(guard + 8) = ms_val;
        *reinterpret_cast<uint32_t*>(guard + 0x10ULL) = 3u;
        *reinterpret_cast<uint64_t*>(guard + 0x18ULL) = 0ULL;
        guard[0x48ULL] = 0u;
        guard[0x50ULL] = 0u;
        *reinterpret_cast<uint64_t*>(guard + 0x60ULL) = 0ULL;
        *reinterpret_cast<uint64_t*>(guard + 0x68ULL) = 15ULL;
    };

    uint8_t* ret = guard;
    if (enabled == 0u || *reinterpret_cast<const uint8_t*>(g_host_base + kRvaCvarRenderFrameByte) == 0u) {
        init_fast_guard_v17(0u, 0LL);
        ++GetV17Tls()->rf_guard_v17_fast_exits;
    } else {
        bool timer_fast_exit = false;
        if (check_min_ms != 0u) {
            const uint8_t* const timer = *reinterpret_cast<const uint8_t* const*>(
                g_host_base + kRvaRfGuardTimerGlobalPtr);
            if (timer != nullptr && timer[0x10ULL] == 0u) {
                const auto elapsed_fn = reinterpret_cast<double (*)(const void*)>(
                    g_host_base + kRvaRfGuardTimerElapsedFn);
                const double scale_ms = *reinterpret_cast<const double*>(
                    g_host_base + kRvaRfGuardMsScaleDouble);
                const int64_t ms = static_cast<int64_t>(elapsed_fn(timer) * scale_ms);
                const int64_t min_ms = static_cast<int64_t>(
                    *reinterpret_cast<const int32_t*>(g_host_base + kRvaCvarMinLockMsInt));
                if (ms < min_ms) {
                    init_fast_guard_v17(1u, ms);
                    ++GetV17Tls()->rf_guard_v17_timer_exits;
                    timer_fast_exit = true;
                }
            }
        }
        if (!timer_fast_exit) {
            ret = g_orig_rf_guard_ctor(guard, enabled, check_min_ms, name_sv);
        }
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[23];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
    return ret;
}

template <bool ProfileStats>
void FastRenderFrameGuardDtorV17Impl(uint8_t* guard) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    if (guard[0] != 0u || guard[0x48ULL] != 0u ||
        *reinterpret_cast<const uint64_t*>(guard + 0x68ULL) > 15ULL) {
        g_orig_rf_guard_dtor(guard);
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[24];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
}

// ============================================================================
// Phase M Part 6 (v17) Bit 20 Part B: RecalcModLayerPar Small-Batch Serial
// ============================================================================
template <bool ProfileStats>
uintptr_t FastRecalcModLayerParImpl(
    uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5) {
    if (a0 == 0u) {
        return g_orig_recalc_mod_layer_par(a0, a1, a2, a3, a4, a5);
    }

    const auto* desc = reinterpret_cast<const uint8_t*>(a0);
    const int32_t start = *reinterpret_cast<const int32_t*>(desc + 0x0CULL);
    const int32_t end = *reinterpret_cast<const int32_t*>(desc + 0x10ULL);
    const int32_t max_w = *reinterpret_cast<const int32_t*>(desc + 0x14ULL);
    const int32_t grain = *reinterpret_cast<const int32_t*>(desc + 0x18ULL);
    const int32_t mode = *reinterpret_cast<const int32_t*>(desc + 0x1CULL);
    const int32_t items = (end > start) ? (end - start) : 0;

    bool do_time = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    uintptr_t ret = 0;
    bool is_parallel = false;
    if (items <= 0) {
        if constexpr (ProfileStats) {
            if (do_time) {
                g_rml_calls.fetch_add(1, std::memory_order_relaxed);
                g_rml_zero_item_calls.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return 0;
    }

    int32_t tasks = 1;
    if (mode != 3) {
        tasks = (grain > 0) ? ((items + grain - 1) / grain) : 1;
        if (max_w < tasks) tasks = max_w;
    }

    if (items <= 3 || tasks <= 1) {
        const int32_t range[2] = { start, end };
        if (g_orig_recalc_mod_kernel != nullptr) {
            FastRecalcModKernel(reinterpret_cast<uint8_t*>(a1), range);
        } else {
            const auto kfn = reinterpret_cast<RecalcModKernelFn>(g_host_base + kRvaRecalcModKernelFn);
            kfn(reinterpret_cast<uint8_t*>(a1), range);
        }
        auto* const vtls = GetV17Tls();
        ++vtls->rml_small_serial_calls;
        vtls->rml_small_serial_items += static_cast<uint64_t>(items);
    } else {
        is_parallel = true;
        ret = g_orig_recalc_mod_layer_par(a0, a1, a2, a3, a4, a5);
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            g_rml_calls.fetch_add(1, std::memory_order_relaxed);
            g_rml_total_items.fetch_add(static_cast<uint64_t>(items), std::memory_order_relaxed);
            if (grain > 0) {
                const uint32_t gu = static_cast<uint32_t>(grain);
                uint32_t cur_min = g_rml_min_grain.load(std::memory_order_relaxed);
                while (gu < cur_min && !g_rml_min_grain.compare_exchange_weak(cur_min, gu, std::memory_order_relaxed)) {}
                uint32_t cur_max = g_rml_max_grain.load(std::memory_order_relaxed);
                while (gu > cur_max && !g_rml_max_grain.compare_exchange_weak(cur_max, gu, std::memory_order_relaxed)) {}
            }
            if (max_w > 0) {
                const uint32_t mwu = static_cast<uint32_t>(max_w);
                uint32_t cur_mw = g_rml_max_workers_seen.load(std::memory_order_relaxed);
                while (mwu > cur_mw && !g_rml_max_workers_seen.compare_exchange_weak(cur_mw, mwu, std::memory_order_relaxed)) {}
            }
            if (is_parallel) {
                g_rml_parallel_calls.fetch_add(1, std::memory_order_relaxed);
                g_rml_parallel_items.fetch_add(static_cast<uint64_t>(items), std::memory_order_relaxed);
                g_rml_parallel_qpc.fetch_add(dq, std::memory_order_relaxed);
                g_rml_parallel_cyc.fetch_add(dc, std::memory_order_relaxed);
            } else {
                if (mode == 3) {
                    g_rml_serial_mode3_calls.fetch_add(1, std::memory_order_relaxed);
                } else {
                    g_rml_serial_1task_calls.fetch_add(1, std::memory_order_relaxed);
                }
                g_rml_serial_items.fetch_add(static_cast<uint64_t>(items), std::memory_order_relaxed);
                g_rml_serial_qpc.fetch_add(dq, std::memory_order_relaxed);
                g_rml_serial_cyc.fetch_add(dc, std::memory_order_relaxed);
            }
        }
    }
    return ret;
}

template <size_t I>
uintptr_t MidnightXrayHook(
    uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5) {
    auto& s = g_xray_slots[I];
    const bool in_sim = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
        !g_near_run_until.load(std::memory_order_relaxed);
    if (!in_sim) {
        return s.orig(a0, a1, a2, a3, a4, a5);
    }
    const bool in_uac = (t_in_update_after_cmd > 0u);
    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = s.orig(a0, a1, a2, a3, a4, a5);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
    const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
    if (in_uac) {
        s.in_calls.fetch_add(1, std::memory_order_relaxed);
        s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
        s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
        uint64_t pm = s.in_max.load(std::memory_order_relaxed);
        while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
    } else {
        s.out_calls.fetch_add(1, std::memory_order_relaxed);
        s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
        s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
        uint64_t pm = s.out_max.load(std::memory_order_relaxed);
        while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
    }
    return ret;
}

template <size_t... Is>
constexpr auto MakeXrayHookTableImpl(std::index_sequence<Is...>) {
    return std::array<Generic6ArgFn, sizeof...(Is)>{ &MidnightXrayHook<Is>... };
}

constexpr auto kXrayHookTable = MakeXrayHookTableImpl(std::make_index_sequence<kNumMidnightXraySlots>{});

uintptr_t RecalcModLayerParHook(
    uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5) {
    const bool in_sim = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
        !g_near_run_until.load(std::memory_order_relaxed);
    if (!in_sim || a0 == 0u) {
        return g_orig_recalc_mod_layer_par(a0, a1, a2, a3, a4, a5);
    }

    const auto* desc = reinterpret_cast<const uint8_t*>(a0);
    const int32_t start = *reinterpret_cast<const int32_t*>(desc + 0x0CULL);
    const int32_t end = *reinterpret_cast<const int32_t*>(desc + 0x10ULL);
    const int32_t max_w = *reinterpret_cast<const int32_t*>(desc + 0x14ULL);
    const int32_t grain = *reinterpret_cast<const int32_t*>(desc + 0x18ULL);
    const int32_t mode = *reinterpret_cast<const int32_t*>(desc + 0x1CULL);
    const int32_t items = (end > start) ? (end - start) : 0;

    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = g_orig_recalc_mod_layer_par(a0, a1, a2, a3, a4, a5);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
    const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;

    g_rml_calls.fetch_add(1, std::memory_order_relaxed);
    if (items <= 0) {
        g_rml_zero_item_calls.fetch_add(1, std::memory_order_relaxed);
        return ret;
    }

    g_rml_total_items.fetch_add(static_cast<uint64_t>(items), std::memory_order_relaxed);
    if (grain > 0) {
        const uint32_t gu = static_cast<uint32_t>(grain);
        uint32_t cur_min = g_rml_min_grain.load(std::memory_order_relaxed);
        while (gu < cur_min && !g_rml_min_grain.compare_exchange_weak(cur_min, gu, std::memory_order_relaxed)) {}
        uint32_t cur_max = g_rml_max_grain.load(std::memory_order_relaxed);
        while (gu > cur_max && !g_rml_max_grain.compare_exchange_weak(cur_max, gu, std::memory_order_relaxed)) {}
    }
    if (max_w > 0) {
        const uint32_t mwu = static_cast<uint32_t>(max_w);
        uint32_t cur_mw = g_rml_max_workers_seen.load(std::memory_order_relaxed);
        while (mwu > cur_mw && !g_rml_max_workers_seen.compare_exchange_weak(cur_mw, mwu, std::memory_order_relaxed)) {}
    }

    bool is_parallel = false;
    if (mode == 3) {
        g_rml_serial_mode3_calls.fetch_add(1, std::memory_order_relaxed);
    } else {
        int32_t tasks = (grain > 0) ? ((items + grain - 1) / grain) : 1;
        if (max_w < tasks) tasks = max_w;
        if (tasks <= 1) {
            g_rml_serial_1task_calls.fetch_add(1, std::memory_order_relaxed);
        } else {
            is_parallel = true;
            g_rml_parallel_calls.fetch_add(1, std::memory_order_relaxed);
        }
    }

    if (is_parallel) {
        g_rml_parallel_items.fetch_add(static_cast<uint64_t>(items), std::memory_order_relaxed);
        g_rml_parallel_qpc.fetch_add(dq, std::memory_order_relaxed);
        g_rml_parallel_cyc.fetch_add(dc, std::memory_order_relaxed);
    } else {
        g_rml_serial_items.fetch_add(static_cast<uint64_t>(items), std::memory_order_relaxed);
        g_rml_serial_qpc.fetch_add(dq, std::memory_order_relaxed);
        g_rml_serial_cyc.fetch_add(dc, std::memory_order_relaxed);
    }
    return ret;
}

void ResolveVtableRttiName(uint32_t vt_rva, char* out, size_t out_cap) {
    if (vt_rva >= sizeof(uintptr_t) && vt_rva < g_host_size) {
        const auto* meta_ptr = reinterpret_cast<const uintptr_t*>(g_host_base + vt_rva - sizeof(uintptr_t));
        if (IsReadableMemory(meta_ptr, sizeof(uintptr_t))) {
            const uintptr_t col_va = *meta_ptr;
            if (col_va >= g_host_base && col_va + 24u < g_host_base + g_host_size) {
                const auto* col = reinterpret_cast<const uint32_t*>(col_va);
                if (IsReadableMemory(col, 24u) && col[0] == 1u) {
                    const uint32_t td_rva = col[3];
                    if (td_rva > 0u && td_rva + 32u < g_host_size) {
                        const char* name = reinterpret_cast<const char*>(g_host_base + td_rva + 16u);
                        if (IsReadableMemory(name, 4u) && name[0] == '.' && name[1] == '?') {
                            size_t len = 0;
                            while (len + 1u < out_cap && td_rva + 16u + len < g_host_size) {
                                const char ch = name[len];
                                if (ch == '\0') break;
                                out[len] = (ch == '"' || ch == ',' || ch == '\n' || ch == '\r') ? '_' : ch;
                                ++len;
                            }
                            out[len] = '\0';
                            if (len > 2u) return;
                        }
                    }
                }
            }
        }
    }
    std::snprintf(out, out_cap, "vt_0x%08X", vt_rva);
}

// ============================================================================
// Phase 18 (v18a1) Bit 21: FastUpdateAICommit (0x14165C660)
// ============================================================================
template <bool ProfileStats>
void FastUpdateAICommitImpl(uint8_t* r13, void*, const int32_t* range, uint8_t is_last) {
    int32_t idx = range[0];
    const int32_t end = range[1];
    if (idx != end) {
        using CanExecFn = uint8_t (*)(void*, uint32_t);
        using RtDynCastFn = void* (*)(void*, int32_t, const void*, const void*, int32_t);
        using NonGcmdExecFn = void (*)(void*);
        using GetTagFn = uint32_t (*)(void*);
        using ExecGameCmdFn = void (*)(void*, uint32_t, uint32_t);
        using DeleteObjFn = void (*)(void*, uint32_t);

        const auto rt_cast = reinterpret_cast<RtDynCastFn>(g_host_base + kRvaRtDynamicCastFn);
        const void* const src_td = reinterpret_cast<const void*>(g_host_base + kRvaRttiAiActionTd);
        const void* const dst_td = reinterpret_cast<const void*>(g_host_base + kRvaRttiGameCmdTd);
        const auto exec_game_cmd_fn = reinterpret_cast<ExecGameCmdFn>(g_host_base + kRvaExecuteGameCmdFn);
        const auto* p_flag1 = reinterpret_cast<const uint8_t*>(g_host_base + kRvaRfGuardFlag1Byte);
        const auto* p_flag2 = reinterpret_cast<const uint8_t*>(g_host_base + kRvaRfGuardFlag2Byte);
        const auto* p_cvar_rf = reinterpret_cast<const uint8_t*>(g_host_base + kRvaCvarRenderFrameByte);
        const auto rf_ctor = reinterpret_cast<RfGuardCtorFn>(g_host_base + kRvaTxnGuardCtor);
        const auto rf_dtor = reinterpret_cast<RfGuardDtorFn>(g_host_base + kRvaTxnGuardDtor);
        auto* const vtls = GetV17Tls();

        struct Sv19 {
            const void* ptr;
            uint32_t len;
            uint8_t pad[4];
        };
        const Sv19 rf_name{reinterpret_cast<const void*>(g_host_base + kRvaRfGuardNameStr), 0x13u, {0u, 0u, 0u, 0u}};

        const bool do_prof = ProfileStats &&
            (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);

        for (; idx != end; ++idx) {
            uint8_t* vec_base = *reinterpret_cast<uint8_t**>(r13 + 0x40ULL);
            uint8_t* vec_ptr = vec_base + static_cast<ptrdiff_t>(idx) * 24;
            const int32_t cnt = *reinterpret_cast<const int32_t*>(vec_ptr + 0x0CULL);
            if (cnt <= 0) {
                ++vtls->uai_commit_empty_vecs;
                continue;
            }
            void** const items = *reinterpret_cast<void***>(vec_ptr);
            for (int32_t j = 0; j < cnt; ++j) {
                void* const obj = items[j];
                if (obj == nullptr) continue;

                const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
                uint8_t ok = 0u;
                if constexpr (ProfileStats) {
                    LARGE_INTEGER t0{}, t1{};
                    if (do_prof) QueryPerformanceCounter(&t0);
                    ok = reinterpret_cast<CanExecFn>(vt[6])(obj, 0u);
                    if (do_prof) {
                        QueryPerformanceCounter(&t1);
                        ++g_uai_sub_prof.can_exec_calls;
                        if (t1.QuadPart > t0.QuadPart) {
                            g_uai_sub_prof.can_exec_qpc += static_cast<uint64_t>(t1.QuadPart - t0.QuadPart);
                        }
                    }
                } else {
                    ok = reinterpret_cast<CanExecFn>(vt[6])(obj, 0u);
                }
                if (ok == 0u) continue;

                void* const r14_obj = items[j];
                const uintptr_t vt_va = *reinterpret_cast<const uintptr_t*>(r14_obj);
                const size_t h = ((vt_va >> 4) * 2654435761ULL) & (kAiRttiCacheSize - 1u);
                void* game_cmd = nullptr;
                LARGE_INTEGER rt0{}, rt1{};
                if constexpr (ProfileStats) {
                    if (do_prof) QueryPerformanceCounter(&rt0);
                }
                if (t_ai_rtti_cache[h].vt == vt_va) {
                    const int64_t delta = t_ai_rtti_cache[h].delta;
                    if (delta != kAiRttiNullDelta) {
                        game_cmd = reinterpret_cast<void*>(
                            reinterpret_cast<uintptr_t>(r14_obj) + static_cast<ptrdiff_t>(delta));
                    }
                    ++vtls->uai_commit_rtti_hits;
                } else {
                    game_cmd = rt_cast(r14_obj, 0, src_td, dst_td, 0);
                    t_ai_rtti_cache[h].vt = vt_va;
                    t_ai_rtti_cache[h].delta = (game_cmd != nullptr)
                        ? static_cast<int64_t>(reinterpret_cast<uintptr_t>(game_cmd) - reinterpret_cast<uintptr_t>(r14_obj))
                        : kAiRttiNullDelta;
                    ++vtls->uai_commit_rtti_misses;
                }
                if constexpr (ProfileStats) {
                    if (do_prof) {
                        QueryPerformanceCounter(&rt1);
                        ++g_uai_sub_prof.rtti_calls;
                        if (rt1.QuadPart > rt0.QuadPart) {
                            g_uai_sub_prof.rtti_qpc += static_cast<uint64_t>(rt1.QuadPart - rt0.QuadPart);
                        }
                    }
                }

                const auto* r14_vt = *reinterpret_cast<const uintptr_t* const*>(r14_obj);
                if (game_cmd == nullptr) {
                    ++vtls->uai_commit_non_gcmd_calls;
                    if constexpr (ProfileStats) {
                        LARGE_INTEGER t0{}, t1{};
                        if (do_prof) QueryPerformanceCounter(&t0);
                        reinterpret_cast<NonGcmdExecFn>(r14_vt[7])(r14_obj);
                        if (do_prof) {
                            QueryPerformanceCounter(&t1);
                            const uint64_t dq = (t1.QuadPart > t0.QuadPart)
                                ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart)
                                : 0ULL;
                            ++g_uai_sub_prof.non_gcmd_calls;
                            g_uai_sub_prof.non_gcmd_qpc += dq;
                            const uint32_t vt_rva = (vt_va >= g_host_base && vt_va < g_host_base + g_host_size)
                                ? static_cast<uint32_t>(vt_va - g_host_base)
                                : 0u;
                            bool found = false;
                            for (size_t vi = 0; vi < g_uai_non_gcmd_vt_count; ++vi) {
                                if (g_uai_non_gcmd_vts[vi].vt_rva == vt_rva) {
                                    ++g_uai_non_gcmd_vts[vi].calls;
                                    g_uai_non_gcmd_vts[vi].qpc += dq;
                                    found = true;
                                    break;
                                }
                            }
                            if (!found && g_uai_non_gcmd_vt_count < kMaxUaiNonGcmdVts) {
                                auto& e = g_uai_non_gcmd_vts[g_uai_non_gcmd_vt_count++];
                                e.vt_rva = vt_rva;
                                e.calls = 1u;
                                e.qpc = dq;
                                ResolveVtableRttiName(vt_rva, e.name, sizeof(e.name));
                            }
                        }
                    } else {
                        reinterpret_cast<NonGcmdExecFn>(r14_vt[7])(r14_obj);
                    }
                } else {
                    ++vtls->uai_commit_gcmd_calls;
                    if constexpr (ProfileStats) {
                        LARGE_INTEGER t0{}, t1{};
                        if (do_prof) QueryPerformanceCounter(&t0);
                        const uint32_t tag = reinterpret_cast<GetTagFn>(r14_vt[9])(r14_obj);
                        exec_game_cmd_fn(game_cmd, tag, 1u);
                        if (do_prof) {
                            QueryPerformanceCounter(&t1);
                            ++g_uai_sub_prof.exec_gcmd_calls;
                            if (t1.QuadPart > t0.QuadPart) {
                                g_uai_sub_prof.exec_gcmd_qpc += static_cast<uint64_t>(t1.QuadPart - t0.QuadPart);
                            }
                        }
                    } else {
                        const uint32_t tag = reinterpret_cast<GetTagFn>(r14_vt[9])(r14_obj);
                        exec_game_cmd_fn(game_cmd, tag, 1u);
                    }
                }

                const uint8_t rf_en = (*p_flag1 != 0u && *p_flag2 != 0u) ? 1u : 0u;
                if (rf_en != 0u && *p_cvar_rf != 0u) {
                    alignas(16) uint8_t guard[0x78];
                    if constexpr (ProfileStats) {
                        LARGE_INTEGER t0{}, t1{};
                        if (do_prof) QueryPerformanceCounter(&t0);
                        rf_ctor(guard, 1u, 1u, &rf_name);
                        rf_dtor(guard);
                        if (do_prof) {
                            QueryPerformanceCounter(&t1);
                            ++g_uai_sub_prof.rf_guard_calls;
                            if (t1.QuadPart > t0.QuadPart) {
                                g_uai_sub_prof.rf_guard_qpc += static_cast<uint64_t>(t1.QuadPart - t0.QuadPart);
                            }
                        }
                    } else {
                        rf_ctor(guard, 1u, 1u, &rf_name);
                        rf_dtor(guard);
                    }
                } else {
                    ++vtls->uai_commit_rf_skipped;
                }
            }

            // Reload vector base and count exactly as original 0x14165C79D..0x14165C7D8
            vec_base = *reinterpret_cast<uint8_t**>(r13 + 0x40ULL);
            vec_ptr = vec_base + static_cast<ptrdiff_t>(idx) * 24;
            const int32_t del_cnt = *reinterpret_cast<const int32_t*>(vec_ptr + 0x0CULL);
            if (del_cnt > 0) {
                if constexpr (ProfileStats) {
                    LARGE_INTEGER t0{}, t1{};
                    if (do_prof) QueryPerformanceCounter(&t0);
                    for (int32_t j = 0; j < del_cnt; ++j) {
                        void** const cur_data = *reinterpret_cast<void***>(vec_ptr);
                        void* const del_obj = cur_data[j];
                        if (del_obj != nullptr) {
                            const auto* dvt = *reinterpret_cast<const uintptr_t* const*>(del_obj);
                            reinterpret_cast<DeleteObjFn>(dvt[0])(del_obj, 1u);
                        }
                    }
                    if (do_prof) {
                        QueryPerformanceCounter(&t1);
                        g_uai_sub_prof.delete_calls += static_cast<uint64_t>(del_cnt);
                        if (t1.QuadPart > t0.QuadPart) {
                            g_uai_sub_prof.delete_qpc += static_cast<uint64_t>(t1.QuadPart - t0.QuadPart);
                        }
                    }
                } else {
                    for (int32_t j = 0; j < del_cnt; ++j) {
                        void** const cur_data = *reinterpret_cast<void***>(vec_ptr);
                        void* const del_obj = cur_data[j];
                        if (del_obj != nullptr) {
                            const auto* dvt = *reinterpret_cast<const uintptr_t* const*>(del_obj);
                            reinterpret_cast<DeleteObjFn>(dvt[0])(del_obj, 1u);
                        }
                    }
                }
            }
            *reinterpret_cast<int32_t*>(vec_ptr + 0x0CULL) = 0;
        }
    }

    if (is_last != 0u) {
        *reinterpret_cast<int32_t*>(r13 + 0x1CULL) = 0;
        *reinterpret_cast<int32_t*>(r13 + 0x34ULL) = 0;
    }
}

// ============================================================================
// Phase 18 (v18a1) Bit 22: FastUpdatePopGrowthApply (0x140E6C580)
// ============================================================================
struct PopChangeRec {
    void* pop;          // +0x00
    void* field_08;     // +0x08
    int64_t amount;     // +0x10
    int32_t f18;        // +0x18
    int32_t pad1c;      // +0x1C
    int64_t f20;        // +0x20
    int32_t reason;     // +0x28
    int32_t pad2c;      // +0x2C
    void* state_ptr;    // +0x30
    uint64_t f38;       // +0x38
    uint64_t f40;       // +0x40
    int32_t f48;        // +0x48
    int32_t pad4c;      // +0x4C
    void* f50;          // +0x50
    uint64_t f58;       // +0x58
};
static_assert(sizeof(PopChangeRec) == 0x60, "PopChangeRec must be 0x60 bytes");
static_assert(offsetof(PopChangeRec, field_08) == 0x08, "PopChangeRec::field_08");
static_assert(offsetof(PopChangeRec, amount) == 0x10, "PopChangeRec::amount");
static_assert(offsetof(PopChangeRec, f18) == 0x18, "PopChangeRec::f18");
static_assert(offsetof(PopChangeRec, f20) == 0x20, "PopChangeRec::f20");
static_assert(offsetof(PopChangeRec, reason) == 0x28, "PopChangeRec::reason");
static_assert(offsetof(PopChangeRec, state_ptr) == 0x30, "PopChangeRec::state_ptr");
static_assert(offsetof(PopChangeRec, f48) == 0x48, "PopChangeRec::f48");
static_assert(offsetof(PopChangeRec, f50) == 0x50, "PopChangeRec::f50");
static_assert(offsetof(PopChangeRec, f58) == 0x58, "PopChangeRec::f58");

template <bool ProfileStats>
void FastUpdatePopGrowthApplyImpl(uint8_t* batch) {
    bool do_time = false;
    bool in_uac = false;
    LARGE_INTEGER t0{};
    ULONG64 c0 = 0;
    if constexpr (ProfileStats) {
        do_time = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
            !g_near_run_until.load(std::memory_order_relaxed);
        if (do_time) {
            in_uac = (t_in_update_after_cmd > 0u);
            QueryPerformanceCounter(&t0);
            QueryThreadCycleTime(GetCurrentThread(), &c0);
        }
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(batch + 0x0CULL);
    if (count > 0) {
        using GetByIdFn = uint8_t* (*)(const uint32_t*);
        using DeletePopFn = void (*)(uint8_t*, uint8_t*);
        using PopVoidFn = void (*)(uint8_t*);
        using ApplyDeltaFn = void (*)(uint8_t*, uint8_t*, void*);
        using RecordChangeFn = void (*)(uint8_t*, const PopChangeRec*);
        using DefHolderFn = uint8_t* (*)();
        using ErrLogFn = void (*)(const void*, uintptr_t, uintptr_t, uintptr_t, uintptr_t, const void*);

        const auto get_state_fn = reinterpret_cast<GetByIdFn>(g_host_base + kRvaPopGetStateByIdFn);
        const auto get_country_fn = reinterpret_cast<GetByIdFn>(g_host_base + kRvaPopGetCountryByIdFn);
        const auto delete_pop_fn = reinterpret_cast<DeletePopFn>(g_host_base + kRvaPopDeleteFn);
        const auto flag2_fn1 = reinterpret_cast<PopVoidFn>(g_host_base + kRvaPopFlag2Fn1);
        const auto flag2_fn2 = reinterpret_cast<PopVoidFn>(g_host_base + kRvaPopFlag2Fn2);
        const auto flag2_fn3 = reinterpret_cast<PopVoidFn>(g_host_base + kRvaPopFlag2Fn3);
        const auto apply_delta_fn = reinterpret_cast<ApplyDeltaFn>(g_host_base + kRvaPopApplyDeltaFn);
        const auto record_change_fn = reinterpret_cast<RecordChangeFn>(g_host_base + kRvaPopRecordChangeFn);
        const auto def_holder_fn = reinterpret_cast<DefHolderFn>(g_host_base + kRvaPopDefaultHolderFn);
        const auto err_log_fn = reinterpret_cast<ErrLogFn>(g_host_base + kRvaPopErrLogFn);
        const auto* p_flag1 = reinterpret_cast<const uint8_t*>(g_host_base + kRvaRfGuardFlag1Byte);
        const auto* p_flag2 = reinterpret_cast<const uint8_t*>(g_host_base + kRvaRfGuardFlag2Byte);
        const auto* p_cvar_rf = reinterpret_cast<const uint8_t*>(g_host_base + kRvaCvarRenderFrameByte);
        const auto rf_ctor = reinterpret_cast<RfGuardCtorFn>(g_host_base + kRvaTxnGuardCtor);
        const auto rf_dtor = reinterpret_cast<RfGuardDtorFn>(g_host_base + kRvaTxnGuardDtor);

        struct Sv19 {
            const void* ptr;
            uint32_t len;
            uint8_t pad[4];
        };
        const Sv19 rf_name{reinterpret_cast<const void*>(g_host_base + kRvaRfGuardNameStr), 0x13u, {0u, 0u, 0u, 0u}};

        // Stack-local Codex 2048-slot full-tag lookup caches (cleared per invocation, zero cross-tick state)
        uint32_t state_tags[2048]{};
        state_tags[0] = 1u;
        uint8_t* state_ptrs[2048];
        uint32_t country_tags[2048]{};
        country_tags[0] = 1u;
        uint8_t* country_ptrs[2048];

        uint64_t s_hits = 0u, s_misses = 0u;
        uint64_t c_hits = 0u, c_misses = 0u;
        uint64_t rf_skips = 0u;

        auto get_state = [&](uint32_t sid) -> uint8_t* {
            const uint32_t j = sid & 2047u;
            if (state_tags[j] != sid) {
                const uint32_t tmp = sid;
                state_ptrs[j] = get_state_fn(&tmp);
                state_tags[j] = sid;
                ++s_misses;
            } else {
                ++s_hits;
            }
            return state_ptrs[j];
        };

        auto get_country = [&](uint32_t cid) -> uint8_t* {
            const uint32_t j = cid & 2047u;
            if (country_tags[j] != cid) {
                const uint32_t tmp = cid;
                country_ptrs[j] = get_country_fn(&tmp);
                country_tags[j] = cid;
                ++c_misses;
            } else {
                ++c_hits;
            }
            return country_ptrs[j];
        };

        void* const def_f08 = *reinterpret_cast<void* const*>(g_host_base + kRvaPopDefField08Ptr);
        void* const def_state = *reinterpret_cast<void* const*>(g_host_base + kRvaPopDefStatePtr);
        void* const def_f50 = *reinterpret_cast<void* const*>(g_host_base + kRvaPopDefField50Ptr);

        for (int32_t i = 0; i < count; ++i) {
            const uint32_t* const flags_arr = *reinterpret_cast<const uint32_t* const*>(batch + 0x60ULL);
            uint8_t* const* const pops_arr = *reinterpret_cast<uint8_t* const* const*>(batch);
            uint8_t* const pop = pops_arr[i];
            const uint32_t fl = flags_arr[i];

            if ((fl & 4u) != 0u) {
                const uint32_t cid = *reinterpret_cast<const uint32_t*>(pop + 0x40ULL);
                uint8_t* const country = get_country(cid);
                if (CallVt1Bool(country)) {
                    delete_pop_fn(country, pop);
                } else {
                    err_log_fn(
                        reinterpret_cast<const void*>(g_host_base + kRvaPopErrMsg),
                        0u, 0u, 0u, 0u,
                        reinterpret_cast<const void*>(g_host_base + kRvaPopErrFlag));
                }
                continue;
            }

            if ((fl & 2u) != 0u) {
                flag2_fn1(pop);
                flag2_fn2(pop);
                flag2_fn3(pop);
            }

            uint8_t* const deltas_base = *reinterpret_cast<uint8_t**>(batch + 0x30ULL);
            uint8_t* const delta = deltas_base + static_cast<ptrdiff_t>(i) * 0x60;

            if ((fl & 1u) != 0u) {
                const int64_t sum = *reinterpret_cast<const int64_t*>(delta + 0x10ULL) +
                    *reinterpret_cast<const int64_t*>(delta + 0x18ULL);
                int64_t q = sum / 100000LL;
                if (sum < 0 && q * 100000LL != sum) {
                    --q;
                }
                const uint32_t sid = *reinterpret_cast<const uint32_t*>(pop + 0x44ULL);
                uint8_t* const state = get_state(sid);

                PopChangeRec rec{};
                rec.pop = pop;
                rec.field_08 = def_f08;
                rec.amount = q;
                rec.f18 = 0;
                rec.f20 = -1LL;
                rec.reason = 0;
                rec.state_ptr = state;
                rec.f48 = -1;
                rec.f50 = def_f50;

                if (CallVt1Bool(state + 8)) {
                    const uint8_t* const sf0 = *reinterpret_cast<const uint8_t* const*>(state + 0xF0ULL);
                    const uint8_t* const s168 = *reinterpret_cast<const uint8_t* const*>(sf0 + 0x168ULL);
                    const uint32_t bits = *reinterpret_cast<const uint32_t*>(s168 + 0x40ULL);
                    if (((bits >> 10u) & 1u) != 0u) {
                        rec.field_08 = *reinterpret_cast<void* const*>(sf0 + 0x4D8ULL);
                    } else {
                        rec.field_08 = *reinterpret_cast<void* const*>(g_host_base + kRvaPopDefField08Ptr);
                    }
                } else {
                    const uint8_t* const holder = def_holder_fn();
                    rec.field_08 = *reinterpret_cast<void* const*>(holder + 0xF60ULL);
                }

                const uint32_t cid = *reinterpret_cast<const uint32_t*>(pop + 0x40ULL);
                uint8_t* const country = get_country(cid);
                record_change_fn(country, &rec);
            }

            apply_delta_fn(pop, delta, nullptr);

            const uint8_t rf_en = (*p_flag1 != 0u && *p_flag2 != 0u) ? 1u : 0u;
            if (rf_en != 0u && *p_cvar_rf != 0u) {
                alignas(16) uint8_t guard[0x78];
                rf_ctor(guard, 1u, 1u, &rf_name);
                rf_dtor(guard);
            } else {
                ++rf_skips;
            }

            const uint8_t* const posts_base = *reinterpret_cast<const uint8_t* const*>(batch + 0x48ULL);
            const uint8_t* const post = posts_base + static_cast<ptrdiff_t>(i) * 0x20;
            *reinterpret_cast<uint32_t*>(pop + 0x4CULL) = *reinterpret_cast<const uint32_t*>(post + 0x08ULL);
            *reinterpret_cast<uint64_t*>(pop + 0x20ULL) = *reinterpret_cast<const uint64_t*>(post);

            const int64_t r14_val = *reinterpret_cast<const int64_t*>(post + 0x10ULL);
            const int64_t rdi_val = *reinterpret_cast<const int64_t*>(post + 0x18ULL);
            if (r14_val != 0LL || rdi_val != 0LL) {
                const int64_t mn = (r14_val < rdi_val) ? r14_val : rdi_val;
                if (mn > 0LL) {
                    const uint32_t sid = *reinterpret_cast<const uint32_t*>(pop + 0x44ULL);
                    const uint32_t cid = *reinterpret_cast<const uint32_t*>(pop + 0x40ULL);
                    PopChangeRec rec{};
                    rec.pop = pop;
                    rec.field_08 = def_f08;
                    rec.amount = mn;
                    rec.f18 = 0;
                    rec.f20 = -1LL;
                    rec.reason = 7;
                    rec.state_ptr = get_state(sid);
                    rec.f48 = *reinterpret_cast<const int32_t*>(pop + 0x4CULL);
                    rec.f50 = *reinterpret_cast<void* const*>(pop + 0x20ULL);
                    record_change_fn(get_country(cid), &rec);
                }
                const int64_t mx = (r14_val < rdi_val) ? rdi_val : r14_val;
                const int64_t diff = mx - mn;
                if (diff > 0LL) {
                    const uint32_t sid = *reinterpret_cast<const uint32_t*>(pop + 0x44ULL);
                    const uint32_t cid = *reinterpret_cast<const uint32_t*>(pop + 0x40ULL);
                    PopChangeRec rec{};
                    rec.pop = pop;
                    rec.field_08 = def_f08;
                    rec.amount = diff;
                    rec.f18 = 0;
                    rec.f20 = -1LL;
                    rec.reason = 7;
                    rec.state_ptr = get_state(sid);
                    rec.f48 = -1;
                    rec.f50 = def_f50;
                    if (rdi_val > r14_val) {
                        rec.f50 = *reinterpret_cast<void* const*>(pop + 0x20ULL);
                    } else {
                        rec.f48 = *reinterpret_cast<const int32_t*>(pop + 0x4CULL);
                    }
                    (void)def_state;
                    record_change_fn(get_country(cid), &rec);
                }
            }
        }

        auto* const vtls = GetV17Tls();
        vtls->pop_apply_state_hits += s_hits;
        vtls->pop_apply_state_misses += s_misses;
        vtls->pop_apply_country_hits += c_hits;
        vtls->pop_apply_country_misses += c_misses;
        vtls->pop_apply_rf_skipped += rf_skips;
    }

    if constexpr (ProfileStats) {
        if (do_time) {
            LARGE_INTEGER t1{};
            ULONG64 c1 = 0;
            QueryThreadCycleTime(GetCurrentThread(), &c1);
            QueryPerformanceCounter(&t1);
            const uint64_t dq = (t1.QuadPart > t0.QuadPart) ? static_cast<uint64_t>(t1.QuadPart - t0.QuadPart) : 0ULL;
            const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
            auto& s = g_xray_slots[11];
            if (in_uac) {
                s.in_calls.fetch_add(1, std::memory_order_relaxed);
                s.in_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.in_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.in_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.in_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            } else {
                s.out_calls.fetch_add(1, std::memory_order_relaxed);
                s.out_qpc.fetch_add(dq, std::memory_order_relaxed);
                s.out_cyc.fetch_add(dc, std::memory_order_relaxed);
                uint64_t pm = s.out_max.load(std::memory_order_relaxed);
                while (dq > pm && !s.out_max.compare_exchange_weak(pm, dq, std::memory_order_relaxed)) {}
            }
        }
    }
}

uintptr_t WriteGamestateCaptureHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    if (g_write_gs_fn1_rva.load(std::memory_order_relaxed) == 0u && a0 != 0u) {
        const auto* obj_slot = reinterpret_cast<const uintptr_t*>(a0 + 8u);
        if (IsReadableMemory(obj_slot, sizeof(uintptr_t)) && *obj_slot != 0u) {
            const auto* vt_slot = reinterpret_cast<const uintptr_t*>(*obj_slot);
            if (IsReadableMemory(vt_slot, sizeof(uintptr_t))) {
                const uintptr_t vt_va = *vt_slot;
                if (vt_va >= g_host_base && vt_va + 2u * sizeof(uintptr_t) < g_host_base + g_host_size) {
                    const auto* vt = reinterpret_cast<const uintptr_t*>(vt_va);
                    if (IsReadableMemory(vt, 2u * sizeof(uintptr_t))) {
                        g_write_gs_obj_vt_rva.store(static_cast<uint32_t>(vt_va - g_host_base), std::memory_order_relaxed);
                        const uintptr_t fn1_va = vt[1];
                        if (fn1_va >= g_host_base && fn1_va < g_host_base + g_host_size) {
                            g_write_gs_fn1_rva.store(static_cast<uint32_t>(fn1_va - g_host_base), std::memory_order_relaxed);
                        }
                    }
                }
            }
        }
    }
    return g_orig_write_gamestate(a0, a1, a2, a3);
}

uintptr_t ExecuteGameCommandProfileHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    uint32_t vt_rva = 0u;
    if (a0 != 0u) {
        const uintptr_t vt_va = *reinterpret_cast<const uintptr_t*>(a0);
        if (vt_va >= g_host_base && vt_va < g_host_base + g_host_size) {
            vt_rva = static_cast<uint32_t>(vt_va - g_host_base);
        }
    }
    const int32_t mode = static_cast<int32_t>(a2);

    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    ++t_in_exec_game_cmd;
    const uintptr_t ret = g_orig_exec_game_cmd(a0, a1, a2, a3);
    --t_in_exec_game_cmd;
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    if (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u && !g_near_run_until.load(std::memory_order_relaxed)) {
        const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
        const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
        const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
        const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
        g_exec_cmd_total_calls.fetch_add(1, std::memory_order_relaxed);
        g_exec_cmd_total_qpc.fetch_add(dq, std::memory_order_relaxed);

        AcquireSRWLockExclusive(&g_cmd_profile_srw);
        bool found = false;
        for (size_t i = 0; i < g_cmd_profile_count; ++i) {
            if (g_cmd_profile[i].vtable_rva == vt_rva && g_cmd_profile[i].mode == mode) {
                g_cmd_profile[i].calls += 1;
                g_cmd_profile[i].qpc_sum += dq;
                if (dq > g_cmd_profile[i].qpc_max) g_cmd_profile[i].qpc_max = dq;
                g_cmd_profile[i].cycles_sum += dc;
                found = true;
                break;
            }
        }
        if (!found) {
            if (g_cmd_profile_count < kMaxCmdProfileEntries) {
                auto& e = g_cmd_profile[g_cmd_profile_count++];
                e.vtable_rva = vt_rva;
                e.mode = mode;
                e.calls = 1;
                e.qpc_sum = dq;
                e.qpc_max = dq;
                e.cycles_sum = dc;
                ResolveVtableRttiName(vt_rva, e.name, sizeof(e.name));
            } else {
                g_exec_cmd_overflow_calls.fetch_add(1, std::memory_order_relaxed);
            }
        }
        ReleaseSRWLockExclusive(&g_cmd_profile_srw);
    }
    return ret;
}

uintptr_t UpdateAfterCmdProfileHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    ++t_in_update_after_cmd;
    const uintptr_t ret = g_orig_update_after_cmd(a0, a1, a2, a3);
    --t_in_update_after_cmd;
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    if (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u && !g_near_run_until.load(std::memory_order_relaxed)) {
        const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
        const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
        const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
        const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
        if (t_in_exec_game_cmd > 0u) {
            g_update_after_cmd_in_calls.fetch_add(1, std::memory_order_relaxed);
            g_update_after_cmd_in_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_update_after_cmd_in_cyc.fetch_add(dc, std::memory_order_relaxed);
        } else {
            g_update_after_cmd_out_calls.fetch_add(1, std::memory_order_relaxed);
            g_update_after_cmd_out_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_update_after_cmd_out_cyc.fetch_add(dc, std::memory_order_relaxed);
        }
    }
    return ret;
}

uintptr_t RecalcModWalkProfileHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = g_orig_recalc_mod_walk(a0, a1, a2, a3);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    if (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u && !g_near_run_until.load(std::memory_order_relaxed)) {
        const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
        const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
        const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
        const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;
        if (t_in_tick_cmd) {
            g_recalc_mod_tick_calls.fetch_add(1, std::memory_order_relaxed);
            g_recalc_mod_tick_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_recalc_mod_tick_cyc.fetch_add(dc, std::memory_order_relaxed);
        } else if (t_in_exec_game_cmd > 0u) {
            g_recalc_mod_cmd_calls.fetch_add(1, std::memory_order_relaxed);
            g_recalc_mod_cmd_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_recalc_mod_cmd_cyc.fetch_add(dc, std::memory_order_relaxed);
        } else {
            g_recalc_mod_other_calls.fetch_add(1, std::memory_order_relaxed);
            g_recalc_mod_other_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_recalc_mod_other_cyc.fetch_add(dc, std::memory_order_relaxed);
        }
    }
    return ret;
}

uintptr_t DagParHeadProfileHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    const int32_t slot_idx = t_cur_dag_slot_idx;
    if (!g_profile_dag_enabled || slot_idx < 0 || static_cast<size_t>(slot_idx) >= g_dag_slot_count) {
        return g_orig_dag_par_head(a0, a1, a2, a3);
    }
    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);
    const uintptr_t ret = g_orig_dag_par_head(a0, a1, a2, a3);
    QueryPerformanceCounter(&t1);
    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
    auto& slot = g_dag_slots[slot_idx];
    slot.par_calls.fetch_add(1, std::memory_order_relaxed);
    slot.par_qpc_sum.fetch_add(dq, std::memory_order_relaxed);
    if (t_cur_tick_step != 0u) {
        g_dag_task_hours.parallel(t_cur_tick_step, static_cast<size_t>(slot_idx), dq);
    }
    return ret;
}

uintptr_t DagRunnerProfileHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    uint32_t vt_rva = 0u;
    int32_t slot_idx = -1;
    if (a1 != 0u) {
        const uintptr_t vt_va = *reinterpret_cast<const uintptr_t*>(a1);
        if (vt_va >= g_host_base && vt_va < g_host_base + g_host_size) {
            vt_rva = static_cast<uint32_t>(vt_va - g_host_base);
            const size_t mask = kDagHashSize - 1u;
            size_t pos = (static_cast<size_t>(vt_rva) * 2654435761u) & mask;
            for (size_t step = 0; step < 64u; ++step) {
                const uint16_t entry = g_dag_vt_hash[(pos + step) & mask];
                if (entry == 0u) break;
                if (g_dag_slots[entry - 1u].vtable_rva == vt_rva) {
                    slot_idx = static_cast<int32_t>(entry - 1u);
                    break;
                }
            }
        }
    }

    const int32_t prev_slot_idx = t_cur_dag_slot_idx;
    t_cur_dag_slot_idx = slot_idx;
    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uintptr_t ret = g_orig_dag_runner(a0, a1, a2, a3);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);
    t_cur_dag_slot_idx = prev_slot_idx;

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t dq = (t1_u > t0_u) ? (t1_u - t0_u) : 0ULL;
    const uint64_t dc = (c1 >= c0) ? static_cast<uint64_t>(c1 - c0) : 0ULL;

    if (slot_idx >= 0) {
        auto& slot = g_dag_slots[slot_idx];
        slot.calls.fetch_add(1, std::memory_order_relaxed);
        slot.qpc_sum.fetch_add(dq, std::memory_order_relaxed);
        slot.cycles_sum.fetch_add(dc, std::memory_order_relaxed);
        uint64_t prev_max = slot.qpc_max.load(std::memory_order_relaxed);
        while (dq > prev_max && !slot.qpc_max.compare_exchange_weak(prev_max, dq, std::memory_order_relaxed)) {
        }
        if (t_cur_tick_step != 0u) {
            g_dag_task_hours.task(t_cur_tick_step, static_cast<size_t>(slot_idx), dq, dc);
        }
    } else {
        g_dag_unknown_calls.fetch_add(1, std::memory_order_relaxed);
        g_dag_unknown_qpc.fetch_add(dq, std::memory_order_relaxed);
    }
    return ret;
}

bool ZipAddCompressHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uint32_t method, int32_t level) {
    if (g_in_autosave_active.load(std::memory_order_relaxed)) {
        const uint32_t fh = g_fast_hooks_mask.load(std::memory_order_relaxed);
        if ((fh & 512u) != 0u && method == 8u) {
            method = 0u;
            g_autosave_zip_rewrites.fetch_add(1, std::memory_order_relaxed);
        } else if ((fh & 256u) != 0u && method == 8u && level > 1) {
            level = 1;
            g_autosave_zip_rewrites.fetch_add(1, std::memory_order_relaxed);
        }
    }
    g_autosave_zip_last_method.store(method, std::memory_order_relaxed);
    g_autosave_zip_last_level.store(level, std::memory_order_relaxed);

    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const bool ret = g_orig_zip_add_compress(a0, a1, a2, method, level);
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);

    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    if (t1_u > t0_u) {
        g_autosave_zip_qpc_sum.fetch_add(t1_u - t0_u, std::memory_order_relaxed);
    }
    if (c1 >= c0) {
        g_autosave_zip_cycles_sum.fetch_add(static_cast<uint64_t>(c1 - c0), std::memory_order_relaxed);
    }
    g_autosave_zip_calls.fetch_add(1, std::memory_order_relaxed);
    return ret;
}

size_t InstallAllTxnScopeHooks() {
    static constexpr uint8_t kSig46[46] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x41, 0x54, 0x41, 0x55,
        0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x30, 0x65, 0x48,
        0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x18,
        0x41, 0xBF, 0xB0, 0x86, 0x00, 0x00
    };
    static constexpr uint8_t kChk8B[6] = {0x43, 0x80, 0x7C, 0xF4, 0x20, 0x00};
    static constexpr uint8_t kChk148[4] = {0x48, 0x83, 0xC0, 0x18};

    size_t installed = 0;
    for (size_t r = 0; r < g_exec_range_count && g_txn_scope_count < kMaxTxnScopeSlots; ++r) {
        const uint64_t start = g_exec_ranges[r].start;
        const uint64_t end = g_exec_ranges[r].end;
        if (end <= start + 0x150ULL) continue;
        const uint64_t scan_end = end - 0x150ULL;
        for (uint64_t va = (start + 15ULL) & ~15ULL; va < scan_end && g_txn_scope_count < kMaxTxnScopeSlots; va += 16ULL) {
            const auto* p = reinterpret_cast<const uint8_t*>(va);
            if (p[0] != 0x48u || p[1] != 0x89u || p[2] != 0x5Cu || p[3] != 0x24u || p[4] != 0x08u) continue;
            if (std::memcmp(p, kSig46, sizeof(kSig46)) != 0) continue;
            if (p[0x84] != 0x4Cu || p[0x85] != 0x8Du || p[0x86] != 0x25u) continue;
            if (std::memcmp(p + 0x8B, kChk8B, sizeof(kChk8B)) != 0) continue;
            if (std::memcmp(p + 0x148, kChk148, sizeof(kChk148)) != 0) continue;

            int32_t disp = 0;
            std::memcpy(&disp, p + 0x87, sizeof(disp));
            const uint64_t table_va = (va + 0x8BULL) + static_cast<int64_t>(disp);
            if (table_va < g_host_base || table_va + 0x120ULL >= g_host_base + g_host_size) continue;

            const size_t slot_idx = g_txn_scope_count;
            void* tramp = nullptr;
            const uint64_t fn_rva = va - g_host_base;
            if (InstallInlinePatchWithTrampoline(
                    fn_rva, kSig46, 15u, reinterpret_cast<void*>(kTxnScopeThunks[slot_idx]), &tramp)) {
                g_txn_scope_slots[slot_idx].table_plus_18 = reinterpret_cast<uint8_t*>(table_va + 0x18ULL);
                g_txn_scope_slots[slot_idx].orig = reinterpret_cast<GetTxnScopeFn>(tramp);
                ++g_txn_scope_count;
                ++installed;
            }
        }
    }
    return installed;
}

int64_t* FastGetModifierValue(const uint8_t* map_self, int64_t* out_val, uint16_t key) {
    const uint8_t* table = *reinterpret_cast<const uint8_t* const*>(map_self + 0x08);
    const int64_t mask = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(map_self + 0x14));
    uint32_t h = (static_cast<uint32_t>(key & 0xFFu) ^ 0x811C9DC5u) * 0x01000193u;
    h = (h ^ static_cast<uint32_t>(key >> 8)) * 0x01000193u;
    const int64_t slot = static_cast<int64_t>(static_cast<int32_t>(h)) & mask;
    const uint8_t* entry = table + slot * 24;
    uint8_t dist = 1u;
    for (;;) {
        const uint8_t pd = entry[4];
        if (pd < dist || pd == 0xFFu) break;
        if (*reinterpret_cast<const uint16_t*>(entry + 8) == key) {
            *out_val = *reinterpret_cast<const int64_t*>(entry + 0x10);
            return out_val;
        }
        entry += 24;
        ++dist;
    }
    *out_val = *reinterpret_cast<const int64_t*>(g_host_base + kRvaModifierDefaultVal);
    return out_val;
}

bool FastCheckTriggerScope(const void* trig, const uint16_t* scope_obj) {
    struct U128 {
        uint64_t lo;
        uint64_t hi;
    };
    using GetScopeMaskFn = void (*)(const void*, U128*);
    U128 mask{0ULL, 0ULL};
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(trig);
    reinterpret_cast<GetScopeMaskFn>(vt[10])(trig, &mask);
    if ((mask.lo | mask.hi) == 0ULL) return true;
    const uint16_t st = *scope_obj;
    if (st == 0u) return false;
    const uint32_t bit = static_cast<uint32_t>(st - 1u);
    if (bit < 64u) return ((mask.lo >> bit) & 1ULL) != 0ULL;
    if (bit < 128u) return ((mask.hi >> (bit - 64u)) & 1ULL) != 0ULL;
    return false;
}

bool FastCheckTriggerAccess(const void* trig, uint16_t scope_type, uint8_t allowed_flags, uint32_t arg3) {
    struct AccessReq {
        uint64_t f0;
        uint32_t f8;
        uint32_t fC;
    };
    using GetAccessFn = void (*)(const void*, AccessReq*, uint16_t, uint32_t);
    AccessReq req{0ULL, arg3, 0u};
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(trig);
    reinterpret_cast<GetAccessFn>(vt[16])(trig, &req, scope_type, arg3);
    const uint8_t need = static_cast<uint8_t>(req.f0 & 0xFFu);
    if ((allowed_flags & need) == need) return true;
    g_trigger_access_fails.fetch_add(1, std::memory_order_relaxed);
    return false;
}

// ============================================================================
// Phase 19 (v19a) Bit 23: FastWriteMembersMulti (0x141473090 / 0x1414AF9E0 / 0x1407A43C0 / 0x141473680)
// ============================================================================
inline uint8_t* PdxAllocBytes(void* alloc, size_t bytes, uint32_t align) {
    if (alloc == nullptr || bytes == 0u) return nullptr;
    using AllocFn = void* (*)(void*, size_t, uint32_t);
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(alloc);
    return reinterpret_cast<uint8_t*>(reinterpret_cast<AllocFn>(vt[1])(alloc, bytes, align));
}

inline void PdxFreeBytes(void* alloc, void* ptr) {
    if (alloc == nullptr || ptr == nullptr) return;
    using FreeFn = void (*)(void*, void*);
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(alloc);
    reinterpret_cast<FreeFn>(vt[2])(alloc, ptr);
}

void InitSaveSectionPriors() {
    // Zero priors: save 1 runs in exact original order and learns true bit->bytes for subsequent saves
    for (size_t i = 0u; i < kMaxSaveSections; ++i) {
        g_save_sec_prev_bytes[i].store(0u, std::memory_order_relaxed);
    }
}

void WriteMembersMultiHook(void* ctx) {
    struct WmDepthGuard {
        WmDepthGuard() { ++t_wm_depth; }
        ~WmDepthGuard() { --t_wm_depth; }
    } depth_guard;

    if (t_wm_depth != 1 || ctx == nullptr) {
        g_orig_wm_multi(ctx);
        return;
    }
    const auto* ctx_bytes = reinterpret_cast<const uint8_t*>(ctx);
    const auto* mask_with_count = *reinterpret_cast<const uint8_t* const*>(ctx_bytes);
    const int32_t count = (mask_with_count != nullptr)
        ? *reinterpret_cast<const int32_t*>(mask_with_count + 0x10ULL)
        : 0;
    if (count <= 1 || count > static_cast<int32_t>(kMaxSaveSections)) {
        g_orig_wm_multi(ctx);
        return;
    }

    const uint32_t tid = static_cast<uint32_t>(GetCurrentThreadId());
    uint32_t expected_tid = 0u;
    if (!g_wm_active_tid.compare_exchange_strong(expected_tid, tid, std::memory_order_acq_rel)) {
        g_orig_wm_multi(ctx);
        return;
    }

    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    g_wm_perm_active.store(false, std::memory_order_release);
    g_wm_perm_sec_vec = nullptr;
    g_wm_perm_n = 0;
    g_wm_task_vec_ptr.store(nullptr, std::memory_order_release);
    g_wm_out_writer = *reinterpret_cast<uint8_t* const*>(ctx_bytes + 0x10ULL);
    g_wm_sections_vec_ptr = nullptr;
    g_wm_section_count = 0;
    g_wm_t0_qpc = static_cast<uint64_t>(t0.QuadPart);
    g_wm_t_workers_done_qpc = 0u;

    g_orig_wm_multi(ctx);

    QueryPerformanceCounter(&t1);
    const uint64_t end_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t start_u = g_wm_t0_qpc;
    const uint64_t done_u = g_wm_t_workers_done_qpc;

    g_wm_perm_active.store(false, std::memory_order_release);
    g_wm_task_vec_ptr.store(nullptr, std::memory_order_release);
    g_wm_perm_sec_vec = nullptr;
    g_wm_perm_n = 0;
    g_wm_out_writer = nullptr;
    g_wm_sections_vec_ptr = nullptr;
    g_wm_section_count = 0;
    g_wm_active_tid.store(0u, std::memory_order_release);

    g_wm_multi_calls.fetch_add(1u, std::memory_order_relaxed);
    if (end_u > start_u) {
        g_wm_total_qpc.fetch_add(end_u - start_u, std::memory_order_relaxed);
    }
    if (done_u > start_u && end_u >= done_u) {
        g_wm_workers_qpc.fetch_add(done_u - start_u, std::memory_order_relaxed);
        g_wm_concat_qpc.fetch_add(end_u - done_u, std::memory_order_relaxed);
    }
}

void WriteMembersParDispatchHook(
    void* task_obj, int32_t num_workers, uintptr_t r8, void* loc, void* task_mgr, int32_t prio_arg) {
    if (!g_wm_fast_enabled || task_obj == nullptr || t_wm_depth != 1 ||
        g_wm_active_tid.load(std::memory_order_acquire) != static_cast<uint32_t>(GetCurrentThreadId())) {
        g_orig_wm_par_dispatch(task_obj, num_workers, r8, loc, task_mgr, prio_arg);
        return;
    }

    auto* tobj = reinterpret_cast<uint8_t*>(task_obj);
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(tobj);
    if (vt == static_cast<uintptr_t>(g_host_base + kRvaWriteMembersTaskVtable)) {
        void* sec_vec_raw = *reinterpret_cast<void**>(tobj + 0x158ULL);
        const int32_t end_idx = *reinterpret_cast<const int32_t*>(tobj + 0x148ULL);
        if (sec_vec_raw != nullptr) {
            const auto* slots = *reinterpret_cast<const SaveSectionSlot* const*>(sec_vec_raw);
            const int32_t n = *reinterpret_cast<const int32_t*>(
                reinterpret_cast<const uint8_t*>(sec_vec_raw) + 0x0CULL);
            if (slots != nullptr && n > 1 && n <= static_cast<int32_t>(kMaxSaveSections) && n == end_idx) {
                g_wm_sections_vec_ptr = sec_vec_raw;
                g_wm_section_count = n;
                g_wm_task_vec_ptr.store(tobj + 0x08ULL, std::memory_order_release);

                // Keep slots[] completely untouched; build & verify bijective LPT index permutation
                uint8_t perm[kMaxSaveSections]{};
                for (int32_t i = 0; i < n; ++i) {
                    perm[i] = static_cast<uint8_t>(i);
                }
                std::sort(perm, perm + n, [&](uint8_t ia, uint8_t ib) {
                    const uint32_t ba = slots[ia].bit;
                    const uint32_t bb = slots[ib].bit;
                    const uint32_t sa = (ba < kMaxSaveSections)
                        ? g_save_sec_prev_bytes[ba].load(std::memory_order_relaxed) : 0u;
                    const uint32_t sb = (bb < kMaxSaveSections)
                        ? g_save_sec_prev_bytes[bb].load(std::memory_order_relaxed) : 0u;
                    if (sa != sb) return sa > sb;
                    return ia < ib;
                });

                bool seen[kMaxSaveSections]{};
                int32_t seen_cnt = 0;
                for (int32_t i = 0; i < n; ++i) {
                    const uint8_t p = perm[i];
                    if (static_cast<int32_t>(p) < n && !seen[p]) {
                        seen[p] = true;
                        ++seen_cnt;
                    }
                }
                if (seen_cnt == n) {
                    std::memcpy(g_wm_perm, perm, static_cast<size_t>(n));
                    g_wm_perm_sec_vec = sec_vec_raw;
                    g_wm_perm_n = n;
                    g_wm_perm_active.store(true, std::memory_order_release);
                } else {
                    g_wm_perm_active.store(false, std::memory_order_release);
                }

                // Upgrade from 6-thread BelowNormal pool (prio_arg=0, [task_mgr+0x908]) to 12-thread Normal pool (prio_arg=1, [task_mgr+0x648])
                if (task_mgr != nullptr) {
                    const int32_t normal_cnt = *reinterpret_cast<const int32_t*>(
                        reinterpret_cast<const uint8_t*>(task_mgr) + 0x648ULL) + 1;
                    const int32_t upgraded = (normal_cnt > n) ? n : normal_cnt;
                    if (upgraded > 1 && upgraded <= 32) {
                        *reinterpret_cast<int32_t*>(tobj + 0x14CULL) = upgraded;
                        *reinterpret_cast<int32_t*>(tobj + 0x154ULL) = 1;
                        num_workers = upgraded;
                        prio_arg = 1;
                        g_wm_normal_pool_upgrades.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
    }

    g_orig_wm_par_dispatch(task_obj, num_workers, r8, loc, task_mgr, prio_arg);
}

void WriteMembersTaskVecDtorHook(void* vec) {
    g_orig_wm_task_vec_dtor(vec);
    if (vec == nullptr || t_wm_depth != 1) {
        return;
    }
    if (g_wm_active_tid.load(std::memory_order_acquire) != static_cast<uint32_t>(GetCurrentThreadId())) {
        return;
    }
    if (vec != g_wm_task_vec_ptr.load(std::memory_order_acquire)) {
        return;
    }

    g_wm_task_vec_ptr.store(nullptr, std::memory_order_release);
    g_wm_perm_active.store(false, std::memory_order_release);

    LARGE_INTEGER td{};
    QueryPerformanceCounter(&td);
    g_wm_t_workers_done_qpc = static_cast<uint64_t>(td.QuadPart);

    const int32_t n = g_wm_section_count;
    if (g_wm_sections_vec_ptr == nullptr || n <= 1 || n > static_cast<int32_t>(kMaxSaveSections)) {
        return;
    }
    const auto* slots = *reinterpret_cast<const SaveSectionSlot* const*>(g_wm_sections_vec_ptr);
    if (slots == nullptr) {
        return;
    }

    // slots[] was never mutated; sum exact concat size and learn real per-section byte sizes for next month
    int64_t total_bytes = 0;
    for (int32_t k = 0; k < n; ++k) {
        if (slots[k].writer != nullptr) {
            const auto* arr = reinterpret_cast<const PdxByteArray*>(slots[k].writer);
            if (arr->size >= 0) {
                total_bytes += static_cast<int64_t>(arr->size);
                if (slots[k].bit < kMaxSaveSections) {
                    g_save_sec_prev_bytes[slots[k].bit].store(
                        static_cast<uint32_t>(arr->size), std::memory_order_relaxed);
                }
            }
        }
    }

    // Single-shot pre-reserve of output CMemoryStream CArray<uint8_t> to avoid ~15 realloc+memcpy on 84 MB concat
    if (g_wm_out_writer != nullptr && total_bytes > 0) {
        uint8_t* out_stream = *reinterpret_cast<uint8_t**>(g_wm_out_writer + 0x08ULL);
        if (out_stream != nullptr &&
            *reinterpret_cast<const uintptr_t*>(out_stream) == static_cast<uintptr_t>(g_host_base + kRvaMemStreamVtable)) {
            auto* out_arr = *reinterpret_cast<PdxByteArray**>(out_stream + 0x38ULL);
            if (out_arr != nullptr && out_arr->alloc != nullptr &&
                out_arr->size >= 0 && out_arr->size <= out_arr->cap &&
                (out_arr->size == 0 || out_arr->data != nullptr) &&
                static_cast<int64_t>(out_arr->size) + total_bytes <= (256LL << 20)) {
                const int64_t need = static_cast<int64_t>(out_arr->size) + total_bytes;
                if (need > static_cast<int64_t>(out_arr->cap)) {
                    const int32_t new_cap = static_cast<int32_t>(need + 65536LL);
                    uint8_t* mem = PdxAllocBytes(out_arr->alloc, static_cast<size_t>(new_cap), 8u);
                    if (mem != nullptr) {
                        if (out_arr->size > 0 && out_arr->data != nullptr) {
                            std::memcpy(mem, out_arr->data, static_cast<size_t>(out_arr->size));
                        }
                        if (out_arr->data != nullptr) {
                            PdxFreeBytes(out_arr->alloc, out_arr->data);
                        }
                        out_arr->data = mem;
                        out_arr->cap = new_cap;
                        g_wm_out_prereserves.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            }
        }
    }
}

void WriteMembersParWorkerHook(void* work_ctx) {
    if (!g_wm_fast_enabled || work_ctx == nullptr) {
        g_orig_wm_par_worker(work_ctx);
        return;
    }

    auto* wctx = reinterpret_cast<uint8_t*>(work_ctx);
    const int32_t end_idx = *reinterpret_cast<const int32_t*>(wctx + 0x18ULL);
    const int32_t grain = *reinterpret_cast<const int32_t*>(wctx + 0x20ULL);
    void* sec_vec = *reinterpret_cast<void* const*>(wctx + 0x28ULL);

    // Ownership gate: any foreign or nested call falls straight through to original worker
    const bool owned = g_wm_perm_active.load(std::memory_order_acquire) &&
        sec_vec != nullptr && sec_vec == g_wm_perm_sec_vec &&
        end_idx > 1 && end_idx == g_wm_perm_n && grain > 0;
    if (!owned) {
        g_orig_wm_par_worker(work_ctx);
        return;
    }

    using OpNewFn = void* (*)(size_t);
    using OpDelFn = void (*)(void*);
    using CArrayCtorFn = void (*)(void*);
    using MemStreamInitFn = void (*)(void*, void*, int32_t, int32_t, uint8_t);
    using MemStreamDtorFn = void (*)(void*);
    using WriteSingleSecFn = void (*)(void*, void*, void*);

    const auto host_new = reinterpret_cast<OpNewFn>(g_host_base + kRvaOpNew);
    const auto host_del = reinterpret_cast<OpDelFn>(g_host_base + kRvaOpDelete);
    const auto host_arr_ctor = reinterpret_cast<CArrayCtorFn>(g_host_base + kRvaCArrayByteCtor);
    const auto host_ms_init = reinterpret_cast<MemStreamInitFn>(g_host_base + kRvaMemStreamInit);
    const auto host_ms_dtor = reinterpret_cast<MemStreamDtorFn>(g_host_base + kRvaMemStreamDtor);
    const auto host_write_sec = reinterpret_cast<WriteSingleSecFn>(g_host_base + kRvaWriteSingleSectionFn);
    const auto host_serial_worker = reinterpret_cast<WmSerialWorkerFn>(g_host_base + kRvaWriteMembersSerialWorkerFn);
    const uintptr_t writer_vt = static_cast<uintptr_t>(g_host_base + kRvaCWriterVtable);
    const bool do_prof = g_profile_dag_enabled;

    auto* next_idx_atomic = reinterpret_cast<std::atomic<int32_t>*>(wctx);
    const auto* fmt_flag_ptr = *reinterpret_cast<const int32_t* const*>(wctx + 0x30ULL);
    const auto* bin_flag_ptr = *reinterpret_cast<const uint8_t* const*>(wctx + 0x38ULL);
    void* gs = *reinterpret_cast<void* const*>(wctx + 0x40ULL);

    for (;;) {
        const int32_t b_idx = next_idx_atomic->fetch_add(grain, std::memory_order_acq_rel);
        if (b_idx >= end_idx) break;
        const int32_t e_idx = (b_idx + grain < end_idx) ? (b_idx + grain) : end_idx;

        for (int32_t idx = b_idx; idx < e_idx; ++idx) {
            const int32_t mapped_idx = static_cast<int32_t>(g_wm_perm[idx]);
            auto* slot = (*reinterpret_cast<SaveSectionSlot**>(sec_vec)) + mapped_idx;
            const int32_t fmt_flag = *fmt_flag_ptr;
            const uint8_t bin_flag = *bin_flag_ptr;

            auto* w = reinterpret_cast<uint8_t*>(host_new(0x88u));
            if (w == nullptr) {
                void* sctx[4] = {
                    sec_vec,
                    const_cast<int32_t*>(fmt_flag_ptr),
                    const_cast<uint8_t*>(bin_flag_ptr),
                    gs
                };
                int32_t one[2] = {mapped_idx, mapped_idx + 1};
                host_serial_worker(sctx, one);
                continue;
            }
            host_arr_ctor(w);
            host_ms_init(w + 0x18ULL, w, fmt_flag, 1, 0u);

            if (slot->bit < kMaxSaveSections) {
                const uint32_t prev = g_save_sec_prev_bytes[slot->bit].load(std::memory_order_relaxed);
                if (prev >= 65536u && prev <= (64u << 20)) {
                    auto* arr = reinterpret_cast<PdxByteArray*>(w);
                    if (arr->data == nullptr && arr->cap == 0 && arr->size == 0 && arr->alloc != nullptr) {
                        const uint32_t rcap = prev + 65536u;
                        uint8_t* mem = PdxAllocBytes(arr->alloc, static_cast<size_t>(rcap), 8u);
                        if (mem != nullptr) {
                            arr->data = mem;
                            arr->cap = static_cast<int32_t>(rcap);
                            g_wm_sec_prereserves.fetch_add(1u, std::memory_order_relaxed);
                        }
                    }
                }
            }

            *reinterpret_cast<uintptr_t*>(w + 0x70ULL) = writer_vt;
            *reinterpret_cast<void**>(w + 0x78ULL) = w + 0x18ULL;
            *reinterpret_cast<int32_t*>(w + 0x80ULL) = 0;
            *reinterpret_cast<uint8_t*>(w + 0x84ULL) =
                (*reinterpret_cast<const int32_t*>(w + 0x28ULL) == 0) ? 1u : 0u;
            *reinterpret_cast<uint8_t*>(w + 0x85ULL) = 0u;
            *reinterpret_cast<uint8_t*>(w + 0x86ULL) = bin_flag;

            uint8_t* old_w = slot->writer;
            if (old_w != nullptr) {
                *reinterpret_cast<uintptr_t*>(old_w + 0x70ULL) = writer_vt;
                uint8_t* old_strm = *reinterpret_cast<uint8_t**>(old_w + 0x78ULL);
                if (old_strm != nullptr && *reinterpret_cast<const uint8_t*>(old_w + 0x85ULL) != 0u) {
                    const auto* svt = *reinterpret_cast<const uintptr_t* const*>(old_strm);
                    reinterpret_cast<void (*)(void*, uint32_t)>(svt[0])(old_strm, 1u);
                }
                host_ms_dtor(old_w + 0x18ULL);
                auto* old_arr = reinterpret_cast<PdxByteArray*>(old_w);
                if (old_arr->data != nullptr) {
                    old_arr->size = 0;
                    PdxFreeBytes(old_arr->alloc, old_arr->data);
                    old_arr->data = nullptr;
                    old_arr->cap = 0;
                }
                host_del(old_w);
            }
            slot->writer = w;

            struct SingleBitMask {
                uint64_t words[2];
                int32_t count;
                int32_t pad;
            };
            SingleBitMask sm{{0ULL, 0ULL}, 1, 0};
            const uint32_t b = slot->bit;
            if (b < 128u) {
                sm.words[b >> 6] = (1ULL << (b & 63u));
            }

            LARGE_INTEGER st0{}, st1{};
            if (do_prof) QueryPerformanceCounter(&st0);
            host_write_sec(gs, w + 0x70ULL, &sm);
            if (do_prof && b < kMaxSaveSections) {
                QueryPerformanceCounter(&st1);
                const uint64_t dt = (st1.QuadPart > st0.QuadPart)
                    ? static_cast<uint64_t>(st1.QuadPart - st0.QuadPart)
                    : 0ULL;
                const auto* arr = reinterpret_cast<const PdxByteArray*>(w);
                const uint64_t sz = (arr->size > 0) ? static_cast<uint64_t>(arr->size) : 0ULL;
                auto& st = g_save_sec_stats[b];
                st.calls.fetch_add(1u, std::memory_order_relaxed);
                st.qpc_sum.fetch_add(dt, std::memory_order_relaxed);
                uint64_t prev_m = st.qpc_max.load(std::memory_order_relaxed);
                while (dt > prev_m && !st.qpc_max.compare_exchange_weak(prev_m, dt, std::memory_order_relaxed)) {}
                st.total_bytes.fetch_add(sz, std::memory_order_relaxed);
                st.last_bytes.store(sz, std::memory_order_relaxed);
            }
        }
    }
}

uintptr_t MainLockCaller0Hook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    if (g_profile_cmds_enabled &&
        g_main_lock_ui_obj_vt_rva.load(std::memory_order_relaxed) == 0u && a0 != 0u) {
        const auto* self = reinterpret_cast<const uint8_t*>(a0);
        if (IsReadableMemory(self + 0x20ULL, sizeof(uintptr_t))) {
            const uintptr_t ui_obj = *reinterpret_cast<const uintptr_t*>(self + 0x20ULL);
            if (ui_obj != 0u && IsReadableMemory(reinterpret_cast<const void*>(ui_obj), sizeof(uintptr_t))) {
                const uintptr_t vt_va = *reinterpret_cast<const uintptr_t*>(ui_obj);
                if (vt_va >= g_host_base && vt_va < g_host_base + g_host_size &&
                    IsReadableMemory(reinterpret_cast<const void*>(vt_va), 3u * sizeof(uintptr_t))) {
                    g_main_lock_ui_obj_vt_rva.store(
                        static_cast<uint32_t>(vt_va - g_host_base), std::memory_order_relaxed);
                    const uintptr_t fn2_va = reinterpret_cast<const uintptr_t*>(vt_va)[2];
                    if (fn2_va >= g_host_base && fn2_va < g_host_base + g_host_size) {
                        g_main_lock_ui_fn2_rva.store(
                            static_cast<uint32_t>(fn2_va - g_host_base), std::memory_order_relaxed);
                    }
                }
            }
        }
    }
    const uint32_t skip_ms = g_main_lock_skip_ms.load(std::memory_order_relaxed);
    if (skip_ms == 0u) {
        return g_orig_main_lock_caller0(a0, a1, a2, a3);
    }
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    const uint64_t now_u = static_cast<uint64_t>(now.QuadPart);
    const bool should_coalesce = !g_near_run_until.load(std::memory_order_relaxed) &&
        ((g_main_lock_skip_mode.load(std::memory_order_relaxed) >= 1u)
            ? IsUnpausedSpeed5Ingame()
            : g_speed5_burst_active.load(std::memory_order_relaxed));
    if (should_coalesce) {
        const uint32_t sim_tid = g_tick_cmd_tid.load(std::memory_order_relaxed);
        if (sim_tid != 0u && static_cast<uint32_t>(GetCurrentThreadId()) != sim_tid) {
            const uint64_t last_u = g_main_lock_last_run_qpc.load(std::memory_order_relaxed);
            if (last_u != 0u && now_u > last_u && (now_u - last_u) < g_main_lock_skip_qpc) {
                g_main_lock_skips.fetch_add(1, std::memory_order_relaxed);
                Sleep(16);
                return 0;
            }
        }
    }
    g_main_lock_last_run_qpc.store(now_u, std::memory_order_relaxed);
    g_main_lock_runs.fetch_add(1, std::memory_order_relaxed);
    return g_orig_main_lock_caller0(a0, a1, a2, a3);
}

uintptr_t AppLockAcquireHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    const uintptr_t ret = g_orig_app_lock_acq(a0, a1, a2, a3);
    if (g_tick_first_qpc.load(std::memory_order_relaxed) != 0) {
        LARGE_INTEGER t0{};
        ULONG64 c0 = 0;
        QueryPerformanceCounter(&t0);
        QueryThreadCycleTime(GetCurrentThread(), &c0);
        t_gslock_enter_qpc = static_cast<uint64_t>(t0.QuadPart);
        t_gslock_enter_cyc = static_cast<uint64_t>(c0);
        t_gslock_caller0 = 0;
        t_gslock_caller1 = 0;

        const uint32_t sim_tid = g_tick_cmd_tid.load(std::memory_order_relaxed);
        if (sim_tid != 0u && static_cast<uint32_t>(GetCurrentThreadId()) != sim_tid) {
            void* frames[8]{};
            const USHORT n = CaptureStackBackTrace(1, 8, frames, nullptr);
            uint32_t f0 = 0, f1 = 0;
            for (USHORT i = 0; i < n; ++i) {
                const uint64_t va = reinterpret_cast<uint64_t>(frames[i]);
                if (va >= g_host_base && va < g_host_base + g_host_size) {
                    const uint32_t rva = static_cast<uint32_t>(va - g_host_base);
                    if (rva >= 0x036AF600u && rva < 0x036AFC00u) continue;
                    if (f0 == 0u) {
                        f0 = rva;
                    } else {
                        f1 = rva;
                        break;
                    }
                }
            }
            t_gslock_caller0 = f0;
            t_gslock_caller1 = f1;
        }
    }
    return ret;
}

uintptr_t AppLockReleaseHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    if (t_gslock_enter_qpc != 0) {
        LARGE_INTEGER t1{};
        ULONG64 c1 = 0;
        QueryThreadCycleTime(GetCurrentThread(), &c1);
        QueryPerformanceCounter(&t1);
        const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
        const uint64_t c1_u = static_cast<uint64_t>(c1);
        const uint64_t dq = (t1_u > t_gslock_enter_qpc) ? (t1_u - t_gslock_enter_qpc) : 0ULL;
        const uint64_t dc = (c1_u >= t_gslock_enter_cyc) ? (c1_u - t_gslock_enter_cyc) : 0ULL;
        t_gslock_enter_qpc = 0;
        t_gslock_enter_cyc = 0;

        const uint32_t cur_tid = static_cast<uint32_t>(GetCurrentThreadId());
        if (cur_tid == g_tick_cmd_tid.load(std::memory_order_relaxed)) {
            g_gslock_sim_calls.fetch_add(1, std::memory_order_relaxed);
            g_gslock_sim_hold_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_gslock_sim_hold_cyc.fetch_add(dc, std::memory_order_relaxed);
        } else {
            uint32_t expected_tid = 0u;
            g_gslock_other_tid.compare_exchange_strong(expected_tid, cur_tid, std::memory_order_relaxed);
            g_gslock_other_calls.fetch_add(1, std::memory_order_relaxed);
            g_gslock_other_hold_qpc.fetch_add(dq, std::memory_order_relaxed);
            g_gslock_other_hold_cyc.fetch_add(dc, std::memory_order_relaxed);
            t_main_hold_accum_qpc += dq;

            const uint32_t f0 = t_gslock_caller0;
            const uint32_t f1 = t_gslock_caller1;
            t_gslock_caller0 = 0;
            t_gslock_caller1 = 0;
            AcquireSRWLockExclusive(&g_lock_callers_srw);
            bool found = false;
            for (size_t i = 0; i < g_lock_caller_count; ++i) {
                if (g_lock_callers[i].rva0 == f0 && g_lock_callers[i].rva1 == f1) {
                    g_lock_callers[i].calls += 1;
                    g_lock_callers[i].hold_qpc += dq;
                    g_lock_callers[i].hold_cyc += dc;
                    found = true;
                    break;
                }
            }
            if (!found && g_lock_caller_count < kMaxLockCallers) {
                auto& e = g_lock_callers[g_lock_caller_count++];
                e.rva0 = f0;
                e.rva1 = f1;
                e.calls = 1;
                e.hold_qpc = dq;
                e.hold_cyc = dc;
            }
            ReleaseSRWLockExclusive(&g_lock_callers_srw);
        }
    }
    return g_orig_app_lock_rel(a0, a1, a2, a3);
}

void EnsureAppLockHooksInstalled() {
    if (g_app_lock_hooked.load(std::memory_order_acquire)) return;
    const auto* pp_app = reinterpret_cast<void* const*>(g_host_base + kRvaAppGlobalPtr);
    if (!IsReadableMemory(pp_app, sizeof(void*)) || *pp_app == nullptr) return;
    auto** obj = reinterpret_cast<uintptr_t**>(*pp_app);
    if (!IsReadableMemory(obj, sizeof(uintptr_t*))) return;
    uintptr_t* vt = *obj;
    uintptr_t* slot30 = vt + 30; // +0xF0
    uintptr_t* slot31 = vt + 31; // +0xF8
    if (!IsReadableMemory(slot30, 2 * sizeof(uintptr_t))) return;
    const uintptr_t orig_acq = *slot30;
    const uintptr_t orig_rel = *slot31;
    if (!IsInExecutableSection(orig_acq) || !IsInExecutableSection(orig_rel)) return;

    DWORD old_prot = 0;
    if (VirtualProtect(slot30, 2 * sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
        g_orig_app_lock_acq = reinterpret_cast<GenericVcallFn>(orig_acq);
        g_orig_app_lock_rel = reinterpret_cast<GenericVcallFn>(orig_rel);
        g_app_lock_acq_slot_ptr = slot30;
        g_app_lock_rel_slot_ptr = slot31;
        *slot30 = reinterpret_cast<uintptr_t>(&AppLockAcquireHook);
        *slot31 = reinterpret_cast<uintptr_t>(&AppLockReleaseHook);
        DWORD tmp = 0;
        VirtualProtect(slot30, 2 * sizeof(uintptr_t), old_prot, &tmp);
        g_app_lock_hooked.store(true, std::memory_order_release);
    }
}

void RecordHotFuncHit(uint32_t func_rva, int kind) {
    if (func_rva == 0u) return;
    const size_t mask = kHotFuncBuckets - 1;
    size_t idx = (static_cast<size_t>(func_rva) * 2654435761u) & mask;
    for (size_t step = 0; step < 64; ++step) {
        auto& b = g_hot_buckets[(idx + step) & mask];
        uint32_t cur = b.func_rva.load(std::memory_order_relaxed);
        if (cur == 0u) {
            b.func_rva.store(func_rva, std::memory_order_relaxed);
            cur = func_rva;
        }
        if (cur == func_rva) {
            if (kind == 0) {
                b.sim_hits.fetch_add(1, std::memory_order_relaxed);
            } else if (kind == 1) {
                b.worker_hits.fetch_add(1, std::memory_order_relaxed);
            } else {
                b.other_hits.fetch_add(1, std::memory_order_relaxed);
            }
            return;
        }
    }
}

struct TrackedThread {
    DWORD tid = 0;
    HANDLE h = nullptr;
    ULONG64 prev_cyc = 0;
};

bool TryAddTrackedThread(TrackedThread* arr, size_t& count, size_t cap, DWORD tid, DWORD self_tid) {
    if (tid == 0u || tid == self_tid) return false;
    for (size_t i = 0; i < count; ++i) {
        if (arr[i].tid == tid) return true;
    }
    if (count >= cap) return false;
    HANDLE h = OpenThread(
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
        FALSE,
        tid);
    if (h != nullptr) {
        ULONG64 cyc = 0;
        QueryThreadCycleTime(h, &cyc);
        arr[count++] = TrackedThread{tid, h, cyc};
        return true;
    }
    return false;
}

void RefreshTrackedThreads(TrackedThread* arr, size_t& count, size_t cap, DWORD self_tid) {
    const uint32_t sim_tid = g_tick_cmd_tid.load(std::memory_order_relaxed);
    const uint32_t main_tid = g_main_sync_tid.load(std::memory_order_relaxed);
    if (sim_tid != 0u) {
        TryAddTrackedThread(arr, count, cap, static_cast<DWORD>(sim_tid), self_tid);
    }
    if (main_tid != 0u) {
        TryAddTrackedThread(arr, count, cap, static_cast<DWORD>(main_tid), self_tid);
    }

    const DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == self_tid) continue;
            TryAddTrackedThread(arr, count, cap, te.th32ThreadID, self_tid);
        } while (Thread32Next(snap, &te) && count < cap);
    }
    CloseHandle(snap);
    g_sample_worker_threads_tracked.store(static_cast<uint64_t>(count), std::memory_order_relaxed);
}

DWORD WINAPI CpuSamplerThreadProc(LPVOID) {
    constexpr size_t kMaxTracked = 128;
    TrackedThread threads[kMaxTracked]{};
    size_t thread_count = 0;
    const DWORD self_tid = GetCurrentThreadId();
    RefreshTrackedThreads(threads, thread_count, kMaxTracked, self_tid);
    uint32_t iter_since_refresh = 0;
    bool sim_tracked = false;
    bool main_tracked = false;

    while (!g_sampler_stop.load(std::memory_order_acquire)) {
        Sleep(1);
        ++iter_since_refresh;
        if (!sim_tracked) {
            const uint32_t st = g_tick_cmd_tid.load(std::memory_order_relaxed);
            if (st != 0u) {
                sim_tracked = TryAddTrackedThread(threads, thread_count, kMaxTracked, static_cast<DWORD>(st), self_tid);
                g_sample_worker_threads_tracked.store(static_cast<uint64_t>(thread_count), std::memory_order_relaxed);
            }
        }
        if (!main_tracked) {
            const uint32_t mt = g_main_sync_tid.load(std::memory_order_relaxed);
            if (mt != 0u) {
                main_tracked = TryAddTrackedThread(threads, thread_count, kMaxTracked, static_cast<DWORD>(mt), self_tid);
                g_sample_worker_threads_tracked.store(static_cast<uint64_t>(thread_count), std::memory_order_relaxed);
            }
        }
        if (thread_count < 24 && iter_since_refresh >= 200u) {
            RefreshTrackedThreads(threads, thread_count, kMaxTracked, self_tid);
            iter_since_refresh = 0;
        }
        const uint32_t smp_mode = g_cpu_sample_mode.load(std::memory_order_relaxed);
        const bool in_tick = g_in_tick_cmd_active.load(std::memory_order_relaxed);
        bool sample_now = false;
        if (smp_mode == 0u) {
            sample_now = in_tick;
        } else if (smp_mode == 1u) {
            sample_now = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
                !g_near_run_until.load(std::memory_order_relaxed) &&
                !in_tick &&
                !g_in_autosave_active.load(std::memory_order_relaxed);
        } else {
            sample_now = (g_tick_first_qpc.load(std::memory_order_relaxed) != 0u) &&
                !g_near_run_until.load(std::memory_order_relaxed);
        }
        if (!sample_now) {
            continue;
        }

        g_sample_rounds.fetch_add(1, std::memory_order_relaxed);
        const uint32_t sim_tid = g_tick_cmd_tid.load(std::memory_order_relaxed);
        const uint32_t main_tid = g_main_sync_tid.load(std::memory_order_relaxed);

        for (size_t i = 0; i < thread_count; ++i) {
            if (g_sampler_stop.load(std::memory_order_relaxed)) break;
            auto& t = threads[i];
            ULONG64 cur_cyc = 0;
            if (!QueryThreadCycleTime(t.h, &cur_cyc)) continue;
            if (cur_cyc <= t.prev_cyc || (cur_cyc - t.prev_cyc) < 50000ULL) {
                t.prev_cyc = cur_cyc;
                continue;
            }
            t.prev_cyc = cur_cyc;

            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            uint64_t rip = 0;
            if (SuspendThread(t.h) != static_cast<DWORD>(-1)) {
                if (GetThreadContext(t.h, &ctx)) {
                    rip = static_cast<uint64_t>(ctx.Rip);
                }
                ResumeThread(t.h);
            }
            if (rip == 0) continue;

            uint32_t func_rva = kExtDllRva;
            if (rip >= g_host_base && rip < g_host_base + g_host_size) {
                DWORD64 img_base = 0;
                PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(rip, &img_base, nullptr);
                if (rf != nullptr && img_base == g_host_base && rf->BeginAddress != 0u) {
                    func_rva = static_cast<uint32_t>(rf->BeginAddress);
                } else {
                    func_rva = kUnknownRva;
                }
            }

            int kind = 1;
            if (t.tid == sim_tid) {
                kind = 0;
                g_sample_sim_active.fetch_add(1, std::memory_order_relaxed);
            } else if (main_tid != 0u && t.tid == main_tid) {
                kind = 2;
                g_sample_other_active.fetch_add(1, std::memory_order_relaxed);
            } else {
                kind = 1;
                g_sample_worker_active.fetch_add(1, std::memory_order_relaxed);
            }
            RecordHotFuncHit(func_rva, kind);
        }
    }

    for (size_t i = 0; i < thread_count; ++i) {
        if (threads[i].h != nullptr) {
            CloseHandle(threads[i].h);
            threads[i].h = nullptr;
        }
    }
    return 0;
}

uintptr_t TickCommandExecuteHook(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    EnsurePostMessageHookInstalled();
    EnsureAppLockHooksInstalled();
    {
        uint32_t expected_tid = 0u;
        g_tick_cmd_tid.compare_exchange_strong(expected_tid, static_cast<uint32_t>(GetCurrentThreadId()), std::memory_order_relaxed);
    }

    const bool from_burst = g_bursted_cmd_in_flight.exchange(false, std::memory_order_acq_rel);
    if (from_burst) {
        void* gs = nullptr;
        int32_t hour = -1;
        int32_t raw_tick = 0;
        int guard_reason = 0;
        const bool ok = CanContinueSpeed5Burst(gs, hour, raw_tick, guard_reason);
        const bool hit_until = (ok && g_run_until_hours > 0 && raw_tick >= g_run_until_hours);
        if (!ok || hit_until) {
            if (hit_until) {
                g_near_run_until.store(true, std::memory_order_relaxed);
                g_stops_run_until.fetch_add(1, std::memory_order_relaxed);
            }
            g_speed5_burst_active.store(false, std::memory_order_relaxed);
            g_burst_count = 0;
            g_burst_aborted_on_entry.fetch_add(1, std::memory_order_relaxed);
            g_last_guard_reason.store(hit_until ? 12 : guard_reason, std::memory_order_relaxed);
            const auto* pp_msg = reinterpret_cast<void* const*>(g_host_base + kRvaMsgDispGlobalPtr);
            if (g_orig_post_msg && IsReadableMemory(pp_msg, sizeof(void*)) && *pp_msg != nullptr) {
                g_5b03_forwarded.fetch_add(1, std::memory_order_relaxed);
                g_orig_post_msg(reinterpret_cast<uintptr_t>(*pp_msg), kMsgTickDone, 1u, 0u);
            }
            return 0;
        }
    }

    LARGE_INTEGER t0{}, t1{};
    ULONG64 c0 = 0, c1 = 0;
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    const uint64_t t0_u = static_cast<uint64_t>(t0.QuadPart);
    const uint64_t c0_u = static_cast<uint64_t>(c0);

    if (t_prev_end_qpc != 0) {
        const uint64_t gap_qpc = (t0_u > t_prev_end_qpc) ? (t0_u - t_prev_end_qpc) : 0ULL;
        const uint64_t gap_cyc = (c0_u >= t_prev_end_cyc) ? (c0_u - t_prev_end_cyc) : 0ULL;
        if (t_prev_hour == 0) {
            g_gap_midnight_cnt.fetch_add(1, std::memory_order_relaxed);
            g_gap_midnight_qpc.fetch_add(gap_qpc, std::memory_order_relaxed);
            g_gap_midnight_cyc.fetch_add(gap_cyc, std::memory_order_relaxed);
        } else {
            g_gap_non_midnight_cnt.fetch_add(1, std::memory_order_relaxed);
            g_gap_non_midnight_qpc.fetch_add(gap_qpc, std::memory_order_relaxed);
            g_gap_non_midnight_cyc.fetch_add(gap_cyc, std::memory_order_relaxed);
        }
    }

    if (!from_burst) {
        g_burst_count = 0;
        g_burst_start_qpc = t0_u;
        g_ticks_from_main.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_ticks_from_burst.fetch_add(1, std::memory_order_relaxed);
    }
    const uint64_t step_n = g_ticks_total.fetch_add(1, std::memory_order_relaxed) + 1u;

    if (g_tick_first_qpc.load(std::memory_order_relaxed) == 0) {
        uint64_t z = 0;
        g_tick_first_qpc.compare_exchange_strong(z, t0_u, std::memory_order_relaxed);
    }

    if (g_cpu_sample_enabled &&
        step_n == 10u &&
        !g_sampler_started.exchange(true, std::memory_order_acq_rel)) {
        g_sampler_thread = CreateThread(nullptr, 0, &CpuSamplerThreadProc, nullptr, 0, nullptr);
    }

    t_cur_tick_step = step_n;
    t_in_tick_cmd = true;
    g_in_tick_cmd_active.store(true, std::memory_order_relaxed);
    const uintptr_t ret = g_orig_tick_cmd_exec(a0, a1, a2, a3);
    g_in_tick_cmd_active.store(false, std::memory_order_relaxed);
    t_in_tick_cmd = false;
    t_cur_tick_step = 0u;

    QueryThreadCycleTime(GetCurrentThread(), &c1);
    QueryPerformanceCounter(&t1);
    const uint64_t t1_u = static_cast<uint64_t>(t1.QuadPart);
    const uint64_t c1_u = static_cast<uint64_t>(c1);
    const int32_t post_hour = ReadCurrentHourSafe();
    if (g_profile_dag_enabled && post_hour >= 0) {
        g_dag_task_hours.finish(step_n, static_cast<v3_clock::U32>(post_hour));
    }

    if (t1_u > t0_u) {
        const uint64_t dq = t1_u - t0_u;
        g_tick_exec_qpc_sum.fetch_add(dq, std::memory_order_relaxed);
        if (post_hour == 0) {
            g_tick_midnight_qpc.fetch_add(dq, std::memory_order_relaxed);
        } else {
            g_tick_non_midnight_qpc.fetch_add(dq, std::memory_order_relaxed);
        }
    }
    if (c1_u >= c0_u) {
        g_tick_exec_cycles_sum.fetch_add(c1_u - c0_u, std::memory_order_relaxed);
    }
    g_tick_last_qpc.store(t1_u, std::memory_order_relaxed);

    t_prev_end_qpc = t1_u;
    t_prev_end_cyc = c1_u;
    t_prev_hour = post_hour;
    return ret;
}

void UninstallVtableHooks() {
    g_main_lock_pace_ms.store(0u, std::memory_order_relaxed);
    g_main_lock_skip_ms.store(0u, std::memory_order_relaxed);
    g_speed5_burst_active.store(false, std::memory_order_relaxed);
    g_in_tick_cmd_active.store(false, std::memory_order_relaxed);
    g_sampler_stop.store(true, std::memory_order_release);
    if (g_sampler_thread != nullptr) {
        WaitForSingleObject(g_sampler_thread, 1500);
        CloseHandle(g_sampler_thread);
        g_sampler_thread = nullptr;
    }
    if (!g_hooks_installed.exchange(false, std::memory_order_acq_rel)) {
        if (g_veh_handle != nullptr) {
            RemoveVectoredExceptionHandler(g_veh_handle);
            g_veh_handle = nullptr;
        }
        return;
    }
    for (size_t i = 0; i < g_leaf_patch_count; ++i) {
        auto& lp = g_leaf_patches[i];
        if (!lp.active || !lp.addr || lp.len == 0u) continue;
        DWORD old_prot = 0;
        if (VirtualProtect(lp.addr, lp.len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            std::memcpy(lp.addr, lp.orig, lp.len);
            FlushInstructionCache(GetCurrentProcess(), lp.addr, lp.len);
            DWORD tmp = 0;
            VirtualProtect(lp.addr, lp.len, old_prot, &tmp);
        }
        lp.active = false;
        lp.addr = nullptr;
        lp.len = 0u;
    }
    g_leaf_patch_count = 0;
    for (size_t i = 0; i < g_inline_patch_count; ++i) {
        auto& p = g_inline_patches[i];
        if (!p.active || !p.addr || p.len == 0u) continue;
        DWORD old_prot = 0;
        if (VirtualProtect(p.addr, p.len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            std::memcpy(p.addr, p.orig, p.len);
            FlushInstructionCache(GetCurrentProcess(), p.addr, p.len);
            DWORD tmp = 0;
            VirtualProtect(p.addr, p.len, old_prot, &tmp);
        }
        p.active = false;
        p.addr = nullptr;
        p.len = 0u;
    }
    g_inline_patch_count = 0;
    g_dag_runner_hooked.store(false, std::memory_order_release);
    g_autosave_zip_hooked.store(false, std::memory_order_release);
    g_exec_cmd_hooked.store(false, std::memory_order_release);
    g_update_after_cmd_hooked.store(false, std::memory_order_release);
    g_recalc_mod_walk_hooked.store(false, std::memory_order_release);
    g_dag_par_head_hooked.store(false, std::memory_order_release);
    g_recalc_mod_layer_par_hooked.store(false, std::memory_order_release);
    g_midnight_xray_hooks_count.store(0u, std::memory_order_release);
    for (size_t i = 0; i < kNumMidnightXraySlots; ++i) {
        g_xray_slots[i].hooked = false;
    }
    g_fast_hooks_installed.store(0u, std::memory_order_release);
    if (g_update_ai_prep_slot_ptr && g_orig_update_ai_prep) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_update_ai_prep_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_update_ai_prep_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_update_ai_prep);
            DWORD tmp = 0;
            VirtualProtect(g_update_ai_prep_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_update_ai_prep_slot_ptr = nullptr;
    }
    if (g_synced_ai_post_slot_ptr && g_orig_synced_ai_post) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_synced_ai_post_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_synced_ai_post_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_synced_ai_post);
            DWORD tmp = 0;
            VirtualProtect(g_synced_ai_post_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_synced_ai_post_slot_ptr = nullptr;
    }
    if (g_main_lock_caller0_slot_ptr && g_orig_main_lock_caller0) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_main_lock_caller0_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_main_lock_caller0_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_main_lock_caller0);
            DWORD tmp = 0;
            VirtualProtect(g_main_lock_caller0_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_main_lock_caller0_slot_ptr = nullptr;
        g_main_lock_caller0_hooked.store(false, std::memory_order_release);
    }
    if (g_iat_rel_srw_slot_ptr && g_orig_rel_srw_excl) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_iat_rel_srw_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_iat_rel_srw_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_rel_srw_excl);
            DWORD tmp = 0;
            VirtualProtect(g_iat_rel_srw_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_iat_rel_srw_slot_ptr = nullptr;
        g_iat_rel_srw_hooked.store(false, std::memory_order_release);
    }
    for (size_t i = 0; i < g_active_slots; ++i) {
        auto& s = g_slots[i];
        if (!s.vtable_entry_ptr || !s.orig) continue;
        DWORD old_prot = 0;
        if (VirtualProtect(s.vtable_entry_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *s.vtable_entry_ptr = reinterpret_cast<uintptr_t>(s.orig);
            DWORD tmp = 0;
            VirtualProtect(s.vtable_entry_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
    }
    if (g_app_lock_acq_slot_ptr && g_app_lock_rel_slot_ptr && g_orig_app_lock_acq && g_orig_app_lock_rel) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_app_lock_acq_slot_ptr, 2 * sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_app_lock_acq_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_app_lock_acq);
            *g_app_lock_rel_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_app_lock_rel);
            DWORD tmp = 0;
            VirtualProtect(g_app_lock_acq_slot_ptr, 2 * sizeof(uintptr_t), old_prot, &tmp);
        }
        g_app_lock_acq_slot_ptr = nullptr;
        g_app_lock_rel_slot_ptr = nullptr;
        g_app_lock_hooked.store(false, std::memory_order_release);
    }
    if (g_post_msg_slot_ptr && g_orig_post_msg) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_post_msg_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_post_msg_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_post_msg);
            DWORD tmp = 0;
            VirtualProtect(g_post_msg_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_post_msg_slot_ptr = nullptr;
        g_post_msg_hooked.store(false, std::memory_order_release);
    }
    if (g_autosave_cmd_slot_ptr && g_orig_autosave_cmd_exec) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_autosave_cmd_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_autosave_cmd_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_autosave_cmd_exec);
            DWORD tmp = 0;
            VirtualProtect(g_autosave_cmd_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_autosave_cmd_slot_ptr = nullptr;
        g_autosave_cmd_hooked.store(false, std::memory_order_release);
    }
    if (g_main_sync_slot_ptr && g_orig_main_sync) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_main_sync_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_main_sync_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_main_sync);
            DWORD tmp = 0;
            VirtualProtect(g_main_sync_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_main_sync_slot_ptr = nullptr;
        g_main_sync_hooked.store(false, std::memory_order_release);
    }
    if (g_event_cmd_slot_ptr && g_orig_event_cmd_exec) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_event_cmd_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_event_cmd_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_event_cmd_exec);
            DWORD tmp = 0;
            VirtualProtect(g_event_cmd_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_event_cmd_slot_ptr = nullptr;
        g_event_cmd_hooked.store(false, std::memory_order_release);
    }
    if (g_tick_cmd_slot_ptr && g_orig_tick_cmd_exec) {
        DWORD old_prot = 0;
        if (VirtualProtect(g_tick_cmd_slot_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *g_tick_cmd_slot_ptr = reinterpret_cast<uintptr_t>(g_orig_tick_cmd_exec);
            DWORD tmp = 0;
            VirtualProtect(g_tick_cmd_slot_ptr, sizeof(uintptr_t), old_prot, &tmp);
        }
        g_tick_cmd_slot_ptr = nullptr;
    }
    if (g_veh_handle != nullptr) {
        RemoveVectoredExceptionHandler(g_veh_handle);
        g_veh_handle = nullptr;
    }
}

void FlushLogsOnce() {
    if (!g_enabled || g_log_dir.empty()) return;
    if (g_flushed.test_and_set(std::memory_order_acq_rel)) return;

    // 1. Always write discovery CSV (8 executable-validated slots)
    {
        std::string csv;
        csv.reserve(g_discovered.size() * 170 + 512);
        char hdr[512];
        std::snprintf(hdr, sizeof(hdr),
            "# host_timestamp=%u,is_v3_1153=%d,mode=%s,cvars_read=%d,fasttick=%u,render_frame=%u,min_lock_ms=%u\n"
            "index,mangled_rtti_name,vtable_rva,slot0_rva,slot1_rva,slot2_rva,slot3_rva,slot4_rva,slot5_rva,slot6_rva,slot7_rva\n",
            g_host_timestamp, g_is_v3_1153 ? 1 : 0, g_mode.c_str(),
            g_cvars_read ? 1 : 0,
            static_cast<unsigned>(g_cvar_fasttick),
            static_cast<unsigned>(g_cvar_render_frame),
            static_cast<unsigned>(g_cvar_min_lock_ms));
        csv.append(hdr);
        for (size_t i = 0; i < g_discovered.size(); ++i) {
            const auto& r = g_discovered[i];
            char line[640];
            std::snprintf(line, sizeof(line),
                "%zu,\"%s\",0x%08X,0x%08X,0x%08X,0x%08X,0x%08X,0x%08X,0x%08X,0x%08X,0x%08X\n",
                i, r.name.c_str(), r.vtable_rva,
                r.slot_rvas[0], r.slot_rvas[1], r.slot_rvas[2], r.slot_rvas[3],
                r.slot_rvas[4], r.slot_rvas[5], r.slot_rvas[6], r.slot_rvas[7]);
            csv.append(line);
        }
        WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_discover.csv", csv);
    }

    // 2. If vtable profiling was active, write exact QPC + cycle CSV
    if (g_active_slots > 0) {
        const double inv_us = (g_qpc_freq > 0) ? (1000000.0 / static_cast<double>(g_qpc_freq)) : 0.0;

        uint64_t sum_qpc = 0;
        uint64_t sum_cycles = 0;
        uint64_t min_first_qpc = std::numeric_limits<uint64_t>::max();
        uint64_t max_last_qpc = 0;
        for (size_t i = 0; i < g_active_slots; ++i) {
            const auto& s = g_slots[i];
            const uint64_t calls = s.calls.load(std::memory_order_relaxed);
            if (calls == 0) continue;
            sum_qpc += s.qpc_sum.load(std::memory_order_relaxed);
            sum_cycles += s.cycles_sum.load(std::memory_order_relaxed);
            const uint64_t fq = s.first_qpc.load(std::memory_order_relaxed);
            const uint64_t lq = s.last_qpc.load(std::memory_order_relaxed);
            if (fq > 0 && fq < min_first_qpc) min_first_qpc = fq;
            if (lq > max_last_qpc) max_last_qpc = lq;
        }
        const double sum_task_us = static_cast<double>(sum_qpc) * inv_us;
        const double span_us = (min_first_qpc != std::numeric_limits<uint64_t>::max() && max_last_qpc > min_first_qpc)
            ? (static_cast<double>(max_last_qpc - min_first_qpc) * inv_us)
            : 0.0;

        std::string csv;
        csv.reserve(g_active_slots * 160 + 512);
        char hdr[512];
        std::snprintf(hdr, sizeof(hdr),
            "# vtable_slot=%d,qpc_freq=%lld,hooked_tasks=%zu,span_us=%.3f,sum_task_us=%.3f,sum_task_cycles=%llu\n"
            "index,mangled_rtti_name,vtable_rva,slot_rva,calls,total_us,max_us,mean_us,total_cycles\n",
            g_wrapped_slot_index, static_cast<long long>(g_qpc_freq), g_active_slots,
            span_us, sum_task_us, static_cast<unsigned long long>(sum_cycles));
        csv.append(hdr);
        for (size_t i = 0; i < g_active_slots; ++i) {
            const auto& s = g_slots[i];
            const uint64_t calls = s.calls.load(std::memory_order_relaxed);
            const uint64_t qsum = s.qpc_sum.load(std::memory_order_relaxed);
            const uint64_t qmax = s.qpc_max.load(std::memory_order_relaxed);
            const uint64_t cyc = s.cycles_sum.load(std::memory_order_relaxed);
            const double tot_us = static_cast<double>(qsum) * inv_us;
            const double max_us = static_cast<double>(qmax) * inv_us;
            const double mean_us = (calls > 0) ? (tot_us / static_cast<double>(calls)) : 0.0;
            char line[512];
            std::snprintf(line, sizeof(line),
                "%zu,\"%s\",0x%08X,0x%08X,%llu,%.3f,%.3f,%.3f,%llu\n",
                i, s.name, s.vtable_rva, s.slot_rva,
                static_cast<unsigned long long>(calls),
                tot_us, max_us, mean_us,
                static_cast<unsigned long long>(cyc));
            csv.append(line);
        }
        WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_profile.csv", csv);
    }

    // 3. If tick_burst mode was active, write clean metric,value summary CSV
    if (g_mode == "tick_burst") {
        g_sampler_stop.store(true, std::memory_order_release);
        const double inv_s = (g_qpc_freq > 0) ? (1.0 / static_cast<double>(g_qpc_freq)) : 0.0;
        const uint64_t fq = g_tick_first_qpc.load(std::memory_order_relaxed);
        const uint64_t lq = g_tick_last_qpc.load(std::memory_order_relaxed);
        const double tick_span_s = (fq > 0 && lq > fq) ? (static_cast<double>(lq - fq) * inv_s) : 0.0;
        const double tick_exec_sum_s = static_cast<double>(g_tick_exec_qpc_sum.load(std::memory_order_relaxed)) * inv_s;
        const double outside_exec_s = (tick_span_s > tick_exec_sum_s) ? (tick_span_s - tick_exec_sum_s) : 0.0;
        const double tick_midnight_s = static_cast<double>(g_tick_midnight_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double tick_non_midnight_s = static_cast<double>(g_tick_non_midnight_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double event_exec_s = static_cast<double>(g_event_qpc_sum.load(std::memory_order_relaxed)) * inv_s;
        const double gap_midnight_s = static_cast<double>(g_gap_midnight_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double gap_non_midnight_s = static_cast<double>(g_gap_non_midnight_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double main_sync_s = static_cast<double>(g_main_sync_qpc_sum.load(std::memory_order_relaxed)) * inv_s;
        const double main_sync_sim_s = static_cast<double>(g_main_sync_sim_qpc_sum.load(std::memory_order_relaxed)) * inv_s;
        const double autosave_exec_s = static_cast<double>(g_autosave_qpc_sum.load(std::memory_order_relaxed)) * inv_s;
        const double autosave_zip_s = static_cast<double>(g_autosave_zip_qpc_sum.load(std::memory_order_relaxed)) * inv_s;
        const double exec_cmd_total_s = static_cast<double>(g_exec_cmd_total_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double update_after_cmd_in_s = static_cast<double>(g_update_after_cmd_in_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double update_after_cmd_out_s = static_cast<double>(g_update_after_cmd_out_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double recalc_mod_tick_s = static_cast<double>(g_recalc_mod_tick_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double recalc_mod_cmd_s = static_cast<double>(g_recalc_mod_cmd_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double recalc_mod_other_s = static_cast<double>(g_recalc_mod_other_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double gslock_sim_hold_s = static_cast<double>(g_gslock_sim_hold_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double gslock_other_hold_s = static_cast<double>(g_gslock_other_hold_qpc.load(std::memory_order_relaxed)) * inv_s;

        V17TlsCounters v17_tot{};
        const size_t n_v17_tls = std::min<size_t>(
            static_cast<size_t>(g_v17_tls_count.load(std::memory_order_relaxed)),
            kMaxV17TlsThreads);
        for (size_t ti = 0; ti < n_v17_tls; ++ti) {
            const auto& s = g_v17_tls[ti];
            v17_tot.pdx_wake_workers_calls += s.pdx_wake_workers_calls;
            v17_tot.pdx_wake_bug_avoided += s.pdx_wake_bug_avoided;
            v17_tot.rf_guard_v17_fast_exits += s.rf_guard_v17_fast_exits;
            v17_tot.rf_guard_v17_timer_exits += s.rf_guard_v17_timer_exits;
            v17_tot.mod_empty_memcpy_calls += s.mod_empty_memcpy_calls;
            v17_tot.mod_empty_memcpy_zero_fallbacks += s.mod_empty_memcpy_zero_fallbacks;
            v17_tot.rml_small_serial_calls += s.rml_small_serial_calls;
            v17_tot.rml_small_serial_items += s.rml_small_serial_items;
            v17_tot.uai_commit_rtti_hits += s.uai_commit_rtti_hits;
            v17_tot.uai_commit_rtti_misses += s.uai_commit_rtti_misses;
            v17_tot.uai_commit_empty_vecs += s.uai_commit_empty_vecs;
            v17_tot.uai_commit_non_gcmd_calls += s.uai_commit_non_gcmd_calls;
            v17_tot.uai_commit_gcmd_calls += s.uai_commit_gcmd_calls;
            v17_tot.uai_commit_rf_skipped += s.uai_commit_rf_skipped;
            v17_tot.pop_apply_state_hits += s.pop_apply_state_hits;
            v17_tot.pop_apply_state_misses += s.pop_apply_state_misses;
            v17_tot.pop_apply_country_hits += s.pop_apply_country_hits;
            v17_tot.pop_apply_country_misses += s.pop_apply_country_misses;
            v17_tot.pop_apply_rf_skipped += s.pop_apply_rf_skipped;
        }

        int dag_task_hours_ok = 0;
        if (g_profile_dag_enabled && g_dag_slot_count > 0u && g_qpc_freq > 0) {
            v3_clock::Hours hrs{};
            const size_t n_steps = static_cast<size_t>(g_ticks_total.load(std::memory_order_relaxed));
            const uint64_t qpc_hz = static_cast<uint64_t>(g_qpc_freq);
            std::string thcsv = "slot,mangled_rtti_name,hour,steps,calls,elapsed_qpc,max_qpc,cycles,par_calls,par_qpc,qpc_hz\n";
            thcsv.reserve(g_dag_slot_count * 256u + 256u);
            const bool th_ok = g_dag_task_hours.visit(
                n_steps, hrs,
                [&](std::size_t id, v3_clock::U32 hour, const v3_clock::Values& v) {
                    char ln[512];
                    std::snprintf(ln, sizeof(ln),
                        "%zu,\"%s\",%u,%u,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
                        id, g_dag_slots[id].name,
                        static_cast<unsigned>(hour),
                        static_cast<unsigned>(hrs.steps[hour / 6u]),
                        static_cast<unsigned long long>(v.calls),
                        static_cast<unsigned long long>(v.elapsed),
                        static_cast<unsigned long long>(v.peak),
                        static_cast<unsigned long long>(v.cycles),
                        static_cast<unsigned long long>(v.parallel_calls),
                        static_cast<unsigned long long>(v.parallel),
                        static_cast<unsigned long long>(qpc_hz));
                    thcsv.append(ln);
                });
            if (th_ok) {
                dag_task_hours_ok = 1;
                WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_task_hours.csv", thcsv);
            }

            bool any_sec = false;
            for (size_t bi = 0; bi < kMaxSaveSections; ++bi) {
                if (g_save_sec_stats[bi].calls.load(std::memory_order_relaxed) > 0u) {
                    any_sec = true;
                    break;
                }
            }
            if (any_sec) {
                std::string scsv = "section_bit,calls,total_s,max_ms,total_bytes,last_bytes\n";
                for (size_t bi = 0; bi < kMaxSaveSections; ++bi) {
                    const uint64_t c = g_save_sec_stats[bi].calls.load(std::memory_order_relaxed);
                    if (c == 0u) continue;
                    const double ts = static_cast<double>(g_save_sec_stats[bi].qpc_sum.load(std::memory_order_relaxed)) * inv_s;
                    const double mx = static_cast<double>(g_save_sec_stats[bi].qpc_max.load(std::memory_order_relaxed)) * inv_s * 1000.0;
                    const uint64_t tb = g_save_sec_stats[bi].total_bytes.load(std::memory_order_relaxed);
                    const uint64_t lb = g_save_sec_stats[bi].last_bytes.load(std::memory_order_relaxed);
                    char ln[192];
                    std::snprintf(ln, sizeof(ln), "%zu,%llu,%.6f,%.3f,%llu,%llu\n",
                        bi,
                        static_cast<unsigned long long>(c),
                        ts, mx,
                        static_cast<unsigned long long>(tb),
                        static_cast<unsigned long long>(lb));
                    scsv.append(ln);
                }
                WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_save_sections.csv", scsv);
            }
        }

        const double wm_total_s = static_cast<double>(g_wm_total_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double wm_workers_s = static_cast<double>(g_wm_workers_qpc.load(std::memory_order_relaxed)) * inv_s;
        const double wm_concat_s = static_cast<double>(g_wm_concat_qpc.load(std::memory_order_relaxed)) * inv_s;

        char buf[32768];
        std::snprintf(buf, sizeof(buf),
            "metric,value\n"
            "policy,%s\n"
            "max_ticks,%u\n"
            "budget_ms,%.3f\n"
            "main_sync_sleep_ms,%u\n"
            "main_lock_pace_ms,%u\n"
            "main_lock_skip_ms,%u\n"
            "main_lock_skip_mode,%u\n"
            "fast_hooks_mask,%u\n"
            "fast_hooks_installed,%u\n"
            "txn_scope_hooks_count,%zu\n"
            "objref_get_hooks_count,%zu\n"
            "ai_budget_cache_hits,%llu\n"
            "ai_budget_cache_misses,%llu\n"
            "synced_ai3_fast_skips,%llu\n"
            "synced_ai3_empty_skips,%llu\n"
            "synced_ai3_fallbacks,%llu\n"
            "synced_ai3_fast_loop_runs,%llu\n"
            "synced_ai3_helper_calls,%llu\n"
            "synced_ai3_removals,%llu\n"
            "synced_ai3_creates,%llu\n"
            "s20_c4_list_len_sum,%llu\n"
            "s20_dirty_par_items_sum,%llu\n"
            "rf_guard_fast_exits,%llu\n"
            "rf_guard_timer_exits,%llu\n"
            "s20_c3_par_batches,%llu\n"
            "s20_c3_par_items,%llu\n"
            "s20_c3_serial_items,%llu\n"
            "s20_c3_dirty_marks,%llu\n"
            "sai_par_batches,%llu\n"
            "sai_par_queries,%llu\n"
            "sai_par_skipped,%llu\n"
            "sai_par_pos_hits,%llu\n"
            "sai_c1_skipped,%llu\n"
            "sai_c2_skipped,%llu\n"
            "sai_scope_resets,%llu\n"
            "v17_tls_overflow_threads,%llu\n"
            "pdx_wake_workers_calls,%llu\n"
            "pdx_wake_bug_avoided,%llu\n"
            "uai_par_batches,%llu\n"
            "uai_active_ais,%llu\n"
            "uai_entries_total,%llu\n"
            "uai_const_hits,%llu\n"
            "uai_objref_hits,%llu\n"
            "uai_cid_cache_hits,%llu\n"
            "uai_cid_cache_misses,%llu\n"
            "uai_loop_v17_entries,%llu\n"
            "uai_loop_v17_const_hits,%llu\n"
            "uai_loop_v17_objref_hits,%llu\n"
            "uai_loop_v17_cid_misses,%llu\n"
            "uac5_stage_skips,%llu\n"
            "uac5_stage_serial,%llu\n"
            "uac5_stage_par,%llu\n"
            "uac5_dirty_items,%llu\n"
            "rf_guard_v17_fast_exits,%llu\n"
            "rf_guard_v17_timer_exits,%llu\n"
            "mod_empty_memcpy_calls,%llu\n"
            "mod_empty_memcpy_zero_fallbacks,%llu\n"
            "rml_small_serial_calls,%llu\n"
            "rml_small_serial_items,%llu\n"
            "strdb_deferred_swaps,%llu\n"
            "pdx_wait_helped,%llu\n"
            "trigger_access_fails,%llu\n"
            "profile_dag_enabled,%d\n"
            "dag_runner_hooked,%d\n"
            "autosave_zip_hooked,%d\n"
            "autosave_zip_calls,%llu\n"
            "autosave_zip_s,%.6f\n"
            "autosave_zip_cycles,%llu\n"
            "autosave_zip_last_method,%u\n"
            "autosave_zip_last_level,%d\n"
            "autosave_zip_rewrites,%llu\n"
            "dag_unknown_calls,%llu\n"
            "profile_cmds_enabled,%d\n"
            "exec_cmd_hooked,%d\n"
            "update_after_cmd_hooked,%d\n"
            "recalc_mod_walk_hooked,%d\n"
            "dag_par_head_hooked,%d\n"
            "midnight_xray_hooks_count,%u\n"
            "exec_cmd_total_calls,%llu\n"
            "exec_cmd_total_s,%.6f\n"
            "exec_cmd_overflow_calls,%llu\n"
            "update_after_cmd_in_calls,%llu\n"
            "update_after_cmd_in_s,%.6f\n"
            "update_after_cmd_in_cycles,%llu\n"
            "update_after_cmd_out_calls,%llu\n"
            "update_after_cmd_out_s,%.6f\n"
            "update_after_cmd_out_cycles,%llu\n"
            "recalc_mod_tick_calls,%llu\n"
            "recalc_mod_tick_s,%.6f\n"
            "recalc_mod_tick_cycles,%llu\n"
            "recalc_mod_cmd_calls,%llu\n"
            "recalc_mod_cmd_s,%.6f\n"
            "recalc_mod_cmd_cycles,%llu\n"
            "recalc_mod_other_calls,%llu\n"
            "recalc_mod_other_s,%.6f\n"
            "recalc_mod_other_cycles,%llu\n"
            "post_msg_hooked,%d\n"
            "event_cmd_hooked,%d\n"
            "main_sync_hooked,%d\n"
            "autosave_cmd_hooked,%d\n"
            "app_lock_hooked,%d\n"
            "iat_rel_srw_hooked,%d\n"
            "main_lock_caller0_hooked,%d\n"
            "tick_cmd_tid,%u\n"
            "event_cmd_tid,%u\n"
            "post_msg_tid,%u\n"
            "main_sync_tid,%u\n"
            "autosave_tid,%u\n"
            "gslock_other_tid,%u\n"
            "ticks_total,%llu\n"
            "ticks_from_main,%llu\n"
            "ticks_from_burst,%llu\n"
            "burst_aborted_on_entry,%llu\n"
            "post_5b03_suppressed,%llu\n"
            "post_5b03_forwarded,%llu\n"
            "stops_guard,%llu\n"
            "stops_autosave,%llu\n"
            "stops_intraday_18,%llu\n"
            "stops_max_ticks,%llu\n"
            "stops_budget,%llu\n"
            "run_until_hours,%d\n"
            "stops_run_until,%llu\n"
            "last_guard_reason,%d\n"
            "first_speed_seen,%d\n"
            "first_hour_seen,%d\n"
            "last_hour_seen,%d\n"
            "diag_blk_24,%d\n"
            "diag_blk_0c,%d\n"
            "diag_blk_6c,%d\n"
            "diag_blk_byte,%d\n"
            "tick_span_s,%.6f\n"
            "tick_exec_sum_s,%.6f\n"
            "tick_exec_cycles,%llu\n"
            "tick_midnight_s,%.6f\n"
            "tick_non_midnight_s,%.6f\n"
            "outside_exec_s,%.6f\n"
            "event_calls,%llu\n"
            "event_exec_s,%.6f\n"
            "event_exec_cycles,%llu\n"
            "gap_midnight_cnt,%llu\n"
            "gap_midnight_s,%.6f\n"
            "gap_midnight_cycles,%llu\n"
            "gap_non_midnight_cnt,%llu\n"
            "gap_non_midnight_s,%.6f\n"
            "gap_non_midnight_cycles,%llu\n"
            "main_sync_calls,%llu\n"
            "main_sync_s,%.6f\n"
            "main_sync_cycles,%llu\n"
            "main_sync_sim_calls,%llu\n"
            "main_sync_sim_s,%.6f\n"
            "main_sync_sim_cycles,%llu\n"
            "main_sync_sleeps,%llu\n"
            "autosave_calls,%llu\n"
            "autosave_exec_s,%.6f\n"
            "autosave_exec_cycles,%llu\n"
            "gslock_sim_calls,%llu\n"
            "gslock_sim_hold_s,%.6f\n"
            "gslock_sim_hold_cycles,%llu\n"
            "gslock_other_calls,%llu\n"
            "gslock_other_hold_s,%.6f\n"
            "gslock_other_hold_cycles,%llu\n"
            "main_lock_paces,%llu\n"
            "main_lock_runs,%llu\n"
            "main_lock_skips,%llu\n"
            "cpu_sample_enabled,%d\n"
            "cpu_sample_mode,%u\n"
            "sample_rounds,%llu\n"
            "sample_sim_active,%llu\n"
            "sample_worker_active,%llu\n"
            "sample_other_active,%llu\n"
            "sample_worker_threads_tracked,%llu\n"
            "dag_task_hours_ok,%d\n"
            "write_gs_obj_vt_rva,0x%08X\n"
            "write_gs_fn1_rva,0x%08X\n"
            "uai_commit_rtti_hits,%llu\n"
            "uai_commit_rtti_misses,%llu\n"
            "uai_commit_empty_vecs,%llu\n"
            "uai_commit_non_gcmd_calls,%llu\n"
            "uai_commit_gcmd_calls,%llu\n"
            "uai_commit_rf_skipped,%llu\n"
            "pop_apply_state_hits,%llu\n"
            "pop_apply_state_misses,%llu\n"
            "pop_apply_country_hits,%llu\n"
            "pop_apply_country_misses,%llu\n"
            "pop_apply_rf_skipped,%llu\n"
            "wm_multi_calls,%llu\n"
            "wm_total_s,%.6f\n"
            "wm_workers_s,%.6f\n"
            "wm_concat_s,%.6f\n"
            "wm_sec_prereserves,%llu\n"
            "wm_out_prereserves,%llu\n"
            "wm_normal_pool_upgrades,%llu\n"
            "main_lock_ui_obj_vt_rva,0x%08X\n"
            "main_lock_ui_fn2_rva,0x%08X\n",
            g_burst_intraday_only ? "intraday" : "multiday",
            static_cast<unsigned>(g_burst_max_ticks),
            g_burst_budget_ms,
            static_cast<unsigned>(g_main_sync_sleep_ms),
            static_cast<unsigned>(g_main_lock_pace_ms.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_main_lock_skip_ms.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_main_lock_skip_mode.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_fast_hooks_mask.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_fast_hooks_installed.load(std::memory_order_relaxed)),
            g_txn_scope_count,
            g_objref_get_hooks_count,
            static_cast<unsigned long long>(g_ai_budget_cache_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_ai_budget_cache_misses.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_fast_skips.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_empty_skips.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_fallbacks.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_fast_loop_runs.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_helper_calls.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_removals.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai3_creates.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_s20_c4_list_len_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_s20_dirty_par_items_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_rf_guard_fast_exits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_rf_guard_timer_exits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_s20_c3_par_batches.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_s20_c3_par_items.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_s20_c3_serial_items.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_s20_c3_dirty_marks.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_par_batches.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_par_queries.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_par_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_par_pos_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_c1_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_c2_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sai_scope_resets.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_v17_tls_overflow_threads.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(v17_tot.pdx_wake_workers_calls),
            static_cast<unsigned long long>(v17_tot.pdx_wake_bug_avoided),
            static_cast<unsigned long long>(g_uai_par_batches.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_active_ais.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_entries_total.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_const_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_objref_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_cid_cache_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_cid_cache_misses.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_loop_v17_entries.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_loop_v17_const_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_loop_v17_objref_hits.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uai_loop_v17_cid_misses.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uac5_stage_skips.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uac5_stage_serial.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uac5_stage_par.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_uac5_dirty_items.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(v17_tot.rf_guard_v17_fast_exits),
            static_cast<unsigned long long>(v17_tot.rf_guard_v17_timer_exits),
            static_cast<unsigned long long>(v17_tot.mod_empty_memcpy_calls),
            static_cast<unsigned long long>(v17_tot.mod_empty_memcpy_zero_fallbacks),
            static_cast<unsigned long long>(v17_tot.rml_small_serial_calls),
            static_cast<unsigned long long>(v17_tot.rml_small_serial_items),
            static_cast<unsigned long long>(g_strdb_deferred_swaps.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_pdx_wait_helped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_trigger_access_fails.load(std::memory_order_relaxed)),
            g_profile_dag_enabled ? 1 : 0,
            g_dag_runner_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_autosave_zip_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            static_cast<unsigned long long>(g_autosave_zip_calls.load(std::memory_order_relaxed)),
            autosave_zip_s,
            static_cast<unsigned long long>(g_autosave_zip_cycles_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_autosave_zip_last_method.load(std::memory_order_relaxed)),
            g_autosave_zip_last_level.load(std::memory_order_relaxed),
            static_cast<unsigned long long>(g_autosave_zip_rewrites.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_dag_unknown_calls.load(std::memory_order_relaxed)),
            g_profile_cmds_enabled ? 1 : 0,
            g_exec_cmd_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_update_after_cmd_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_recalc_mod_walk_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_dag_par_head_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            static_cast<unsigned>(g_midnight_xray_hooks_count.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_exec_cmd_total_calls.load(std::memory_order_relaxed)),
            exec_cmd_total_s,
            static_cast<unsigned long long>(g_exec_cmd_overflow_calls.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_update_after_cmd_in_calls.load(std::memory_order_relaxed)),
            update_after_cmd_in_s,
            static_cast<unsigned long long>(g_update_after_cmd_in_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_update_after_cmd_out_calls.load(std::memory_order_relaxed)),
            update_after_cmd_out_s,
            static_cast<unsigned long long>(g_update_after_cmd_out_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_recalc_mod_tick_calls.load(std::memory_order_relaxed)),
            recalc_mod_tick_s,
            static_cast<unsigned long long>(g_recalc_mod_tick_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_recalc_mod_cmd_calls.load(std::memory_order_relaxed)),
            recalc_mod_cmd_s,
            static_cast<unsigned long long>(g_recalc_mod_cmd_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_recalc_mod_other_calls.load(std::memory_order_relaxed)),
            recalc_mod_other_s,
            static_cast<unsigned long long>(g_recalc_mod_other_cyc.load(std::memory_order_relaxed)),
            g_post_msg_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_event_cmd_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_main_sync_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_autosave_cmd_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_app_lock_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_iat_rel_srw_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            g_main_lock_caller0_hooked.load(std::memory_order_relaxed) ? 1 : 0,
            static_cast<unsigned>(g_tick_cmd_tid.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_event_cmd_tid.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_post_msg_tid.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_main_sync_tid.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_autosave_tid.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_gslock_other_tid.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_ticks_total.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_ticks_from_main.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_ticks_from_burst.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_burst_aborted_on_entry.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_5b03_suppressed.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_5b03_forwarded.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_stops_guard.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_stops_autosave.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_stops_intraday_18.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_stops_max_ticks.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_stops_budget.load(std::memory_order_relaxed)),
            g_run_until_hours,
            static_cast<unsigned long long>(g_stops_run_until.load(std::memory_order_relaxed)),
            g_last_guard_reason.load(std::memory_order_relaxed),
            g_first_speed_seen.load(std::memory_order_relaxed),
            g_first_hour_seen.load(std::memory_order_relaxed),
            g_last_hour_seen.load(std::memory_order_relaxed),
            g_diag_blk_24.load(std::memory_order_relaxed),
            g_diag_blk_0c.load(std::memory_order_relaxed),
            g_diag_blk_6c.load(std::memory_order_relaxed),
            g_diag_blk_byte.load(std::memory_order_relaxed),
            tick_span_s,
            tick_exec_sum_s,
            static_cast<unsigned long long>(g_tick_exec_cycles_sum.load(std::memory_order_relaxed)),
            tick_midnight_s,
            tick_non_midnight_s,
            outside_exec_s,
            static_cast<unsigned long long>(g_event_calls.load(std::memory_order_relaxed)),
            event_exec_s,
            static_cast<unsigned long long>(g_event_cycles_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_gap_midnight_cnt.load(std::memory_order_relaxed)),
            gap_midnight_s,
            static_cast<unsigned long long>(g_gap_midnight_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_gap_non_midnight_cnt.load(std::memory_order_relaxed)),
            gap_non_midnight_s,
            static_cast<unsigned long long>(g_gap_non_midnight_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_main_sync_calls.load(std::memory_order_relaxed)),
            main_sync_s,
            static_cast<unsigned long long>(g_main_sync_cycles_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_main_sync_sim_calls.load(std::memory_order_relaxed)),
            main_sync_sim_s,
            static_cast<unsigned long long>(g_main_sync_sim_cycles_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_main_sync_sleeps.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_autosave_calls.load(std::memory_order_relaxed)),
            autosave_exec_s,
            static_cast<unsigned long long>(g_autosave_cycles_sum.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_gslock_sim_calls.load(std::memory_order_relaxed)),
            gslock_sim_hold_s,
            static_cast<unsigned long long>(g_gslock_sim_hold_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_gslock_other_calls.load(std::memory_order_relaxed)),
            gslock_other_hold_s,
            static_cast<unsigned long long>(g_gslock_other_hold_cyc.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_main_lock_paces.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_main_lock_runs.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_main_lock_skips.load(std::memory_order_relaxed)),
            g_cpu_sample_enabled ? 1 : 0,
            static_cast<unsigned>(g_cpu_sample_mode.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sample_rounds.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sample_sim_active.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sample_worker_active.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sample_other_active.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_sample_worker_threads_tracked.load(std::memory_order_relaxed)),
            dag_task_hours_ok,
            static_cast<unsigned>(g_write_gs_obj_vt_rva.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_write_gs_fn1_rva.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(v17_tot.uai_commit_rtti_hits),
            static_cast<unsigned long long>(v17_tot.uai_commit_rtti_misses),
            static_cast<unsigned long long>(v17_tot.uai_commit_empty_vecs),
            static_cast<unsigned long long>(v17_tot.uai_commit_non_gcmd_calls),
            static_cast<unsigned long long>(v17_tot.uai_commit_gcmd_calls),
            static_cast<unsigned long long>(v17_tot.uai_commit_rf_skipped),
            static_cast<unsigned long long>(v17_tot.pop_apply_state_hits),
            static_cast<unsigned long long>(v17_tot.pop_apply_state_misses),
            static_cast<unsigned long long>(v17_tot.pop_apply_country_hits),
            static_cast<unsigned long long>(v17_tot.pop_apply_country_misses),
            static_cast<unsigned long long>(v17_tot.pop_apply_rf_skipped),
            static_cast<unsigned long long>(g_wm_multi_calls.load(std::memory_order_relaxed)),
            wm_total_s,
            wm_workers_s,
            wm_concat_s,
            static_cast<unsigned long long>(g_wm_sec_prereserves.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_wm_out_prereserves.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_wm_normal_pool_upgrades.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_main_lock_ui_obj_vt_rva.load(std::memory_order_relaxed)),
            static_cast<unsigned>(g_main_lock_ui_fn2_rva.load(std::memory_order_relaxed)));
        WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_burst.csv", buf);

        std::vector<LockCallerEntry> callers;
        AcquireSRWLockExclusive(&g_lock_callers_srw);
        callers.assign(g_lock_callers, g_lock_callers + g_lock_caller_count);
        ReleaseSRWLockExclusive(&g_lock_callers_srw);
        if (!callers.empty()) {
            std::sort(callers.begin(), callers.end(), [](const LockCallerEntry& a, const LockCallerEntry& b) {
                return a.hold_qpc > b.hold_qpc;
            });
            std::string ccsv = "rank,caller0_rva,caller1_rva,calls,hold_s,mean_ms,hold_cycles\n";
            for (size_t i = 0; i < callers.size(); ++i) {
                const auto& e = callers[i];
                const double hs = static_cast<double>(e.hold_qpc) * inv_s;
                const double mean_ms = (e.calls > 0) ? (hs * 1000.0 / static_cast<double>(e.calls)) : 0.0;
                char ln[256];
                std::snprintf(ln, sizeof(ln), "%zu,0x%08X,0x%08X,%llu,%.6f,%.3f,%llu\n",
                    i, e.rva0, e.rva1,
                    static_cast<unsigned long long>(e.calls),
                    hs, mean_ms,
                    static_cast<unsigned long long>(e.hold_cyc));
                ccsv.append(ln);
            }
            WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_lock_callers.csv", ccsv);
        }

        if (g_cpu_sample_enabled && g_sample_rounds.load(std::memory_order_relaxed) > 0u) {
            struct HotRow {
                uint32_t rva = 0;
                uint32_t sim = 0;
                uint32_t wrk = 0;
                uint32_t oth = 0;
                uint64_t tot = 0;
            };
            std::vector<HotRow> rows;
            rows.reserve(256);
            uint64_t grand_total = 0;
            for (size_t i = 0; i < kHotFuncBuckets; ++i) {
                const uint32_t rva = g_hot_buckets[i].func_rva.load(std::memory_order_relaxed);
                if (rva == 0u) continue;
                const uint32_t sh = g_hot_buckets[i].sim_hits.load(std::memory_order_relaxed);
                const uint32_t wh = g_hot_buckets[i].worker_hits.load(std::memory_order_relaxed);
                const uint32_t oh = g_hot_buckets[i].other_hits.load(std::memory_order_relaxed);
                const uint64_t tot = static_cast<uint64_t>(sh) + static_cast<uint64_t>(wh) + static_cast<uint64_t>(oh);
                if (tot == 0u) continue;
                grand_total += tot;
                rows.push_back(HotRow{rva, sh, wh, oh, tot});
            }
            std::sort(rows.begin(), rows.end(), [](const HotRow& a, const HotRow& b) {
                return a.tot > b.tot;
            });
            std::string hcsv = "rank,func_rva,total_hits,sim_hits,worker_hits,other_hits,pct_total\n";
            const size_t lim = std::min<size_t>(rows.size(), 100u);
            for (size_t i = 0; i < lim; ++i) {
                const auto& r = rows[i];
                const double pct = (grand_total > 0u) ? (100.0 * static_cast<double>(r.tot) / static_cast<double>(grand_total)) : 0.0;
                char ln[256];
                std::snprintf(ln, sizeof(ln), "%zu,0x%08X,%llu,%u,%u,%u,%.3f\n",
                    i, r.rva,
                    static_cast<unsigned long long>(r.tot),
                    static_cast<unsigned>(r.sim),
                    static_cast<unsigned>(r.wrk),
                    static_cast<unsigned>(r.oth),
                    pct);
                hcsv.append(ln);
            }
            WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_hotfuncs.csv", hcsv);
        }

        if (g_profile_dag_enabled && g_dag_slot_count > 0u) {
            struct DagRow {
                size_t idx = 0;
                uint64_t calls = 0;
                uint64_t qpc_sum = 0;
                uint64_t qpc_max = 0;
                uint64_t cyc = 0;
                uint64_t par_calls = 0;
                uint64_t par_qpc_sum = 0;
            };
            std::vector<DagRow> drows;
            drows.reserve(g_dag_slot_count);
            for (size_t i = 0; i < g_dag_slot_count; ++i) {
                const uint64_t c = g_dag_slots[i].calls.load(std::memory_order_relaxed);
                if (c == 0u) continue;
                drows.push_back(DagRow{
                    i,
                    c,
                    g_dag_slots[i].qpc_sum.load(std::memory_order_relaxed),
                    g_dag_slots[i].qpc_max.load(std::memory_order_relaxed),
                    g_dag_slots[i].cycles_sum.load(std::memory_order_relaxed),
                    g_dag_slots[i].par_calls.load(std::memory_order_relaxed),
                    g_dag_slots[i].par_qpc_sum.load(std::memory_order_relaxed),
                });
            }
            std::sort(drows.begin(), drows.end(), [](const DagRow& a, const DagRow& b) {
                return a.qpc_sum > b.qpc_sum;
            });
            std::string dcsv = "rank,mangled_rtti_name,vtable_rva,slot6_rva,slot7_rva,calls,total_s,max_ms,mean_us,total_cycles,pct_exec,par_calls,par_s,prep_s\n";
            dcsv.reserve(drows.size() * 224 + 256);
            for (size_t i = 0; i < drows.size(); ++i) {
                const auto& r = drows[i];
                const auto& s = g_dag_slots[r.idx];
                const double tot_s = static_cast<double>(r.qpc_sum) * inv_s;
                const double max_ms = static_cast<double>(r.qpc_max) * inv_s * 1000.0;
                const double mean_us = (r.calls > 0u) ? (tot_s * 1000000.0 / static_cast<double>(r.calls)) : 0.0;
                const double pct = (tick_exec_sum_s > 0.0) ? (100.0 * tot_s / tick_exec_sum_s) : 0.0;
                const double par_s = static_cast<double>(r.par_qpc_sum) * inv_s;
                const double prep_s = (tot_s > par_s) ? (tot_s - par_s) : 0.0;
                char ln[576];
                std::snprintf(ln, sizeof(ln),
                    "%zu,\"%s\",0x%08X,0x%08X,0x%08X,%llu,%.6f,%.3f,%.3f,%llu,%.3f,%llu,%.6f,%.6f\n",
                    i, s.name, s.vtable_rva, s.slot6_rva, s.slot7_rva,
                    static_cast<unsigned long long>(r.calls),
                    tot_s, max_ms, mean_us,
                    static_cast<unsigned long long>(r.cyc),
                    pct,
                    static_cast<unsigned long long>(r.par_calls),
                    par_s, prep_s);
                dcsv.append(ln);
            }
            WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_dag_profile.csv", dcsv);
        }

        if (g_profile_cmds_enabled) {
            std::vector<CmdProfileEntry> cmds;
            AcquireSRWLockExclusive(&g_cmd_profile_srw);
            cmds.assign(g_cmd_profile, g_cmd_profile + g_cmd_profile_count);
            ReleaseSRWLockExclusive(&g_cmd_profile_srw);
            std::sort(cmds.begin(), cmds.end(), [](const CmdProfileEntry& a, const CmdProfileEntry& b) {
                return a.qpc_sum > b.qpc_sum;
            });
            std::string pcsv = "rank,name,vtable_rva,mode,calls,total_s,max_ms,mean_us,total_cycles\n";
            pcsv.reserve(cmds.size() * 192 + 128);
            for (size_t i = 0; i < cmds.size(); ++i) {
                const auto& e = cmds[i];
                const double tot_s = static_cast<double>(e.qpc_sum) * inv_s;
                const double max_ms = static_cast<double>(e.qpc_max) * inv_s * 1000.0;
                const double mean_us = (e.calls > 0u) ? (tot_s * 1000000.0 / static_cast<double>(e.calls)) : 0.0;
                char ln[384];
                std::snprintf(ln, sizeof(ln),
                    "%zu,\"%s\",0x%08X,%d,%llu,%.6f,%.3f,%.3f,%llu\n",
                    i, e.name, e.vtable_rva, e.mode,
                    static_cast<unsigned long long>(e.calls),
                    tot_s, max_ms, mean_us,
                    static_cast<unsigned long long>(e.cycles_sum));
                pcsv.append(ln);
            }
            WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_cmd_profile.csv", pcsv);

            // v13 Midnight & Block-B Deep X-Ray CSV
            std::string xcsv = "name,rva,hooked,in_calls,in_s,in_max_ms,in_cycles,out_calls,out_s,out_max_ms,out_cycles\n";
            xcsv.reserve(4096);
            for (size_t i = 0; i < kNumMidnightXraySlots; ++i) {
                const auto& s = g_xray_slots[i];
                const uint64_t ic = s.in_calls.load(std::memory_order_relaxed);
                const double is = static_cast<double>(s.in_qpc.load(std::memory_order_relaxed)) * inv_s;
                const double im = static_cast<double>(s.in_max.load(std::memory_order_relaxed)) * inv_s * 1000.0;
                const uint64_t icyc = s.in_cyc.load(std::memory_order_relaxed);
                const uint64_t oc = s.out_calls.load(std::memory_order_relaxed);
                const double os = static_cast<double>(s.out_qpc.load(std::memory_order_relaxed)) * inv_s;
                const double om = static_cast<double>(s.out_max.load(std::memory_order_relaxed)) * inv_s * 1000.0;
                const uint64_t ocyc = s.out_cyc.load(std::memory_order_relaxed);
                char ln[384];
                std::snprintf(ln, sizeof(ln),
                    "\"%s\",0x%08X,%d,%llu,%.6f,%.3f,%llu,%llu,%.6f,%.3f,%llu\n",
                    s.name, s.rva, s.hooked ? 1 : 0,
                    static_cast<unsigned long long>(ic), is, im, static_cast<unsigned long long>(icyc),
                    static_cast<unsigned long long>(oc), os, om, static_cast<unsigned long long>(ocyc));
                xcsv.append(ln);
            }
            {
                const uint32_t raw_min_g = g_rml_min_grain.load(std::memory_order_relaxed);
                const uint32_t min_g = (raw_min_g == 0xFFFFFFFFu) ? 0u : raw_min_g;
                const uint32_t max_g = g_rml_max_grain.load(std::memory_order_relaxed);
                const uint32_t max_w = g_rml_max_workers_seen.load(std::memory_order_relaxed);
                const double ser_s = static_cast<double>(g_rml_serial_qpc.load(std::memory_order_relaxed)) * inv_s;
                const double par_s = static_cast<double>(g_rml_parallel_qpc.load(std::memory_order_relaxed)) * inv_s;
                char ln[512];
                std::snprintf(ln, sizeof(ln),
                    "\"recalc_mod_layer_par_summary\",0x%08X,%d,%llu,%.6f,%.3f,%llu,%llu,%.6f,%.3f,%llu\n",
                    static_cast<unsigned>(kRvaRecalcModLayerPar),
                    g_recalc_mod_layer_par_hooked.load(std::memory_order_relaxed) ? 1 : 0,
                    static_cast<unsigned long long>(g_rml_parallel_calls.load(std::memory_order_relaxed)),
                    par_s,
                    static_cast<double>(max_w),
                    static_cast<unsigned long long>(g_rml_parallel_cyc.load(std::memory_order_relaxed)),
                    static_cast<unsigned long long>(g_rml_serial_mode3_calls.load(std::memory_order_relaxed) +
                                                    g_rml_serial_1task_calls.load(std::memory_order_relaxed)),
                    ser_s,
                    static_cast<double>(max_g),
                    static_cast<unsigned long long>(g_rml_serial_cyc.load(std::memory_order_relaxed)));
                xcsv.append(ln);
                std::snprintf(ln, sizeof(ln),
                    "\"recalc_mod_layer_par_items\",0x%08X,%d,%llu,%.6f,%.3f,%llu,%llu,%.6f,%.3f,%llu\n",
                    static_cast<unsigned>(kRvaRecalcModLayerPar),
                    g_recalc_mod_layer_par_hooked.load(std::memory_order_relaxed) ? 1 : 0,
                    static_cast<unsigned long long>(g_rml_calls.load(std::memory_order_relaxed)),
                    static_cast<double>(g_rml_zero_item_calls.load(std::memory_order_relaxed)),
                    static_cast<double>(min_g),
                    static_cast<unsigned long long>(g_rml_total_items.load(std::memory_order_relaxed)),
                    static_cast<unsigned long long>(g_rml_serial_mode3_calls.load(std::memory_order_relaxed)),
                    static_cast<double>(g_rml_serial_1task_calls.load(std::memory_order_relaxed)),
                    static_cast<double>(g_rml_serial_items.load(std::memory_order_relaxed)),
                    static_cast<unsigned long long>(g_rml_parallel_items.load(std::memory_order_relaxed)));
                xcsv.append(ln);
                const uint64_t hcalls = g_sai3_helper_calls.load(std::memory_order_relaxed);
                if (hcalls > 0u) {
                    const double hs = static_cast<double>(g_sai3_helper_qpc.load(std::memory_order_relaxed)) * inv_s;
                    std::snprintf(ln, sizeof(ln),
                        "\"synced_ai_call3_helper\",0x%08X,1,0,0.000000,0.000,0,%llu,%.6f,0.000,0\n",
                        static_cast<unsigned>(kRvaSai3SelectCandFn),
                        static_cast<unsigned long long>(hcalls), hs);
                    xcsv.append(ln);
                }
                for (size_t si = 0; si < kNumS20SubSlots; ++si) {
                    const uint64_t sc = g_s20_sub[si].calls.load(std::memory_order_relaxed);
                    if (sc == 0u) continue;
                    const double ss = static_cast<double>(g_s20_sub[si].qpc.load(std::memory_order_relaxed)) * inv_s;
                    std::snprintf(ln, sizeof(ln),
                        "\"%s\",0x%08X,1,%llu,%.6f,0.000,0,0,0.000000,0.000,0\n",
                        g_s20_sub[si].name, g_s20_sub[si].rva,
                        static_cast<unsigned long long>(sc), ss);
                    xcsv.append(ln);
                }
            }
            WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_midnight_xray.csv", xcsv);

            // v18a1 UpdateAI::Commit sub-bucket & non-GameCommand vtable CSV
            if (g_uai_sub_prof.can_exec_calls > 0u || g_uai_sub_prof.delete_calls > 0u) {
                std::string ucsv = "kind,name,vt_rva,calls,total_s,mean_us\n";
                auto add_sub = [&](const char* nm, uint64_t calls, uint64_t qpc) {
                    const double s = static_cast<double>(qpc) * inv_s;
                    const double mus = (calls > 0u) ? (s * 1000000.0 / static_cast<double>(calls)) : 0.0;
                    char ln[256];
                    std::snprintf(ln, sizeof(ln), "bucket,\"%s\",0x00000000,%llu,%.6f,%.3f\n",
                        nm, static_cast<unsigned long long>(calls), s, mus);
                    ucsv.append(ln);
                };
                add_sub("can_exec_vt6", g_uai_sub_prof.can_exec_calls, g_uai_sub_prof.can_exec_qpc);
                add_sub("rtti_cache", g_uai_sub_prof.rtti_calls, g_uai_sub_prof.rtti_qpc);
                add_sub("non_gcmd_vt7", g_uai_sub_prof.non_gcmd_calls, g_uai_sub_prof.non_gcmd_qpc);
                add_sub("exec_gcmd", g_uai_sub_prof.exec_gcmd_calls, g_uai_sub_prof.exec_gcmd_qpc);
                add_sub("rf_guard", g_uai_sub_prof.rf_guard_calls, g_uai_sub_prof.rf_guard_qpc);
                add_sub("delete_vt0", g_uai_sub_prof.delete_calls, g_uai_sub_prof.delete_qpc);

                std::vector<UaiNonGcmdVtEntry> vts(g_uai_non_gcmd_vts, g_uai_non_gcmd_vts + g_uai_non_gcmd_vt_count);
                std::sort(vts.begin(), vts.end(), [](const UaiNonGcmdVtEntry& a, const UaiNonGcmdVtEntry& b) {
                    return a.qpc > b.qpc;
                });
                for (const auto& e : vts) {
                    const double s = static_cast<double>(e.qpc) * inv_s;
                    const double mus = (e.calls > 0u) ? (s * 1000000.0 / static_cast<double>(e.calls)) : 0.0;
                    char ln[320];
                    std::snprintf(ln, sizeof(ln), "non_gcmd_vt,\"%s\",0x%08X,%llu,%.6f,%.3f\n",
                        e.name, e.vt_rva, static_cast<unsigned long long>(e.calls), s, mus);
                    ucsv.append(ln);
                }
                WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_uai_commit.csv", ucsv);
            }

            // v13 CModifier::AddScaled input & probe histogram CSV
            const uint32_t n_tls = std::min<uint32_t>(
                g_mod_scale_tls_count.load(std::memory_order_relaxed),
                static_cast<uint32_t>(kMaxModScaleThreads));
            ModScaleTlsStats tot{};
            for (uint32_t ti = 0; ti < n_tls; ++ti) {
                const auto& s = g_mod_scale_tls[ti];
                tot.calls += s.calls;
                tot.empty_src_calls += s.empty_src_calls;
                tot.dst_empty_calls += s.dst_empty_calls;
                tot.reserve_skipped += s.reserve_skipped;
                tot.reserve_called += s.reserve_called;
                tot.scale_aliased_calls += s.scale_aliased_calls;
                tot.scale_zero_calls += s.scale_zero_calls;
                tot.scale_zero_entries += s.scale_zero_entries;
                tot.entries += s.entries;
                tot.hits += s.hits;
                tot.empty_slot_inserts += s.empty_slot_inserts;
                tot.rh_steal1_inserts += s.rh_steal1_inserts;
                tot.rh_chain_inserts += s.rh_chain_inserts;
                tot.zero_delta_skips += s.zero_delta_skips;
                tot.fallback_inserts += s.fallback_inserts;
                tot.zero_erases += s.zero_erases;
                tot.scale_pos100k_entries += s.scale_pos100k_entries;
                tot.scale_neg100k_entries += s.scale_neg100k_entries;
                tot.scale_small_fit_entries += s.scale_small_fit_entries;
                tot.scale_above_thresh_fit_i64_entries += s.scale_above_thresh_fit_i64_entries;
                tot.scale_wide_128_entries += s.scale_wide_128_entries;
                tot.scale_overflow_entries += s.scale_overflow_entries;
                tot.unit_calls += s.unit_calls;
                tot.consec_unit_calls += s.consec_unit_calls;
                tot.consec_unit_entries += s.consec_unit_entries;
                if (s.max_unit_run_calls > tot.max_unit_run_calls) {
                    tot.max_unit_run_calls = s.max_unit_run_calls;
                }
                tot.dst_lf_non_half_calls += s.dst_lf_non_half_calls;
                if (s.dst_lf_x1000 > tot.dst_lf_x1000) {
                    tot.dst_lf_x1000 = s.dst_lf_x1000;
                }
            }
            if (tot.calls > 0u) {
                char msc[4096];
                std::snprintf(msc, sizeof(msc),
                    "metric,value\n"
                    "tls_threads,%u\n"
                    "calls,%llu\n"
                    "empty_src_calls,%llu\n"
                    "dst_empty_calls,%llu\n"
                    "reserve_skipped,%llu\n"
                    "reserve_called,%llu\n"
                    "scale_aliased_calls,%llu\n"
                    "scale_zero_calls,%llu\n"
                    "scale_zero_entries,%llu\n"
                    "entries,%llu\n"
                    "hits,%llu\n"
                    "empty_slot_inserts,%llu\n"
                    "rh_steal1_inserts,%llu\n"
                    "rh_chain_inserts,%llu\n"
                    "zero_delta_skips,%llu\n"
                    "fallback_inserts,%llu\n"
                    "zero_erases,%llu\n"
                    "scale_pos100k_entries,%llu\n"
                    "scale_neg100k_entries,%llu\n"
                    "scale_small_fit_entries,%llu\n"
                    "scale_above_thresh_fit_i64_entries,%llu\n"
                    "scale_wide_128_entries,%llu\n"
                    "scale_overflow_entries,%llu\n"
                    "unit_calls,%llu\n"
                    "consec_unit_calls,%llu\n"
                    "consec_unit_entries,%llu\n"
                    "max_unit_run_calls,%llu\n"
                    "dst_lf_non_half_calls,%llu\n"
                    "dst_lf_x1000,%llu\n",
                    static_cast<unsigned>(n_tls),
                    static_cast<unsigned long long>(tot.calls),
                    static_cast<unsigned long long>(tot.empty_src_calls),
                    static_cast<unsigned long long>(tot.dst_empty_calls),
                    static_cast<unsigned long long>(tot.reserve_skipped),
                    static_cast<unsigned long long>(tot.reserve_called),
                    static_cast<unsigned long long>(tot.scale_aliased_calls),
                    static_cast<unsigned long long>(tot.scale_zero_calls),
                    static_cast<unsigned long long>(tot.scale_zero_entries),
                    static_cast<unsigned long long>(tot.entries),
                    static_cast<unsigned long long>(tot.hits),
                    static_cast<unsigned long long>(tot.empty_slot_inserts),
                    static_cast<unsigned long long>(tot.rh_steal1_inserts),
                    static_cast<unsigned long long>(tot.rh_chain_inserts),
                    static_cast<unsigned long long>(tot.zero_delta_skips),
                    static_cast<unsigned long long>(tot.fallback_inserts),
                    static_cast<unsigned long long>(tot.zero_erases),
                    static_cast<unsigned long long>(tot.scale_pos100k_entries),
                    static_cast<unsigned long long>(tot.scale_neg100k_entries),
                    static_cast<unsigned long long>(tot.scale_small_fit_entries),
                    static_cast<unsigned long long>(tot.scale_above_thresh_fit_i64_entries),
                    static_cast<unsigned long long>(tot.scale_wide_128_entries),
                    static_cast<unsigned long long>(tot.scale_overflow_entries),
                    static_cast<unsigned long long>(tot.unit_calls),
                    static_cast<unsigned long long>(tot.consec_unit_calls),
                    static_cast<unsigned long long>(tot.consec_unit_entries),
                    static_cast<unsigned long long>(tot.max_unit_run_calls),
                    static_cast<unsigned long long>(tot.dst_lf_non_half_calls),
                    static_cast<unsigned long long>(tot.dst_lf_x1000));
                WriteTextFileWin32(g_log_dir + L"\\v3opt_proto_mod_scale_stats.csv", msc);
            }
        }
    }
}

void InitializeInMemoryProto() {
    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_qpc_freq = freq.QuadPart;
    g_pace_trigger_qpc = (g_qpc_freq > 0) ? static_cast<uint64_t>((g_qpc_freq * 15LL) / 10000LL) : 0ULL;

    HMODULE host = GetModuleHandleW(nullptr);
    if (!ReadHostPeInfo(host, g_host_base, g_host_size, g_host_timestamp)) return;

    std::wstring selftest_env;
    const bool allow_selftest = GetEnvW(L"V3OPT_PROTO_SELFTEST", selftest_env) && selftest_env == L"1";
    g_is_v3_1153 = (g_host_timestamp == kVictoria3_1153_TimeDateStamp);
    if (!g_is_v3_1153 && !allow_selftest) {
        return; // Fail safe on unknown binaries or different Victoria 3 versions
    }

    if (!GetCanonicalAllowedLogDir(g_log_dir)) {
        return; // Refuse to operate without explicit writable V3OPT_PROTO_LOG_DIR outside game/system dirs.
    }

    std::wstring mode_w;
    if (GetEnvW(L"V3OPT_PROTO_MODE", mode_w)) {
        const std::wstring ml = ToLower(mode_w);
        if (ml == L"profile_vtable") {
            g_mode = "profile_vtable";
        } else if (ml == L"tick_burst") {
            g_mode = "tick_burst";
        } else {
            g_mode = "discover";
        }
    } else {
        g_mode = "discover";
    }

    g_enabled = true;

    // Read verified v1.15.3 global CVar bytes (read-only)
    if (g_is_v3_1153) {
        const auto* p_ft = reinterpret_cast<const uint8_t*>(g_host_base + 0x0543A574ULL);
        const auto* p_rf = reinterpret_cast<const uint8_t*>(g_host_base + 0x0543A575ULL);
        const auto* p_ml = reinterpret_cast<const uint32_t*>(g_host_base + 0x05443C30ULL);
        if (IsReadableMemory(p_ft, 1) && IsReadableMemory(p_rf, 1) && IsReadableMemory(p_ml, sizeof(uint32_t))) {
            g_cvar_fasttick = *p_ft;
            g_cvar_render_frame = *p_rf;
            g_cvar_min_lock_ms = *p_ml;
            g_cvars_read = true;
        }
    }

    // Discover all concrete CTickTask_* / NTickTasks::* vtables in live host memory
    auto tasks = v3opt::DiscoverTickTaskVtables(host);
    g_discovered.reserve(tasks.size());
    for (const auto& t : tasks) {
        DiscoveredRow row;
        row.name = t.mangled_name;
        row.vtable_rva = t.vtable_rva;
        const auto* vt = reinterpret_cast<const uintptr_t*>(g_host_base + t.vtable_rva);
        for (size_t k = 0; k < kInspectVtableSlots; ++k) {
            if (IsReadableMemory(vt + k, sizeof(uintptr_t))) {
                const uintptr_t fn_va = vt[k];
                if (fn_va >= g_host_base &&
                    fn_va - g_host_base < g_host_size &&
                    IsInExecutableSection(fn_va)) {
                    row.slot_rvas[k] = static_cast<uint32_t>(fn_va - g_host_base);
                }
            }
        }
        g_discovered.push_back(std::move(row));
    }

    if (g_mode == "profile_vtable") {
        std::wstring slot_w;
        if (!GetEnvW(L"V3OPT_PROTO_VTABLE_SLOT", slot_w)) return;
        const int slot_idx = static_cast<int>(std::wcstol(slot_w.c_str(), nullptr, 10));
        if (slot_idx < 0 || slot_idx >= static_cast<int>(kInspectVtableSlots)) return;

        g_wrapped_slot_index = slot_idx;
        const size_t limit = std::min(g_discovered.size(), kMaxProfileSlots);
        size_t installed = 0;
        for (size_t i = 0; i < limit; ++i) {
            const auto& r = g_discovered[i];
            if (r.slot_rvas[slot_idx] == 0) continue;
            auto* entry_ptr = reinterpret_cast<uintptr_t*>(
                g_host_base + r.vtable_rva + static_cast<size_t>(slot_idx) * sizeof(uintptr_t));
            if (!IsReadableMemory(entry_ptr, sizeof(uintptr_t))) continue;

            const uintptr_t orig_va = *entry_ptr;
            if (orig_va < g_host_base ||
                orig_va - g_host_base >= g_host_size ||
                !IsInExecutableSection(orig_va)) {
                continue;
            }

            auto& slot = g_slots[installed];
            slot.orig = reinterpret_cast<GenericVcallFn>(orig_va);
            slot.vtable_entry_ptr = entry_ptr;
            slot.vtable_rva = r.vtable_rva;
            slot.slot_rva = r.slot_rvas[slot_idx];
            slot.calls.store(0, std::memory_order_relaxed);
            slot.qpc_sum.store(0, std::memory_order_relaxed);
            slot.qpc_max.store(0, std::memory_order_relaxed);
            slot.cycles_sum.store(0, std::memory_order_relaxed);
            slot.first_qpc.store(0, std::memory_order_relaxed);
            slot.last_qpc.store(0, std::memory_order_relaxed);
            std::snprintf(slot.name, sizeof(slot.name), "%s", r.name.c_str());

            DWORD old_prot = 0;
            if (VirtualProtect(entry_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                *entry_ptr = reinterpret_cast<uintptr_t>(kThunkTable[installed]);
                DWORD tmp = 0;
                VirtualProtect(entry_ptr, sizeof(uintptr_t), old_prot, &tmp);
                ++installed;
            }
        }
        g_active_slots = installed;
        if (installed > 0) {
            g_hooks_installed.store(true, std::memory_order_release);
        }
    } else if (g_mode == "tick_burst" && g_is_v3_1153) {
        g_veh_handle = AddVectoredExceptionHandler(0, &V3OptCrashVeh);
        g_run_until_hours = ParseRunUntilHoursFromCmdLine();
        std::wstring pol_w;
        if (GetEnvW(L"V3OPT_BURST_POLICY", pol_w) && ToLower(pol_w) == L"multiday") {
            g_burst_intraday_only = false;
            g_burst_max_ticks = 24;
        } else {
            g_burst_intraday_only = true;
            g_burst_max_ticks = 3;
        }

        std::wstring max_w;
        if (GetEnvW(L"V3OPT_BURST_MAX_TICKS", max_w)) {
            const long v = std::wcstol(max_w.c_str(), nullptr, 10);
            if (v >= 1 && v <= 512) {
                g_burst_max_ticks = static_cast<uint32_t>(v);
            }
        }

        std::wstring bud_w;
        if (GetEnvW(L"V3OPT_BURST_BUDGET_MS", bud_w)) {
            const double b = std::wcstod(bud_w.c_str(), nullptr);
            if (b >= 0.0 && b <= 10000.0) {
                g_burst_budget_ms = b;
            }
        }

        std::wstring slp_w;
        if (GetEnvW(L"V3OPT_MAIN_SYNC_SLEEP_MS", slp_w)) {
            const long s = std::wcstol(slp_w.c_str(), nullptr, 10);
            if (s >= 0 && s <= 100) {
                g_main_sync_sleep_ms = static_cast<uint32_t>(s);
            }
        }

        uint32_t pace_ms_val = 0u;
        std::wstring pace_w;
        if (GetEnvW(L"V3OPT_MAIN_LOCK_PACE_MS", pace_w)) {
            const long p = std::wcstol(pace_w.c_str(), nullptr, 10);
            if (p >= 0 && p <= 500) {
                pace_ms_val = static_cast<uint32_t>(p);
                g_main_lock_pace_ms.store(pace_ms_val, std::memory_order_relaxed);
            }
        }

        uint32_t skip_ms_val = 0u;
        std::wstring skip_w;
        if (GetEnvW(L"V3OPT_MAIN_LOCK_SKIP_MS", skip_w)) {
            const long s = std::wcstol(skip_w.c_str(), nullptr, 10);
            if (s >= 0 && s <= 5000) {
                skip_ms_val = static_cast<uint32_t>(s);
                g_main_lock_skip_ms.store(skip_ms_val, std::memory_order_relaxed);
                g_main_lock_skip_qpc = (g_qpc_freq > 0)
                    ? static_cast<uint64_t>((g_qpc_freq * static_cast<int64_t>(skip_ms_val)) / 1000LL)
                    : 0ULL;
            }
        }

        std::wstring smode_w;
        if (GetEnvW(L"V3OPT_MAIN_LOCK_SKIP_MODE", smode_w)) {
            const long sm = std::wcstol(smode_w.c_str(), nullptr, 10);
            if (sm >= 0 && sm <= 1) {
                g_main_lock_skip_mode.store(static_cast<uint32_t>(sm), std::memory_order_relaxed);
            }
        }

        uint32_t fast_hooks_val = 0u;
        std::wstring fh_w;
        if (GetEnvW(L"V3OPT_FAST_HOOKS", fh_w)) {
            const unsigned long fh = std::wcstoul(fh_w.c_str(), nullptr, 10);
            if (fh <= 0x7FFFFFFFul) {
                fast_hooks_val = static_cast<uint32_t>(fh);
                g_fast_hooks_mask.store(fast_hooks_val, std::memory_order_relaxed);
            }
        }

        std::wstring dag_w;
        if (GetEnvW(L"V3OPT_PROFILE_DAG", dag_w) && dag_w == L"1") {
            g_profile_dag_enabled = true;
        }

        std::wstring pcmd_w;
        if (GetEnvW(L"V3OPT_PROFILE_CMDS", pcmd_w) && pcmd_w == L"1") {
            g_profile_cmds_enabled = true;
        }

        std::wstring smp_w;
        if (GetEnvW(L"V3OPT_CPU_SAMPLE", smp_w) && smp_w == L"1") {
            g_cpu_sample_enabled = true;
        }

        std::wstring smpm_w;
        if (GetEnvW(L"V3OPT_CPU_SAMPLE_MODE", smpm_w)) {
            const long sm = std::wcstol(smpm_w.c_str(), nullptr, 10);
            if (sm >= 0 && sm <= 2) {
                g_cpu_sample_mode.store(static_cast<uint32_t>(sm), std::memory_order_relaxed);
            }
        }

        auto* entry = reinterpret_cast<uintptr_t*>(g_host_base + kRvaTickCmdVtableSlot);
        const uintptr_t expected_exec = static_cast<uintptr_t>(g_host_base + kRvaTickCmdExec);
        if (IsReadableMemory(entry, sizeof(uintptr_t)) && *entry == expected_exec) {
            DWORD old_prot = 0;
            if (VirtualProtect(entry, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                g_orig_tick_cmd_exec = reinterpret_cast<GenericVcallFn>(expected_exec);
                g_tick_cmd_slot_ptr = entry;
                *entry = reinterpret_cast<uintptr_t>(&TickCommandExecuteHook);
                DWORD tmp = 0;
                VirtualProtect(entry, sizeof(uintptr_t), old_prot, &tmp);
                g_hooks_installed.store(true, std::memory_order_release);
            }
        }

        auto* ev_entry = reinterpret_cast<uintptr_t*>(g_host_base + kRvaEventCmdVtableSlot);
        const uintptr_t expected_ev_exec = static_cast<uintptr_t>(g_host_base + kRvaEventCmdExec);
        if (IsReadableMemory(ev_entry, sizeof(uintptr_t)) && *ev_entry == expected_ev_exec) {
            DWORD old_prot = 0;
            if (VirtualProtect(ev_entry, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                g_orig_event_cmd_exec = reinterpret_cast<GenericVcallFn>(expected_ev_exec);
                g_event_cmd_slot_ptr = ev_entry;
                *ev_entry = reinterpret_cast<uintptr_t>(&EventCommandExecuteHook);
                DWORD tmp = 0;
                VirtualProtect(ev_entry, sizeof(uintptr_t), old_prot, &tmp);
                g_event_cmd_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }
        }

        auto* ms_entry = reinterpret_cast<uintptr_t*>(g_host_base + kRvaMainSyncVtableSlot);
        const uintptr_t expected_ms = static_cast<uintptr_t>(g_host_base + kRvaMainSyncFn);
        if (IsReadableMemory(ms_entry, sizeof(uintptr_t)) && *ms_entry == expected_ms) {
            DWORD old_prot = 0;
            if (VirtualProtect(ms_entry, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                g_orig_main_sync = reinterpret_cast<GenericVcallFn>(expected_ms);
                g_main_sync_slot_ptr = ms_entry;
                *ms_entry = reinterpret_cast<uintptr_t>(&MainThreadLoopSyncHook);
                DWORD tmp = 0;
                VirtualProtect(ms_entry, sizeof(uintptr_t), old_prot, &tmp);
                g_main_sync_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }
        }

        auto* as_entry = reinterpret_cast<uintptr_t*>(g_host_base + kRvaAutosaveCmdVtableSlot);
        const uintptr_t expected_as = static_cast<uintptr_t>(g_host_base + kRvaAutosaveCmdExec);
        if (IsReadableMemory(as_entry, sizeof(uintptr_t)) && *as_entry == expected_as) {
            DWORD old_prot = 0;
            if (VirtualProtect(as_entry, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                g_orig_autosave_cmd_exec = reinterpret_cast<GenericVcallFn>(expected_as);
                g_autosave_cmd_slot_ptr = as_entry;
                *as_entry = reinterpret_cast<uintptr_t>(&AutosaveCmdExecuteHook);
                DWORD tmp = 0;
                VirtualProtect(as_entry, sizeof(uintptr_t), old_prot, &tmp);
                g_autosave_cmd_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }
        }

        if (skip_ms_val > 0u || g_profile_cmds_enabled) {
            auto* ml0_entry = reinterpret_cast<uintptr_t*>(g_host_base + kRvaMainLockCaller0VtableSlot);
            const uintptr_t expected_ml0 = static_cast<uintptr_t>(g_host_base + kRvaMainLockCaller0Fn);
            if (IsReadableMemory(ml0_entry, sizeof(uintptr_t)) && *ml0_entry == expected_ml0) {
                DWORD old_prot = 0;
                if (VirtualProtect(ml0_entry, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                    g_orig_main_lock_caller0 = reinterpret_cast<GenericVcallFn>(expected_ml0);
                    g_main_lock_caller0_slot_ptr = ml0_entry;
                    *ml0_entry = reinterpret_cast<uintptr_t>(&MainLockCaller0Hook);
                    DWORD tmp = 0;
                    VirtualProtect(ml0_entry, sizeof(uintptr_t), old_prot, &tmp);
                    g_main_lock_caller0_hooked.store(true, std::memory_order_release);
                    g_hooks_installed.store(true, std::memory_order_release);
                }
            }
        }

        if (fast_hooks_val != 0u) {
            uint32_t inst_mask = 0u;
            if ((fast_hooks_val & 1u) != 0u) {
                static constexpr uint8_t kExpModGet[14] = {
                    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x7C, 0x24, 0x10, 0x4C, 0x8B, 0x59, 0x08
                };
                if (InstallInlinePatchRange(kRvaModifierGetValueFn, kExpModGet, 14u,
                        reinterpret_cast<void*>(&FastGetModifierValue))) {
                    inst_mask |= 1u;
                }
            }
            if ((fast_hooks_val & 2u) != 0u) {
                static constexpr uint8_t kExpTrigScope[14] = {
                    0x40, 0x53, 0x48, 0x83, 0xEC, 0x60, 0x48, 0x8B, 0x01, 0x48, 0x8B, 0xDA, 0x48, 0x8D
                };
                static constexpr uint8_t kExpTrigAccess[14] = {
                    0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x08, 0x57, 0x48, 0x81, 0xEC, 0xC0, 0x00, 0x00
                };
                const bool ok_s = InstallInlinePatchRange(kRvaTriggerCheckScopeFn, kExpTrigScope, 14u,
                    reinterpret_cast<void*>(&FastCheckTriggerScope));
                const bool ok_a = InstallInlinePatchRange(kRvaTriggerCheckAccessFn, kExpTrigAccess, 14u,
                    reinterpret_cast<void*>(&FastCheckTriggerAccess));
                if (ok_s && ok_a) {
                    inst_mask |= 2u;
                }
            }
            if ((fast_hooks_val & 4u) != 0u) {
                const size_t n_txn = InstallAllTxnScopeHooks();
                static constexpr uint8_t kExpIsValidCountry[15] = {
                    0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x40
                };
                void* tramp_country = nullptr;
                const bool ok_c = InstallInlinePatchWithTrampoline(
                    kRvaIsValidCountryIndexFn, kExpIsValidCountry, 15u,
                    reinterpret_cast<void*>(&FastIsValidCountryIndex), &tramp_country);
                if (ok_c) {
                    g_orig_is_valid_country = reinterpret_cast<IsValidCountryFn>(tramp_country);
                }
                if (n_txn > 0u && ok_c) {
                    inst_mask |= 4u;
                }
            }
            if ((fast_hooks_val & 8u) != 0u) {
                static constexpr uint8_t kExpResolveEv[15] = {
                    0x48, 0x89, 0x5C, 0x24, 0x10, 0x4C, 0x89, 0x4C, 0x24, 0x20, 0x4C, 0x89, 0x44, 0x24, 0x18
                };
                void* tramp_ev = nullptr;
                if (InstallInlinePatchWithTrampoline(
                        kRvaEventTargetResolveFn, kExpResolveEv, 15u,
                        reinterpret_cast<void*>(&FastResolveEventTargetLink), &tramp_ev)) {
                    g_orig_resolve_event_target = reinterpret_cast<ResolveEventTargetFn>(tramp_ev);
                    inst_mask |= 8u;
                }
            }
            if ((fast_hooks_val & 16u) != 0u) {
                static constexpr uint8_t kExpStrGrowSwap[22] = {
                    0x44, 0x89, 0x66, 0x3C, 0x44, 0x8B, 0xC5, 0x49, 0x8B, 0xD7, 0x48,
                    0x8D, 0x4E, 0x30, 0xE8, 0x8E, 0xE1, 0x87, 0xFC, 0x89, 0x5E, 0x3C
                };
                static constexpr uint8_t kExpStrLookup[14] = {
                    0x48, 0x83, 0xEC, 0x28, 0xB8, 0x02, 0x00, 0x00, 0x00, 0xF0, 0x0F, 0xC1, 0x41, 0x48
                };
                uint8_t* swap_stub = AllocTrampolineBytes(48u);
                if (swap_stub != nullptr) {
                    const uint64_t helper_va = reinterpret_cast<uint64_t>(&DeferredSwapStrDbArray);
                    const uint64_t cont_va = g_host_base + kRvaStrDbGrowSwapCont;
                    size_t off = 0;
                    // mov rcx, rsi; mov rdx, r15; mov r8d, ebp; mov r9d, ebx; sub rsp, 20h
                    static constexpr uint8_t kStubHead[16] = {
                        0x48, 0x89, 0xF1, 0x4C, 0x89, 0xFA, 0x41, 0x89, 0xE8, 0x41, 0x89, 0xD9,
                        0x48, 0x83, 0xEC, 0x20
                    };
                    std::memcpy(swap_stub + off, kStubHead, sizeof(kStubHead));
                    off += sizeof(kStubHead);
                    // mov rax, imm64; call rax; add rsp, 20h
                    swap_stub[off++] = 0x48u;
                    swap_stub[off++] = 0xB8u;
                    std::memcpy(swap_stub + off, &helper_va, sizeof(helper_va));
                    off += sizeof(helper_va);
                    swap_stub[off++] = 0xFFu;
                    swap_stub[off++] = 0xD0u;
                    swap_stub[off++] = 0x48u;
                    swap_stub[off++] = 0x83u;
                    swap_stub[off++] = 0xC4u;
                    swap_stub[off++] = 0x20u;
                    // jmp qword ptr [rip+0] -> cont_va
                    swap_stub[off++] = 0xFFu;
                    swap_stub[off++] = 0x25u;
                    swap_stub[off++] = 0x00u;
                    swap_stub[off++] = 0x00u;
                    swap_stub[off++] = 0x00u;
                    swap_stub[off++] = 0x00u;
                    std::memcpy(swap_stub + off, &cont_va, sizeof(cont_va));
                    off += sizeof(cont_va);
                    FlushInstructionCache(GetCurrentProcess(), swap_stub, off);

                    void* tramp_str = nullptr;
                    const bool ok_swap = InstallInlinePatchRange(kRvaStrDbGrowSwapSite, kExpStrGrowSwap, 22u, swap_stub);
                    const bool ok_lkp = ok_swap && InstallInlinePatchWithTrampoline(
                        kRvaStrDbLookupFn, kExpStrLookup, 14u,
                        reinterpret_cast<void*>(&FastCStringDbLookup), &tramp_str);
                    if (ok_lkp) {
                        g_orig_strdb_lookup = reinterpret_cast<StrDbLookupFn>(tramp_str);
                        inst_mask |= 16u;
                    }
                }
            }
            if ((fast_hooks_val & 32u) != 0u) {
                const size_t n_objref = InstallAllObjRefGetLeafHooks();
                if (n_objref > 0u) {
                    inst_mask |= 32u;
                }
            }
            if ((fast_hooks_val & 64u) != 0u) {
                static constexpr uint8_t kExpAiLoop[18] = {
                    0x44, 0x89, 0x4C, 0x24, 0x20, 0x4C, 0x89, 0x44, 0x24, 0x18,
                    0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
                };
                void* ai_loop_target = ((fast_hooks_val & 131072u) != 0u)
                    ? reinterpret_cast<void*>(&FastAiBudgetLoopV17)
                    : reinterpret_cast<void*>(&FastAiBudgetLoop);
                if (InstallInlinePatchRange(
                        kRvaAiBudgetLoopFn, kExpAiLoop, 18u, ai_loop_target)) {
                    inst_mask |= 64u;
                }
            }
            if ((fast_hooks_val & 128u) != 0u) {
                static constexpr uint8_t kExpModAddScaled[14] = {
                    0x4C, 0x89, 0x4C, 0x24, 0x20, 0x53, 0x55, 0x57, 0x41, 0x56,
                    0x48, 0x83, 0xEC, 0x58
                };
                const bool fast_empty_copy = ((fast_hooks_val & 1048576u) != 0u);
                void* target_fn = nullptr;
                if (g_profile_cmds_enabled) {
                    target_fn = fast_empty_copy
                        ? reinterpret_cast<void*>(&FastModifierAddScaledImpl<true, true>)
                        : reinterpret_cast<void*>(&FastModifierAddScaledImpl<true, false>);
                } else {
                    target_fn = fast_empty_copy
                        ? reinterpret_cast<void*>(&FastModifierAddScaledImpl<false, true>)
                        : reinterpret_cast<void*>(&FastModifierAddScaledImpl<false, false>);
                }
                if (InstallInlinePatchRange(
                        kRvaModifierAddScaledFn, kExpModAddScaled, 14u, target_fn)) {
                    inst_mask |= 128u;
                }
            }
            if ((fast_hooks_val & 1024u) != 0u) {
                static constexpr uint8_t kExpSai3Bit10[14] = {
                    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57
                };
                void* tramp_sai3 = nullptr;
                void* target_sai3 = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastSyncedAiCall3Impl<true>)
                    : reinterpret_cast<void*>(&FastSyncedAiCall3Impl<false>);
                if (InstallInlinePatchWithTrampoline(
                        kRvaSyncedAiCall3, kExpSai3Bit10, 14u, target_sai3, &tramp_sai3)) {
                    g_orig_synced_ai_call3 = reinterpret_cast<SyncedAiCall3Fn>(tramp_sai3);
                    inst_mask |= 1024u;
                }
            }
            if ((fast_hooks_val & 2048u) != 0u) {
                static constexpr uint8_t kExpRecalcKernel[16] = {
                    0x48, 0x89, 0x5C, 0x24, 0x08, 0x55, 0x56, 0x57,
                    0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
                };
                void* tramp_rmk = nullptr;
                if (InstallInlinePatchWithTrampoline(
                        kRvaRecalcModKernelFn, kExpRecalcKernel, 16u,
                        reinterpret_cast<void*>(&FastRecalcModKernel), &tramp_rmk)) {
                    g_orig_recalc_mod_kernel = reinterpret_cast<RecalcModKernelFn>(tramp_rmk);
                    inst_mask |= 2048u;
                }
            }
            if ((fast_hooks_val & 4096u) != 0u) {
                static constexpr uint8_t kExpRfCtorBit12[20] = {
                    0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
                    0x48, 0x89, 0x4C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20
                };
                static constexpr uint8_t kExpRfDtorBit12[15] = {
                    0x48, 0x83, 0xEC, 0x28, 0x80, 0x39, 0x00, 0x48,
                    0x89, 0x5C, 0x24, 0x38, 0x48, 0x8B, 0xD9
                };
                void* tramp_rfc = nullptr;
                void* tramp_rfd = nullptr;
                void* target_rfc = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastRenderFrameGuardCtorImpl<true>)
                    : reinterpret_cast<void*>(&FastRenderFrameGuardCtorImpl<false>);
                void* target_rfd = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastRenderFrameGuardDtorImpl<true>)
                    : reinterpret_cast<void*>(&FastRenderFrameGuardDtorImpl<false>);
                const bool ok_rfc = InstallInlinePatchWithTrampoline(
                    kRvaTxnGuardCtor, kExpRfCtorBit12, sizeof(kExpRfCtorBit12), target_rfc, &tramp_rfc);
                const bool ok_rfd = InstallInlinePatchWithTrampoline(
                    kRvaTxnGuardDtor, kExpRfDtorBit12, sizeof(kExpRfDtorBit12), target_rfd, &tramp_rfd);
                if (ok_rfc) {
                    g_orig_rf_guard_ctor = reinterpret_cast<RfGuardCtorFn>(tramp_rfc);
                }
                if (ok_rfd) {
                    g_orig_rf_guard_dtor = reinterpret_cast<RfGuardDtorFn>(tramp_rfd);
                }
                if (ok_rfc && ok_rfd) {
                    inst_mask |= 4096u;
                }
            }
            if ((fast_hooks_val & (8192u | 16384u)) != 0u) {
                static const char* const kS20SubNames[kNumS20SubSlots] = {
                    "s20_c1_903370", "s20_c2_9030e0", "s20_c3_902760", "s20_4b0_902930",
                    "s20_c4_902990", "s20_c5_903620", "s20_c6_92bb10", "s20_c7_90ac60",
                    "s20_c8_92c0a0", "s20_c9_914bb0", "s20_par_99b360", "s20_8eed00"
                };
                static constexpr uint32_t kS20SubRvas[kNumS20SubSlots] = {
                    static_cast<uint32_t>(kRvaS20C1Fn),
                    static_cast<uint32_t>(kRvaS20C2Fn),
                    static_cast<uint32_t>(kRvaS20C3Fn),
                    static_cast<uint32_t>(kRvaS20Helper902930Fn),
                    0x00902990u,
                    static_cast<uint32_t>(kRvaS20C5Fn),
                    static_cast<uint32_t>(kRvaS20C6Fn),
                    static_cast<uint32_t>(kRvaS20C7Fn),
                    static_cast<uint32_t>(kRvaS20C8Fn),
                    static_cast<uint32_t>(kRvaS20C9Fn),
                    static_cast<uint32_t>(kRvaS20Par99B360Fn),
                    static_cast<uint32_t>(kRvaS20Global8EED00Fn)
                };
                for (size_t si = 0; si < kNumS20SubSlots; ++si) {
                    g_s20_sub[si].name = kS20SubNames[si];
                    g_s20_sub[si].rva = kS20SubRvas[si];
                    g_s20_sub[si].calls.store(0, std::memory_order_relaxed);
                    g_s20_sub[si].qpc.store(0, std::memory_order_relaxed);
                }
                static constexpr uint8_t kExpUac20Bit13[16] = {
                    0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57,
                    0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
                };
                void* tramp_s20 = nullptr;
                void* target_s20 = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastUacStage20Impl<true>)
                    : reinterpret_cast<void*>(&FastUacStage20Impl<false>);
                if (InstallInlinePatchWithTrampoline(
                        kRvaUacStage20, kExpUac20Bit13, sizeof(kExpUac20Bit13), target_s20, &tramp_s20)) {
                    g_orig_uac_stage20 = reinterpret_cast<UacStage20Fn>(tramp_s20);
                    inst_mask |= (fast_hooks_val & (8192u | 16384u));
                }
            }
            if ((fast_hooks_val & 32768u) != 0u) {
                const uintptr_t expected_sai_post = static_cast<uintptr_t>(g_host_base + kRvaSyncedAiPostUpdateFn);
                for (const auto& r : g_discovered) {
                    if (r.slot_rvas[7] != static_cast<uint32_t>(kRvaSyncedAiPostUpdateFn)) continue;
                    auto* entry_ptr = reinterpret_cast<uintptr_t*>(
                        g_host_base + r.vtable_rva + 7u * sizeof(uintptr_t));
                    if (!IsReadableMemory(entry_ptr, sizeof(uintptr_t)) || *entry_ptr != expected_sai_post) {
                        continue;
                    }
                    DWORD old_prot = 0;
                    if (VirtualProtect(entry_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                        g_orig_synced_ai_post = reinterpret_cast<GenericVcallFn>(expected_sai_post);
                        g_synced_ai_post_slot_ptr = entry_ptr;
                        void* target_sai_post = g_profile_cmds_enabled
                            ? reinterpret_cast<void*>(&FastSyncedAiPostUpdateImpl<true>)
                            : reinterpret_cast<void*>(&FastSyncedAiPostUpdateImpl<false>);
                        *entry_ptr = reinterpret_cast<uintptr_t>(target_sai_post);
                        DWORD tmp = 0;
                        VirtualProtect(entry_ptr, sizeof(uintptr_t), old_prot, &tmp);
                        inst_mask |= 32768u;
                    }
                    break;
                }
            }
            if ((fast_hooks_val & 65536u) != 0u) {
                static constexpr uint8_t kExpWakeWorkers[15] = {
                    0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x56, 0x48, 0x83, 0xEC, 0x20
                };
                if (InstallInlinePatchRange(
                        kRvaPdxWakeWorkersFn, kExpWakeWorkers, sizeof(kExpWakeWorkers),
                        reinterpret_cast<void*>(&FastWakeWorkers))) {
                    inst_mask |= 65536u;
                }
            }
            if ((fast_hooks_val & 131072u) != 0u) {
                if ((inst_mask & 64u) != 0u) {
                    // Bit 6 already installed FastAiBudgetLoopV17 when Bit 17 is set
                    inst_mask |= 131072u;
                } else {
                    static constexpr uint8_t kExpAiLoop17[18] = {
                        0x44, 0x89, 0x4C, 0x24, 0x20, 0x4C, 0x89, 0x44, 0x24, 0x18,
                        0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
                    };
                    if (InstallInlinePatchRange(
                            kRvaAiBudgetLoopFn, kExpAiLoop17, 18u,
                            reinterpret_cast<void*>(&FastAiBudgetLoopV17))) {
                        inst_mask |= 131072u;
                    }
                }
            }
            if ((fast_hooks_val & 262144u) != 0u) {
                static constexpr uint8_t kExpUac5Bit18[15] = {
                    0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x30
                };
                void* tramp_u5 = nullptr;
                void* target_u5 = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastUacStage5Impl<true>)
                    : reinterpret_cast<void*>(&FastUacStage5Impl<false>);
                if (InstallInlinePatchWithTrampoline(
                        kRvaUacStage5Par4, kExpUac5Bit18, sizeof(kExpUac5Bit18), target_u5, &tramp_u5)) {
                    g_orig_uac_stage5 = reinterpret_cast<UacStage5Fn>(tramp_u5);
                    inst_mask |= 262144u;
                }
            }
            if ((fast_hooks_val & 524288u) != 0u && (fast_hooks_val & 4096u) == 0u) {
                static constexpr uint8_t kExpRfCtorBit19[20] = {
                    0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
                    0x48, 0x89, 0x4C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20
                };
                static constexpr uint8_t kExpRfDtorBit19[15] = {
                    0x48, 0x83, 0xEC, 0x28, 0x80, 0x39, 0x00, 0x48,
                    0x89, 0x5C, 0x24, 0x38, 0x48, 0x8B, 0xD9
                };
                void* tramp_rfc = nullptr;
                void* tramp_rfd = nullptr;
                void* target_rfc = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastRenderFrameGuardCtorV17Impl<true>)
                    : reinterpret_cast<void*>(&FastRenderFrameGuardCtorV17Impl<false>);
                void* target_rfd = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastRenderFrameGuardDtorV17Impl<true>)
                    : reinterpret_cast<void*>(&FastRenderFrameGuardDtorV17Impl<false>);
                const bool ok_rfc = InstallInlinePatchWithTrampoline(
                    kRvaTxnGuardCtor, kExpRfCtorBit19, sizeof(kExpRfCtorBit19), target_rfc, &tramp_rfc);
                const bool ok_rfd = InstallInlinePatchWithTrampoline(
                    kRvaTxnGuardDtor, kExpRfDtorBit19, sizeof(kExpRfDtorBit19), target_rfd, &tramp_rfd);
                if (ok_rfc) {
                    g_orig_rf_guard_ctor = reinterpret_cast<RfGuardCtorFn>(tramp_rfc);
                }
                if (ok_rfd) {
                    g_orig_rf_guard_dtor = reinterpret_cast<RfGuardDtorFn>(tramp_rfd);
                }
                if (ok_rfc && ok_rfd) {
                    inst_mask |= 524288u;
                }
            }
            if ((fast_hooks_val & 1048576u) != 0u) {
                static constexpr uint8_t kExpRmlParBit20[20] = {
                    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                    0x48, 0x89, 0x7C, 0x24, 0x18, 0x4C, 0x89, 0x4C, 0x24, 0x20
                };
                void* tramp_rml20 = nullptr;
                void* target_rml20 = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastRecalcModLayerParImpl<true>)
                    : reinterpret_cast<void*>(&FastRecalcModLayerParImpl<false>);
                if (InstallInlinePatchWithTrampoline(
                        kRvaRecalcModLayerPar, kExpRmlParBit20, sizeof(kExpRmlParBit20), target_rml20, &tramp_rml20)) {
                    g_orig_recalc_mod_layer_par = reinterpret_cast<Generic6ArgFn>(tramp_rml20);
                    g_recalc_mod_layer_par_hooked.store(true, std::memory_order_release);
                    inst_mask |= 1048576u;
                }
            }
            if ((fast_hooks_val & 2097152u) != 0u) {
                g_uai_sub_prof = {};
                g_uai_non_gcmd_vt_count = 0u;
                static constexpr uint8_t kExpUaiCommit[14] = {
                    0x4C, 0x8B, 0xDC, 0x45, 0x88, 0x4B, 0x20, 0x49, 0x89, 0x53, 0x10, 0x55, 0x41, 0x55
                };
                void* target_uai_commit = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastUpdateAICommitImpl<true>)
                    : reinterpret_cast<void*>(&FastUpdateAICommitImpl<false>);
                if (InstallInlinePatchRange(
                        kRvaUpdateAiCommitFn, kExpUaiCommit, sizeof(kExpUaiCommit), target_uai_commit)) {
                    inst_mask |= 2097152u;
                }
            }
            if ((fast_hooks_val & 4194304u) != 0u) {
                static constexpr uint8_t kExpPopApply22[20] = {
                    0x4C, 0x8B, 0xDC, 0x55, 0x56, 0x41, 0x54, 0x41, 0x57, 0x49,
                    0x8D, 0x6B, 0xA1, 0x48, 0x81, 0xEC, 0xD8, 0x00, 0x00, 0x00
                };
                void* target_pop_apply = g_profile_cmds_enabled
                    ? reinterpret_cast<void*>(&FastUpdatePopGrowthApplyImpl<true>)
                    : reinterpret_cast<void*>(&FastUpdatePopGrowthApplyImpl<false>);
                if (InstallInlinePatchRange(
                        kRvaPopGrowthApply, kExpPopApply22, sizeof(kExpPopApply22), target_pop_apply)) {
                    inst_mask |= 4194304u;
                }
            }
            if ((fast_hooks_val & 8388608u) != 0u) {
                InitSaveSectionPriors();
                static constexpr uint8_t kExpWmMulti[14] = {
                    0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x48, 0x89, 0x48, 0x08, 0x55, 0x56, 0x57
                };
                static constexpr uint8_t kExpWmParDisp[15] = {
                    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89, 0x7C, 0x24, 0x20
                };
                static constexpr uint8_t kExpWmTaskVecDtor[15] = {
                    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20
                };
                static constexpr uint8_t kExpWmParWorker[17] = {
                    0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
                    0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x58
                };
                void* tr_multi = nullptr;
                void* tr_disp = nullptr;
                void* tr_dtor = nullptr;
                void* tr_work = nullptr;
                const bool ok1 = InstallInlinePatchWithTrampoline(
                    kRvaWriteMembersMultiFn, kExpWmMulti, sizeof(kExpWmMulti),
                    reinterpret_cast<void*>(&WriteMembersMultiHook), &tr_multi);
                const bool ok2 = ok1 && InstallInlinePatchWithTrampoline(
                    kRvaWriteMembersParDispatchFn, kExpWmParDisp, sizeof(kExpWmParDisp),
                    reinterpret_cast<void*>(&WriteMembersParDispatchHook), &tr_disp);
                const bool ok3 = ok2 && InstallInlinePatchWithTrampoline(
                    kRvaWriteMembersTaskVecDtorFn, kExpWmTaskVecDtor, sizeof(kExpWmTaskVecDtor),
                    reinterpret_cast<void*>(&WriteMembersTaskVecDtorHook), &tr_dtor);
                const bool ok4 = ok3 && InstallInlinePatchWithTrampoline(
                    kRvaWriteMembersParWorkerFn, kExpWmParWorker, sizeof(kExpWmParWorker),
                    reinterpret_cast<void*>(&WriteMembersParWorkerHook), &tr_work);
                if (tr_multi != nullptr) g_orig_wm_multi = reinterpret_cast<WmMultiFn>(tr_multi);
                if (tr_disp != nullptr) g_orig_wm_par_dispatch = reinterpret_cast<WmParDispatchFn>(tr_disp);
                if (tr_dtor != nullptr) g_orig_wm_task_vec_dtor = reinterpret_cast<WmTaskVecDtorFn>(tr_dtor);
                if (tr_work != nullptr) g_orig_wm_par_worker = reinterpret_cast<WmParWorkerFn>(tr_work);
                if (ok1 && ok2 && ok3 && ok4) {
                    g_wm_fast_enabled = true;
                    inst_mask |= 8388608u;
                }
            }
            g_fast_hooks_installed.store(inst_mask, std::memory_order_release);
            if (inst_mask != 0u) {
                g_hooks_installed.store(true, std::memory_order_release);
            }
        }

        if (g_profile_dag_enabled || (fast_hooks_val & (256u | 512u)) != 0u) {
            static constexpr uint8_t kExpZipAdd[15] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                0x48, 0x89, 0x7C, 0x24, 0x18
            };
            void* tramp_zip = nullptr;
            if (InstallInlinePatchWithTrampoline(
                    kRvaZipAddCompressFn, kExpZipAdd, 15u,
                    reinterpret_cast<void*>(&ZipAddCompressHook), &tramp_zip)) {
                g_orig_zip_add_compress = reinterpret_cast<ZipAddCompressFn>(tramp_zip);
                g_autosave_zip_hooked.store(true, std::memory_order_release);
                const uint32_t zip_bits = fast_hooks_val & (256u | 512u);
                if (zip_bits != 0u) {
                    g_fast_hooks_installed.fetch_or(zip_bits, std::memory_order_release);
                }
                g_hooks_installed.store(true, std::memory_order_release);
            }
        }

        if (g_profile_dag_enabled) {
            std::memset(g_dag_vt_hash, 0, sizeof(g_dag_vt_hash));
            const size_t n_dag = std::min(g_discovered.size(), kMaxProfileSlots);
            g_dag_slot_count = n_dag;
            for (size_t i = 0; i < n_dag; ++i) {
                const auto& r = g_discovered[i];
                auto& s = g_dag_slots[i];
                s.vtable_rva = r.vtable_rva;
                s.slot6_rva = r.slot_rvas[6];
                s.slot7_rva = r.slot_rvas[7];
                s.calls.store(0, std::memory_order_relaxed);
                s.qpc_sum.store(0, std::memory_order_relaxed);
                s.qpc_max.store(0, std::memory_order_relaxed);
                s.cycles_sum.store(0, std::memory_order_relaxed);
                s.par_calls.store(0, std::memory_order_relaxed);
                s.par_qpc_sum.store(0, std::memory_order_relaxed);
                std::snprintf(s.name, sizeof(s.name), "%s", r.name.c_str());

                const size_t mask = kDagHashSize - 1u;
                size_t pos = (static_cast<size_t>(r.vtable_rva) * 2654435761u) & mask;
                for (size_t step = 0; step < 64u; ++step) {
                    const size_t slot_h = (pos + step) & mask;
                    if (g_dag_vt_hash[slot_h] == 0u) {
                        g_dag_vt_hash[slot_h] = static_cast<uint16_t>(i + 1u);
                        break;
                    }
                }
            }

            static constexpr uint8_t kExpDagRunner[21] = {
                0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                0x48, 0x8D, 0xAC, 0x24, 0xE8, 0xFC, 0xFF, 0xFF
            };
            void* tramp_dag = nullptr;
            if (InstallInlinePatchWithTrampoline(
                    kRvaDagRunnerFn, kExpDagRunner, 21u,
                    reinterpret_cast<void*>(&DagRunnerProfileHook), &tramp_dag)) {
                g_orig_dag_runner = reinterpret_cast<GenericVcallFn>(tramp_dag);
                g_dag_runner_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }

            static constexpr uint8_t kExpWriteGs[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83,
                0xEC, 0x40, 0x49, 0x8B, 0xC0, 0x48, 0x8B, 0xD9
            };
            void* tramp_wgs = nullptr;
            if (InstallInlinePatchWithTrampoline(
                    kRvaWriteGamestateSlot2Fn, kExpWriteGs, sizeof(kExpWriteGs),
                    reinterpret_cast<void*>(&WriteGamestateCaptureHook), &tramp_wgs)) {
                g_orig_write_gamestate = reinterpret_cast<GenericVcallFn>(tramp_wgs);
                g_hooks_installed.store(true, std::memory_order_release);
            }

            if (g_orig_wm_multi == nullptr) {
                static constexpr uint8_t kExpWmMultiProf[14] = {
                    0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x48, 0x89, 0x48, 0x08, 0x55, 0x56, 0x57
                };
                void* tr_m = nullptr;
                if (InstallInlinePatchWithTrampoline(
                        kRvaWriteMembersMultiFn, kExpWmMultiProf, sizeof(kExpWmMultiProf),
                        reinterpret_cast<void*>(&WriteMembersMultiHook), &tr_m)) {
                    g_orig_wm_multi = reinterpret_cast<WmMultiFn>(tr_m);
                    g_hooks_installed.store(true, std::memory_order_release);
                }
            }
        }

        if (g_profile_cmds_enabled) {
            static constexpr uint8_t kExpExecCmd[18] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
                0x55, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57
            };
            void* tramp_ecmd = nullptr;
            if (InstallInlinePatchWithTrampoline(
                    kRvaExecuteGameCmdFn, kExpExecCmd, 18u,
                    reinterpret_cast<void*>(&ExecuteGameCommandProfileHook), &tramp_ecmd)) {
                g_orig_exec_game_cmd = reinterpret_cast<GenericVcallFn>(tramp_ecmd);
                g_exec_cmd_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }

            static constexpr uint8_t kExpUpdAfterCmd[16] = {
                0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x18, 0x48, 0x89, 0x48,
                0x08, 0x55, 0x56, 0x57, 0x41, 0x54
            };
            void* tramp_uac = nullptr;
            if (InstallInlinePatchWithTrampoline(
                    kRvaUpdateAfterCmdFn, kExpUpdAfterCmd, 16u,
                    reinterpret_cast<void*>(&UpdateAfterCmdProfileHook), &tramp_uac)) {
                g_orig_update_after_cmd = reinterpret_cast<GenericVcallFn>(tramp_uac);
                g_update_after_cmd_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }

            static constexpr uint8_t kExpRecalcWalk[17] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x44, 0x89, 0x44, 0x24, 0x18,
                0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
            };
            void* tramp_rmw = nullptr;
            if (InstallInlinePatchWithTrampoline(
                    kRvaRecalcModWalkFn, kExpRecalcWalk, 17u,
                    reinterpret_cast<void*>(&RecalcModWalkProfileHook), &tramp_rmw)) {
                g_orig_recalc_mod_walk = reinterpret_cast<GenericVcallFn>(tramp_rmw);
                g_recalc_mod_walk_hooked.store(true, std::memory_order_release);
                g_hooks_installed.store(true, std::memory_order_release);
            }

            if (g_profile_dag_enabled) {
                static constexpr uint8_t kExpDagParHead[17] = {
                    0x4C, 0x89, 0x44, 0x24, 0x18, 0x55, 0x53, 0x56, 0x57, 0x41,
                    0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
                };
                void* tramp_dph = nullptr;
                if (InstallInlinePatchWithTrampoline(
                        kRvaDagParHeadFn, kExpDagParHead, 17u,
                        reinterpret_cast<void*>(&DagParHeadProfileHook), &tramp_dph)) {
                    g_orig_dag_par_head = reinterpret_cast<GenericVcallFn>(tramp_dph);
                    g_dag_par_head_hooked.store(true, std::memory_order_release);
                    g_hooks_installed.store(true, std::memory_order_release);
                }
            }

            // v14 Midnight & Block-B Deep X-Ray hooks (26 RIP-free prologues: 25 generic + RecalcModLayerPar)
            struct XraySpec {
                const char* name;
                uint64_t rva;
                const uint8_t* exp;
                size_t len;
            };
            static constexpr uint8_t kExpUac3[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
            };
            static constexpr uint8_t kExpUac5[15] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x30
            };
            static constexpr uint8_t kExpUac10[14] = {
                0x48, 0x89, 0x5C, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20, 0x89, 0x54, 0x24, 0x10
            };
            static constexpr uint8_t kExpUac11[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x7C, 0x24, 0x18, 0x55, 0x48, 0x8D, 0x6C, 0x24, 0xA9
            };
            static constexpr uint8_t kExpUac12[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x18, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
            };
            static constexpr uint8_t kExpUac18[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x18, 0x55, 0x57, 0x41, 0x54, 0x41, 0x56
            };
            static constexpr uint8_t kExpUac19[20] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                0x48, 0x89, 0x7C, 0x24, 0x18, 0x4C, 0x89, 0x4C, 0x24, 0x20
            };
            static constexpr uint8_t kExpUac23[15] = {
                0x40, 0x53, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x70, 0x48, 0x8B, 0xB9, 0x80, 0x00, 0x00, 0x00
            };
            static constexpr uint8_t kExpSai1[14] = {
                0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
            };
            static constexpr uint8_t kExpSai2[15] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89, 0x7C, 0x24, 0x20
            };
            static constexpr uint8_t kExpSai3[14] = {
                0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57
            };
            static constexpr uint8_t kExpPopApply[20] = {
                0x4C, 0x8B, 0xDC, 0x55, 0x56, 0x41, 0x54, 0x41, 0x57, 0x49,
                0x8D, 0x6B, 0xA1, 0x48, 0x81, 0xEC, 0xD8, 0x00, 0x00, 0x00
            };
            static constexpr uint8_t kExpMonthlyJe[17] = {
                0x48, 0x89, 0x4C, 0x24, 0x08, 0x53, 0x55, 0x56, 0x57,
                0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
            };
            static constexpr uint8_t kExpUac8Par[20] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
                0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89, 0x7C, 0x24, 0x20
            };
            static constexpr uint8_t kExpUac8B[17] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x30,
                0x48, 0x8B, 0x81, 0x80, 0x00, 0x00, 0x00
            };
            static constexpr uint8_t kExpUac8C[15] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18,
                0x48, 0x89, 0x7C, 0x24, 0x20
            };
            static constexpr uint8_t kExpUac9[15] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                0x57, 0x48, 0x83, 0xEC, 0x20
            };
            static constexpr uint8_t kExpUac13[15] = {
                0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x10, 0x48, 0x89, 0x70,
                0x18, 0x48, 0x89, 0x78, 0x20
            };
            static constexpr uint8_t kExpUac14[15] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                0x57, 0x48, 0x83, 0xEC, 0x30
            };
            static constexpr uint8_t kExpUac20[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57,
                0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
            };
            static constexpr uint8_t kExpUac21a[16] = {
                0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x48,
                0x89, 0x48, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54
            };
            static constexpr uint8_t kExpUac22a[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x7C,
                0x24, 0x10, 0x4C, 0x89, 0x4C, 0x24, 0x20, 0x55
            };
            static constexpr uint8_t kExpUac22b[16] = {
                0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57,
                0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
            };
            static constexpr uint8_t kExpTxnCtor[20] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
                0x48, 0x89, 0x4C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20
            };
            static constexpr uint8_t kExpTxnDtor[15] = {
                0x48, 0x83, 0xEC, 0x28, 0x80, 0x39, 0x00, 0x48,
                0x89, 0x5C, 0x24, 0x38, 0x48, 0x8B, 0xD9
            };
            static constexpr uint8_t kExpNavyPrep[21] = {
                0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                0x48, 0x8D, 0xAC, 0x24, 0x68, 0xFF, 0xFF, 0xFF
            };
            static constexpr uint8_t kExpRmlPar[20] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                0x48, 0x89, 0x7C, 0x24, 0x18, 0x4C, 0x89, 0x4C, 0x24, 0x20
            };
            static const XraySpec kXraySpecs[kNumMidnightXraySlots] = {
                {"uac_stage3_market",       kRvaUacStage3Market,     kExpUac3,      sizeof(kExpUac3)},
                {"uac_stage5_par4",         kRvaUacStage5Par4,       kExpUac5,      sizeof(kExpUac5)},
                {"uac_stage10_b09be0",      kRvaUacStage10,          kExpUac10,     sizeof(kExpUac10)},
                {"uac_stage11_de0570",      kRvaUacStage11,          kExpUac11,     sizeof(kExpUac11)},
                {"uac_stage12_budget",      kRvaUacStage12Budget,    kExpUac12,     sizeof(kExpUac12)},
                {"uac_stage18_je",          kRvaUacStage18Je,        kExpUac18,     sizeof(kExpUac18)},
                {"uac_stage19_country_par", kRvaUacStage19CountryPar,kExpUac19,     sizeof(kExpUac19)},
                {"uac_stage23_e5e2e0",      kRvaUacStage23,          kExpUac23,     sizeof(kExpUac23)},
                {"synced_ai_call1",         kRvaSyncedAiCall1,       kExpSai1,      sizeof(kExpSai1)},
                {"synced_ai_call2",         kRvaSyncedAiCall2,       kExpSai2,      sizeof(kExpSai2)},
                {"synced_ai_call3",         kRvaSyncedAiCall3,       kExpSai3,      sizeof(kExpSai3)},
                {"pop_growth_serial_apply", kRvaPopGrowthApply,      kExpPopApply,  sizeof(kExpPopApply)},
                {"monthly_pulse_je",        kRvaMonthlyPulseJe,      kExpMonthlyJe, sizeof(kExpMonthlyJe)},
                {"uac_stage8_par_99b1d0",   kRvaUacStage8Par,        kExpUac8Par,   sizeof(kExpUac8Par)},
                {"uac_stage8_8ebe60",       kRvaUacStage8B,          kExpUac8B,     sizeof(kExpUac8B)},
                {"uac_stage8_8ec020",       kRvaUacStage8C,          kExpUac8C,     sizeof(kExpUac8C)},
                {"uac_stage9_d06c10",       kRvaUacStage9,           kExpUac9,      sizeof(kExpUac9)},
                {"uac_stage13_de5af0",      kRvaUacStage13,          kExpUac13,     sizeof(kExpUac13)},
                {"uac_stage14_bd6140",      kRvaUacStage14,          kExpUac14,     sizeof(kExpUac14)},
                {"uac_stage20_8e8f00",      kRvaUacStage20,          kExpUac20,     sizeof(kExpUac20)},
                {"uac_stage21a_b09ea0",     kRvaUacStage21a,         kExpUac21a,    sizeof(kExpUac21a)},
                {"uac_stage22a_ea45f0",     kRvaUacStage22a,         kExpUac22a,    sizeof(kExpUac22a)},
                {"uac_stage22b_e9e840",     kRvaUacStage22b,         kExpUac22b,    sizeof(kExpUac22b)},
                {"rf_guard_ctor",           kRvaTxnGuardCtor,        kExpTxnCtor,   sizeof(kExpTxnCtor)},
                {"rf_guard_dtor",           kRvaTxnGuardDtor,        kExpTxnDtor,   sizeof(kExpTxnDtor)},
                {"prepare_navy_ai_prep",    kRvaPrepareNavyAiPrepFn, kExpNavyPrep,  sizeof(kExpNavyPrep)},
            };
            const uint32_t inst_now = g_fast_hooks_installed.load(std::memory_order_relaxed);
            const bool bit10_or_15_active = (inst_now & (1024u | 32768u)) != 0u;
            const bool bit12_or_19_active = (inst_now & (4096u | 524288u)) != 0u;
            const bool bit13_or_14_active = (inst_now & (8192u | 16384u)) != 0u;
            const bool bit18_active = (inst_now & 262144u) != 0u;
            const bool bit22_active = (inst_now & 4194304u) != 0u;
            uint32_t xray_installed = 0u;
            for (size_t xi = 0; xi < kNumMidnightXraySlots; ++xi) {
                auto& xs = g_xray_slots[xi];
                xs.name = kXraySpecs[xi].name;
                xs.rva = static_cast<uint32_t>(kXraySpecs[xi].rva);
                if ((xi == 1u && bit18_active) ||
                    (xi == 10u && bit10_or_15_active) ||
                    (xi == 11u && bit22_active) ||
                    (xi == 19u && bit13_or_14_active) ||
                    ((xi == 23u || xi == 24u) && bit12_or_19_active)) {
                    xs.orig = nullptr;
                    xs.hooked = true;
                    ++xray_installed;
                    continue;
                }
                xs.hooked = false;
                void* tramp_x = nullptr;
                if (InstallInlinePatchWithTrampoline(
                        kXraySpecs[xi].rva, kXraySpecs[xi].exp, kXraySpecs[xi].len,
                        reinterpret_cast<void*>(kXrayHookTable[xi]), &tramp_x)) {
                    xs.orig = reinterpret_cast<Generic6ArgFn>(tramp_x);
                    xs.hooked = true;
                    ++xray_installed;
                    g_hooks_installed.store(true, std::memory_order_release);
                }
            }
            if (g_recalc_mod_layer_par_hooked.load(std::memory_order_relaxed)) {
                ++xray_installed;
            } else {
                void* tramp_rml = nullptr;
                if (InstallInlinePatchWithTrampoline(
                        kRvaRecalcModLayerPar, kExpRmlPar, sizeof(kExpRmlPar),
                        reinterpret_cast<void*>(&RecalcModLayerParHook), &tramp_rml)) {
                    g_orig_recalc_mod_layer_par = reinterpret_cast<Generic6ArgFn>(tramp_rml);
                    g_recalc_mod_layer_par_hooked.store(true, std::memory_order_release);
                    ++xray_installed;
                    g_hooks_installed.store(true, std::memory_order_release);
                }
            }
            g_midnight_xray_hooks_count.store(xray_installed, std::memory_order_release);
        }

        if (pace_ms_val > 0u) {
            auto* iat_ptr = reinterpret_cast<uintptr_t*>(g_host_base + kRvaIatReleaseSrwExcl);
            HMODULE h_k32 = GetModuleHandleW(L"kernel32.dll");
            HMODULE h_nt = GetModuleHandleW(L"ntdll.dll");
            const uintptr_t k32_fn = h_k32 ? reinterpret_cast<uintptr_t>(GetProcAddress(h_k32, "ReleaseSRWLockExclusive")) : 0u;
            const uintptr_t nt_fn = h_nt ? reinterpret_cast<uintptr_t>(GetProcAddress(h_nt, "RtlReleaseSRWLockExclusive")) : 0u;
            if (IsReadableMemory(iat_ptr, sizeof(uintptr_t))) {
                const uintptr_t cur_va = *iat_ptr;
                if (cur_va != 0u && (cur_va == k32_fn || cur_va == nt_fn)) {
                    DWORD old_prot = 0;
                    if (VirtualProtect(iat_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                        g_orig_rel_srw_excl = reinterpret_cast<ReleaseSrwExclFn>(cur_va);
                        g_iat_rel_srw_slot_ptr = iat_ptr;
                        g_gamestate_srw_ptr = reinterpret_cast<PSRWLOCK>(g_host_base + kRvaGameStateSrwLock);
                        *iat_ptr = reinterpret_cast<uintptr_t>(&ReleaseSRWLockExclusiveHook);
                        DWORD tmp = 0;
                        VirtualProtect(iat_ptr, sizeof(uintptr_t), old_prot, &tmp);
                        g_iat_rel_srw_hooked.store(true, std::memory_order_release);
                        g_hooks_installed.store(true, std::memory_order_release);
                    }
                }
            }
        }
    }
}

} // namespace

extern "C" __declspec(dllexport) uint32_t V3OptProtoVersion() {
    return 19u;
}

extern "C" __declspec(dllexport) void V3OptProtoFlushNow() {
    UninstallVtableHooks();
    FlushLogsOnce();
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        InitializeInMemoryProto();
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        if (lpReserved == nullptr) {
            UninstallVtableHooks();
        }
        FlushLogsOnce();
    }
    return TRUE;
}
