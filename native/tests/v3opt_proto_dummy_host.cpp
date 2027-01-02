// Harmless standalone mock host for end-to-end offline testing of v3_mem_launcher.exe + v3opt_proto.dll
// Mirrors Victoria 3 v1.15.3 MSVC x64 CTickTask vtable layouts:
//   - CTickTask_ProtoDummyTest: 7 virtual slots (slot 0 dtor, slots 1..5, slot 6 Execute)
//   - CTickTask_ProtoTrampolineTest: 8 virtual slots (slot 6 trampoline calling slot 7 ExecuteBody)
// Exercises 4 concurrent worker threads executing virtual calls through IProtoTickTask* (slot 6, +0x30).

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <thread>
#include <vector>

struct IProtoTickTask {
    virtual ~IProtoTickTask() = default;                 // slot 0
    virtual uint64_t Slot1() = 0;                        // slot 1
    virtual uint64_t Slot2() = 0;                        // slot 2
    virtual uint64_t Slot3() = 0;                        // slot 3
    virtual uint64_t Slot4() = 0;                        // slot 4
    virtual uint64_t Slot5() = 0;                        // slot 5
    virtual uint64_t Execute(uint64_t a, uint64_t b) = 0;// slot 6 (+0x30)
};

class CTickTask_ProtoDummyTest : public IProtoTickTask {
public:
    ~CTickTask_ProtoDummyTest() override = default;
    uint64_t Slot1() override { return 101ULL; }
    uint64_t Slot2() override { return 102ULL; }
    uint64_t Slot3() override { return 103ULL; }
    uint64_t Slot4() override { return 104ULL; }
    uint64_t Slot5() override { return 105ULL; }

    __declspec(noinline) uint64_t Execute(uint64_t a, uint64_t b) override {
        uint64_t acc = a + b * 3ULL;
        for (uint64_t k = 0; k < 64; ++k) {
            acc ^= (acc << 7) ^ (k + 17ULL);
        }
        return acc;
    }
};

class CTickTask_ProtoTrampolineTest : public IProtoTickTask {
public:
    ~CTickTask_ProtoTrampolineTest() override = default;
    uint64_t Slot1() override { return 201ULL; }
    uint64_t Slot2() override { return 202ULL; }
    uint64_t Slot3() override { return 203ULL; }
    uint64_t Slot4() override { return 204ULL; }
    uint64_t Slot5() override { return 205ULL; }

    __declspec(noinline) uint64_t Execute(uint64_t a, uint64_t b) override {
        return ExecuteBody(a ^ 0x55AAULL, b + 9ULL);
    }

    __declspec(noinline) virtual uint64_t ExecuteBody(uint64_t a, uint64_t b) {
        uint64_t acc = a * 5ULL + b;
        for (uint64_t k = 0; k < 80; ++k) {
            acc ^= (acc >> 5) + (acc << 9) + (k * 13ULL + 31ULL);
        }
        return acc;
    }
};

static uint64_t ReferenceCompute1(uint64_t a, uint64_t b) {
    uint64_t acc = a + b * 3ULL;
    for (uint64_t k = 0; k < 64; ++k) {
        acc ^= (acc << 7) ^ (k + 17ULL);
    }
    return acc;
}

static uint64_t ReferenceCompute2(uint64_t a, uint64_t b) {
    uint64_t acc = (a ^ 0x55AAULL) * 5ULL + (b + 9ULL);
    for (uint64_t k = 0; k < 80; ++k) {
        acc ^= (acc >> 5) + (acc << 9) + (k * 13ULL + 31ULL);
    }
    return acc;
}

int main() {
    CTickTask_ProtoDummyTest direct_task;
    CTickTask_ProtoTrampolineTest tramp_task;
    IProtoTickTask* volatile p_direct = &direct_task;
    IProtoTickTask* volatile p_tramp = &tramp_task;

    constexpr int kThreads = 4;
    constexpr uint64_t kDirectPerThread = 250; // 4 * 250 = 1000 calls
    constexpr uint64_t kTrampPerThread = 150;  // 4 * 150 = 600 calls

    std::atomic<int> mismatches{0};
    std::atomic<uint64_t> checksum1{0};
    std::atomic<uint64_t> checksum2{0};

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            uint64_t local_c1 = 0;
            uint64_t local_c2 = 0;
            for (uint64_t i = 0; i < kDirectPerThread; ++i) {
                const uint64_t a = static_cast<uint64_t>(tid) * 1000ULL + i + 10ULL;
                const uint64_t b = i * 2ULL + 1ULL;
                IProtoTickTask* obj = p_direct;
                const uint64_t got = obj->Execute(a, b);
                const uint64_t expected = ReferenceCompute1(a, b);
                if (got != expected) {
                    mismatches.fetch_add(1, std::memory_order_relaxed);
                }
                local_c1 ^= got;
            }
            for (uint64_t i = 0; i < kTrampPerThread; ++i) {
                const uint64_t a = static_cast<uint64_t>(tid) * 2000ULL + i + 3ULL;
                const uint64_t b = i * 3ULL + 7ULL;
                IProtoTickTask* obj = p_tramp;
                const uint64_t got = obj->Execute(a, b);
                const uint64_t expected = ReferenceCompute2(a, b);
                if (got != expected) {
                    mismatches.fetch_add(1, std::memory_order_relaxed);
                }
                local_c2 ^= got;
            }
            checksum1.fetch_xor(local_c1, std::memory_order_relaxed);
            checksum2.fetch_xor(local_c2, std::memory_order_relaxed);
        });
    }
    for (auto& w : workers) {
        w.join();
    }

    if (mismatches.load() != 0) {
        std::fprintf(stderr, "[dummy_host] MISMATCH count=%d\n", mismatches.load());
        return 1;
    }
    std::printf(
        "[dummy_host] 4-thread virtual slot-6 calls passed bit-exact (direct=1000 c1=0x%016llX, tramp=600 c2=0x%016llX).\n",
        static_cast<unsigned long long>(checksum1.load()),
        static_cast<unsigned long long>(checksum2.load()));
    return 0;
}
