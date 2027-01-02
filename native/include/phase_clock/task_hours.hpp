#pragma once
// Aggregate existing measurements only. No new clock reads, OS calls,
// external pointers, heap allocations or input to the simulation.
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace v3_clock {
using U64 = std::uint64_t;
using U32 = std::uint32_t;

struct Values {
    U64 calls, elapsed, peak, cycles, parallel_calls, parallel;
};

struct Hours {
    std::array<U32, 4> steps{};
    U32 count{};
    U32 first_hour{};
};

// Steps are one-based. A phase is identified by the observed end-hour
// of the step, the same convention as tick_midnight_s. We can reduce each
// time measurement immediately to one of four residue buckets. Do not label
// them until every step in the trace has confirmed the 6-hour progression.
// One instance per run. Read only after all producers have joined.
template <std::size_t Slots = 384, std::size_t Steps = 2048>
class TaskHours final {
    static_assert(Slots > 0 && Slots <= 65536 && Steps > 0 && Steps <= 1000000);
    struct Cell {
        std::atomic<U64> calls{0}, elapsed{0}, peak{0}, cycles{0};
        std::atomic<U64> parallel_calls{0}, parallel{0};

        Values read() const noexcept {
            return {calls.load(relaxed), elapsed.load(relaxed), peak.load(relaxed),
                    cycles.load(relaxed), parallel_calls.load(relaxed), parallel.load(relaxed)};
        }
    };
    struct Step {
        // 1..4 mean hours 0, 6, 12, 18. Zero is still unrecorded.
        std::atomic<U32> stamp{0};
        std::atomic<bool> has_task{false}, has_parallel{false};
    };
    static constexpr auto relaxed = std::memory_order_relaxed;
    std::array<std::array<Cell, Slots>, 4> phase_{};
    std::array<Step, Steps> steps_{};
    std::atomic<bool> error_{false};

    void reject() noexcept { error_.store(true, relaxed); }
    void add(std::atomic<U64>& total, U64 v) noexcept {
        if (total.fetch_add(v, relaxed) > (std::numeric_limits<U64>::max)() - v) reject();
    }
    static void mark(std::atomic<bool>& value) noexcept {
        if (!value.load(relaxed)) value.store(true, relaxed);
    }
    bool valid(U64 n, std::size_t id) noexcept {
        if (n && n <= Steps && id < Slots) return true;
        reject();
        return false;
    }

public:
    void task(U64 n, std::size_t id, U64 elapsed, U64 cycles) noexcept {
        if (!valid(n, id)) return;
        mark(steps_[n - 1].has_task);
        Cell& dst = phase_[(n - 1) & 3u][id];
        add(dst.calls, 1);
        add(dst.elapsed, elapsed);
        add(dst.cycles, cycles);
        auto peak = dst.peak.load(relaxed);
        while (peak < elapsed && !dst.peak.compare_exchange_weak(peak, elapsed, relaxed)) {}
    }
    void parallel(U64 n, std::size_t id, U64 elapsed) noexcept {
        if (!valid(n, id)) return;
        mark(steps_[n - 1].has_parallel);
        Cell& dst = phase_[(n - 1) & 3u][id];
        add(dst.parallel_calls, 1);
        add(dst.parallel, elapsed);
    }
    void finish(U64 n, U32 post_hour) noexcept {
        if (!n || n > Steps || post_hour >= 24 || post_hour % 6) {
            reject();
            return;
        }
        if (steps_[n - 1].stamp.exchange(post_hour / 6 + 1, relaxed)) reject();
    }

    // A failed audit outputs nothing. Call the visitor with
    // (slot, measured_hour, counters) for each non-empty cell.
    template <class Emit>
    bool visit(std::size_t count, Hours& hours, Emit&& emit) const {
        if (!count || count > Steps || error_.load(relaxed)) return false;
        const auto start = steps_[0].stamp.load(relaxed);
        if (!start) return false;
        Hours result{};
        result.count = static_cast<U32>(count);
        result.first_hour = 6 * (start - 1);
        for (std::size_t i = 0; i < Steps; ++i) {
            const auto stamp = steps_[i].stamp.load(relaxed);
            const bool present = steps_[i].has_task.load(relaxed);
            if (i < count) {
                if (!present || stamp != 1u + ((i + start - 1) & 3u)) return false;
                ++result.steps[stamp - 1];
            } else if (stamp || present || steps_[i].has_parallel.load(relaxed)) {
                return false;
            }
        }
        for (const auto& bucket : phase_) for (const auto& cell : bucket) {
            const Values x = cell.read();
            if (x.parallel > x.elapsed || x.peak > x.elapsed ||
                    (x.parallel_calls && !x.calls)) return false;
        }
        hours = result;
        for (std::size_t id = 0; id < Slots; ++id) {
            for (U32 hour_index = 0; hour_index < 4; ++hour_index) {
                const U32 r = (hour_index + 5u - start) & 3u;
                const Values x = phase_[r][id].read();
                if (x.calls) emit(id, hour_index * 6u, x);
            }
        }
        return true;
    }
};
} // namespace v3_clock
