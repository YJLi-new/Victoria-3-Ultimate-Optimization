#include "v3opt.h"
#include <immintrin.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <thread>
#include <vector>

namespace v3opt {

namespace {
struct ScopedThreadAffinity {
    DWORD_PTR prev_mask = 0;
    explicit ScopedThreadAffinity(DWORD_PTR mask) {
        if (mask != 0) {
            prev_mask = SetThreadAffinityMask(GetCurrentThread(), mask);
        }
    }
    ~ScopedThreadAffinity() {
        if (prev_mask != 0) {
            SetThreadAffinityMask(GetCurrentThread(), prev_mask);
        }
    }
};
} // namespace

// Exact Pop Growth constants extracted verbatim from Victoria 3 v1.15.3 common/defines/00_defines.txt
namespace defines {
constexpr double kMinBirth = 0.00060;
constexpr double kMaxBirth = 0.00450;
constexpr double kMinMort  = 0.00045;
constexpr double kMaxMort  = 0.00550;

constexpr double kSolEq     = 5.0;
constexpr double kSolTrans  = 10.0;
constexpr double kSolMax    = 15.0;
constexpr double kSolStable = 25.0;
constexpr double kMaxGrowthMortMult = 0.35;

constexpr double kBirthAtTrans = kMaxBirth;
constexpr double kRateAtEq     = kMaxBirth;
constexpr double kMortStarvingSlope = (kRateAtEq - kMaxMort) / kSolEq;
constexpr double kBirthAtGrowthMax =
    (kSolMax - kSolTrans) * ((kMinBirth - kBirthAtTrans) / (kSolStable - kSolTrans)) + kBirthAtTrans;
constexpr double kMortAtGrowthMax = kBirthAtGrowthMax * kMaxGrowthMortMult;
constexpr double kMortEqToMaxSlope = (kMortAtGrowthMax - kRateAtEq) / (kSolMax - kSolEq);
constexpr double kMortEqToMaxIntercept = -kMortEqToMaxSlope * kSolEq + kRateAtEq;
constexpr double kBirthTransSlope = (kMinBirth - kBirthAtTrans) / (kSolStable - kSolTrans);
constexpr double kBirthTransIntercept = -kBirthTransSlope * kSolStable + kMinBirth;
constexpr double kMortMaxToStableSlope = (kMinMort - kMortAtGrowthMax) / (kSolStable - kSolMax);
constexpr double kMortMaxToStableIntercept = -kMortMaxToStableSlope * kSolStable + kMinMort;

constexpr int64_t kFixedScale = 100000; // Clausewitz CFixedPoint scale (5 decimal places)
} // namespace defines

void ComputePopGrowth_ScalarFp64(const float* sol, const float* population, double* out, size_t count) {
    if (!sol || !population || !out || count == 0) return;
    using namespace defines;
    for (size_t i = 0; i < count; ++i) {
        const double s = static_cast<double>(sol[i]);
        const double p = static_cast<double>(population[i]);

        const double mort = (s < kSolEq) ? (s * kMortStarvingSlope + kMaxMort)
                          : (s < kSolMax) ? (s * kMortEqToMaxSlope + kMortEqToMaxIntercept)
                          : (s < kSolStable) ? (s * kMortMaxToStableSlope + kMortMaxToStableIntercept)
                                             : kMinMort;
        const double birth = (s < kSolTrans) ? kMaxBirth
                           : (s < kSolStable) ? (s * kBirthTransSlope + kBirthTransIntercept)
                                              : kMinBirth;
        out[i] = (birth - mort) * p;
    }
}

void ComputePopGrowth_ScalarFixedPoint(const float* sol, const float* population, float* out, size_t count) {
    if (!sol || !population || !out || count == 0) return;
    using namespace defines;
    const int64_t fpMinBirth   = static_cast<int64_t>(std::llround(kMinBirth * kFixedScale));
    const int64_t fpMaxBirth   = static_cast<int64_t>(std::llround(kMaxBirth * kFixedScale));
    const int64_t fpMinMort    = static_cast<int64_t>(std::llround(kMinMort * kFixedScale));
    const int64_t fpMaxMort    = static_cast<int64_t>(std::llround(kMaxMort * kFixedScale));
    const int64_t fpMortStarvS = static_cast<int64_t>(std::llround(kMortStarvingSlope * kFixedScale));
    const int64_t fpMortEqS    = static_cast<int64_t>(std::llround(kMortEqToMaxSlope * kFixedScale));
    const int64_t fpMortEqI    = static_cast<int64_t>(std::llround(kMortEqToMaxIntercept * kFixedScale));
    const int64_t fpBirthTrS   = static_cast<int64_t>(std::llround(kBirthTransSlope * kFixedScale));
    const int64_t fpBirthTrI   = static_cast<int64_t>(std::llround(kBirthTransIntercept * kFixedScale));
    const int64_t fpMortMaxS   = static_cast<int64_t>(std::llround(kMortMaxToStableSlope * kFixedScale));
    const int64_t fpMortMaxI   = static_cast<int64_t>(std::llround(kMortMaxToStableIntercept * kFixedScale));

    for (size_t i = 0; i < count; ++i) {
        const int64_t s = static_cast<int64_t>(std::llround(static_cast<double>(sol[i]) * kFixedScale));
        const int64_t p = static_cast<int64_t>(std::llround(static_cast<double>(population[i])));

        int64_t mort;
        if (s < 5 * kFixedScale) {
            mort = (s * fpMortStarvS) / kFixedScale + fpMaxMort;
        } else if (s < 15 * kFixedScale) {
            mort = (s * fpMortEqS) / kFixedScale + fpMortEqI;
        } else if (s < 25 * kFixedScale) {
            mort = (s * fpMortMaxS) / kFixedScale + fpMortMaxI;
        } else {
            mort = fpMinMort;
        }

        int64_t birth;
        if (s < 10 * kFixedScale) {
            birth = fpMaxBirth;
        } else if (s < 25 * kFixedScale) {
            birth = (s * fpBirthTrS) / kFixedScale + fpBirthTrI;
        } else {
            birth = fpMinBirth;
        }

        const int64_t net = ((birth - mort) * p) / kFixedScale;
        out[i] = static_cast<float>(net);
    }
}

void ComputePopGrowth_Avx2Fma(const PopGrowthSoA& soa) {
    if (!soa.sol || !soa.population || !soa.net_growth_out || soa.count == 0) return;
    using namespace defines;
    const __m256 vSolEq     = _mm256_set1_ps(static_cast<float>(kSolEq));
    const __m256 vSolTrans  = _mm256_set1_ps(static_cast<float>(kSolTrans));
    const __m256 vSolMax    = _mm256_set1_ps(static_cast<float>(kSolMax));
    const __m256 vSolStable = _mm256_set1_ps(static_cast<float>(kSolStable));

    const __m256 vMinBirth = _mm256_set1_ps(static_cast<float>(kMinBirth));
    const __m256 vMaxBirth = _mm256_set1_ps(static_cast<float>(kMaxBirth));
    const __m256 vMinMort  = _mm256_set1_ps(static_cast<float>(kMinMort));
    const __m256 vMaxMort  = _mm256_set1_ps(static_cast<float>(kMaxMort));

    const __m256 vMortStarvS = _mm256_set1_ps(static_cast<float>(kMortStarvingSlope));
    const __m256 vMortEqS    = _mm256_set1_ps(static_cast<float>(kMortEqToMaxSlope));
    const __m256 vMortEqI    = _mm256_set1_ps(static_cast<float>(kMortEqToMaxIntercept));
    const __m256 vMortMaxS   = _mm256_set1_ps(static_cast<float>(kMortMaxToStableSlope));
    const __m256 vMortMaxI   = _mm256_set1_ps(static_cast<float>(kMortMaxToStableIntercept));
    const __m256 vBirthTrS   = _mm256_set1_ps(static_cast<float>(kBirthTransSlope));
    const __m256 vBirthTrI   = _mm256_set1_ps(static_cast<float>(kBirthTransIntercept));

    size_t i = 0;
    for (; i + 8 <= soa.count; i += 8) {
        const __m256 s   = _mm256_loadu_ps(soa.sol + i);
        const __m256 pop = _mm256_loadu_ps(soa.population + i);

        // Branchless piecewise-linear mortality using AVX2 FMA + blendv
        const __m256 m_starv = _mm256_fmadd_ps(s, vMortStarvS, vMaxMort);
        const __m256 m_eq    = _mm256_fmadd_ps(s, vMortEqS, vMortEqI);
        const __m256 m_max   = _mm256_fmadd_ps(s, vMortMaxS, vMortMaxI);

        __m256 mort = _mm256_blendv_ps(vMinMort, m_max, _mm256_cmp_ps(s, vSolStable, _CMP_LT_OQ));
        mort = _mm256_blendv_ps(mort, m_eq, _mm256_cmp_ps(s, vSolMax, _CMP_LT_OQ));
        mort = _mm256_blendv_ps(mort, m_starv, _mm256_cmp_ps(s, vSolEq, _CMP_LT_OQ));

        // Branchless piecewise-linear birthrate
        const __m256 b_tr = _mm256_fmadd_ps(s, vBirthTrS, vBirthTrI);
        __m256 birth = _mm256_blendv_ps(vMinBirth, b_tr, _mm256_cmp_ps(s, vSolStable, _CMP_LT_OQ));
        birth = _mm256_blendv_ps(birth, vMaxBirth, _mm256_cmp_ps(s, vSolTrans, _CMP_LT_OQ));

        const __m256 net = _mm256_mul_ps(_mm256_sub_ps(birth, mort), pop);
        _mm256_storeu_ps(soa.net_growth_out + i, net);
    }

    for (; i < soa.count; ++i) {
        const float s = soa.sol[i];
        const float mort = (s < static_cast<float>(kSolEq))
                               ? std::fmaf(s, static_cast<float>(kMortStarvingSlope), static_cast<float>(kMaxMort))
                           : (s < static_cast<float>(kSolMax))
                               ? std::fmaf(s, static_cast<float>(kMortEqToMaxSlope), static_cast<float>(kMortEqToMaxIntercept))
                           : (s < static_cast<float>(kSolStable))
                               ? std::fmaf(s, static_cast<float>(kMortMaxToStableSlope), static_cast<float>(kMortMaxToStableIntercept))
                               : static_cast<float>(kMinMort);
        const float birth = (s < static_cast<float>(kSolTrans))
                                ? static_cast<float>(kMaxBirth)
                            : (s < static_cast<float>(kSolStable))
                                ? std::fmaf(s, static_cast<float>(kBirthTransSlope), static_cast<float>(kBirthTransIntercept))
                                : static_cast<float>(kMinBirth);
        soa.net_growth_out[i] = (birth - mort) * soa.population[i];
    }
}

void ComputePopGrowth_Avx2Fma_MT(const PopGrowthSoA& soa, size_t num_threads, DWORD_PTR affinity_mask) {
    if (!soa.sol || !soa.population || !soa.net_growth_out || soa.count == 0) return;
    if (num_threads <= 1 || soa.count < 4096) {
        ComputePopGrowth_Avx2Fma(soa);
        return;
    }
    const size_t workers = std::min(num_threads, (soa.count + 2047) / 2048);
    std::vector<std::thread> threads;
    threads.reserve(workers - 1);
    const size_t chunk = ((soa.count + workers - 1) / workers + 7) & ~size_t(7);

    auto run_range = [&](size_t start, size_t end) {
        ScopedThreadAffinity aff_guard(affinity_mask);
        PopGrowthSoA sub{soa.sol + start, soa.population + start, soa.net_growth_out + start, end - start};
        ComputePopGrowth_Avx2Fma(sub);
    };

    for (size_t t = 1; t < workers; ++t) {
        const size_t start = t * chunk;
        if (start >= soa.count) break;
        const size_t end = std::min(start + chunk, soa.count);
        threads.emplace_back(run_range, start, end);
    }
    run_range(0, std::min(chunk, soa.count));
    for (auto& th : threads) th.join();
}

void ComputePopNeedsDot64_ScalarFp64(const float* pop_weights_n_by_64, const float* market_prices_64, double* out_n, size_t n) {
    if (!pop_weights_n_by_64 || !market_prices_64 || !out_n || n == 0) return;
    double prices[64];
    for (int g = 0; g < 64; ++g) prices[g] = static_cast<double>(market_prices_64[g]);
    for (size_t i = 0; i < n; ++i) {
        const float* w = pop_weights_n_by_64 + i * 64;
        double acc = 0.0;
        for (int g = 0; g < 64; ++g) {
            acc += static_cast<double>(w[g]) * prices[g];
        }
        out_n[i] = acc;
    }
}

void ComputePopNeedsDot64_Avx2Fma(const float* pop_weights_n_by_64, const float* market_prices_64, float* out_n, size_t n) {
    if (!pop_weights_n_by_64 || !market_prices_64 || !out_n || n == 0) return;
    // Unrolled 8-wide AVX2 FMA dot product over 64 goods per pop
    const __m256 p0 = _mm256_loadu_ps(market_prices_64 + 0);
    const __m256 p1 = _mm256_loadu_ps(market_prices_64 + 8);
    const __m256 p2 = _mm256_loadu_ps(market_prices_64 + 16);
    const __m256 p3 = _mm256_loadu_ps(market_prices_64 + 24);
    const __m256 p4 = _mm256_loadu_ps(market_prices_64 + 32);
    const __m256 p5 = _mm256_loadu_ps(market_prices_64 + 40);
    const __m256 p6 = _mm256_loadu_ps(market_prices_64 + 48);
    const __m256 p7 = _mm256_loadu_ps(market_prices_64 + 56);

    for (size_t i = 0; i < n; ++i) {
        const float* w = pop_weights_n_by_64 + i * 64;
        __m256 acc0 = _mm256_mul_ps(_mm256_loadu_ps(w + 0), p0);
        __m256 acc1 = _mm256_mul_ps(_mm256_loadu_ps(w + 8), p1);
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(w + 16), p2, acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(w + 24), p3, acc1);
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(w + 32), p4, acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(w + 40), p5, acc1);
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(w + 48), p6, acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(w + 56), p7, acc1);

        const __m256 sum = _mm256_add_ps(acc0, acc1);
        const __m128 lo = _mm256_castps256_ps128(sum);
        const __m128 hi = _mm256_extractf128_ps(sum, 1);
        const __m128 s4 = _mm_add_ps(lo, hi);
        const __m128 s2 = _mm_add_ps(s4, _mm_movehl_ps(s4, s4));
        const __m128 s1 = _mm_add_ss(s2, _mm_shuffle_ps(s2, s2, 1));
        out_n[i] = _mm_cvtss_f32(s1);
    }
}

void ComputePopNeedsDot64_Avx2Fma_MT(
    const float* pop_weights_n_by_64, const float* market_prices_64,
    float* out_n, size_t n, size_t num_threads, DWORD_PTR affinity_mask) {
    if (!pop_weights_n_by_64 || !market_prices_64 || !out_n || n == 0) return;
    if (num_threads <= 1 || n < 1024) {
        ComputePopNeedsDot64_Avx2Fma(pop_weights_n_by_64, market_prices_64, out_n, n);
        return;
    }
    const size_t workers = std::min(num_threads, (n + 511) / 512);
    std::vector<std::thread> threads;
    threads.reserve(workers - 1);
    const size_t chunk = (n + workers - 1) / workers;

    auto run_range = [&](size_t start, size_t end) {
        ScopedThreadAffinity aff_guard(affinity_mask);
        ComputePopNeedsDot64_Avx2Fma(pop_weights_n_by_64 + start * 64, market_prices_64, out_n + start, end - start);
    };

    for (size_t t = 1; t < workers; ++t) {
        const size_t start = t * chunk;
        if (start >= n) break;
        const size_t end = std::min(start + chunk, n);
        threads.emplace_back(run_range, start, end);
    }
    run_range(0, std::min(chunk, n));
    for (auto& th : threads) th.join();
}

} // namespace v3opt
