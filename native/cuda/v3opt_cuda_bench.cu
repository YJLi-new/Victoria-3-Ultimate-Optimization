// Native CUDA 13.1 Benchmark & Accuracy Harness for Victoria 3 Pop Simulation Kernels
// Targets NVIDIA RTX 5070 Laptop GPU (Blackwell CC 12.0). Strictly standalone offline benchmark --
// NEVER injected into victoria3.exe.

#include <cuda_runtime.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#define CUDA_CHECK(call)                                                                     \
    do {                                                                                     \
        cudaError_t err__ = (call);                                                          \
        if (err__ != cudaSuccess) {                                                          \
            std::fprintf(stderr, "CUDA error %s:%d: %s\n", __FILE__, __LINE__,               \
                         cudaGetErrorString(err__));                                         \
            std::exit(1);                                                                    \
        }                                                                                    \
    } while (0)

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
} // namespace defines

__constant__ float4 c_MarketPrices16[16]; // 64 goods = 16 x float4 in fast constant cache

__global__ void PopGrowthKernel(const float* __restrict__ sol,
                                const float* __restrict__ pop,
                                float* __restrict__ out,
                                size_t n) {
    const size_t i = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i >= n) return;

    const float s = sol[i];
    const float p = pop[i];

    float mort;
    if (s < 5.0f) {
        mort = fmaf(s, static_cast<float>(defines::kMortStarvingSlope), static_cast<float>(defines::kMaxMort));
    } else if (s < 15.0f) {
        mort = fmaf(s, static_cast<float>(defines::kMortEqToMaxSlope), static_cast<float>(defines::kMortEqToMaxIntercept));
    } else if (s < 25.0f) {
        mort = fmaf(s, static_cast<float>(defines::kMortMaxToStableSlope), static_cast<float>(defines::kMortMaxToStableIntercept));
    } else {
        mort = static_cast<float>(defines::kMinMort);
    }

    float birth;
    if (s < 10.0f) {
        birth = static_cast<float>(defines::kMaxBirth);
    } else if (s < 25.0f) {
        birth = fmaf(s, static_cast<float>(defines::kBirthTransSlope), static_cast<float>(defines::kBirthTransIntercept));
    } else {
        birth = static_cast<float>(defines::kMinBirth);
    }

    out[i] = (birth - mort) * p;
}

__global__ void PopNeedsDot64Kernel(const float4* __restrict__ weights_16x,
                                    float* __restrict__ out,
                                    size_t n) {
    const size_t i = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i >= n) return;

    const float4* row = weights_16x + i * 16;
    float acc0 = 0.0f, acc1 = 0.0f, acc2 = 0.0f, acc3 = 0.0f;
#pragma unroll
    for (int k = 0; k < 16; ++k) {
        const float4 w = row[k];
        const float4 p = c_MarketPrices16[k];
        acc0 = fmaf(w.x, p.x, acc0);
        acc1 = fmaf(w.y, p.y, acc1);
        acc2 = fmaf(w.z, p.z, acc2);
        acc3 = fmaf(w.w, p.w, acc3);
    }
    out[i] = (acc0 + acc1) + (acc2 + acc3);
}

// Warp-coalesced 16-threads-per-pop (2 pops per 32-thread warp) kernel on identical [N][64] layout:
// consecutive lanes read contiguous float4 elements (256B per half-warp = 100% coalesced transactions)
// and reduce via 4 warp shuffles without shared memory.
__global__ void PopNeedsDot64CoalescedKernel(const float4* __restrict__ weights_16x,
                                             float* __restrict__ out,
                                             size_t n) {
    const size_t tid = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    const size_t pop_idx = tid >> 4;
    const int lane16 = static_cast<int>(tid & 15);

    float sum = 0.0f;
    if (pop_idx < n) {
        const float4 w = weights_16x[pop_idx * 16 + lane16];
        const float4 p = c_MarketPrices16[lane16];
        sum = w.x * p.x;
        sum = fmaf(w.y, p.y, sum);
        sum = fmaf(w.z, p.z, sum);
        sum = fmaf(w.w, p.w, sum);
    }
    sum += __shfl_down_sync(0xFFFFFFFFu, sum, 8, 16);
    sum += __shfl_down_sync(0xFFFFFFFFu, sum, 4, 16);
    sum += __shfl_down_sync(0xFFFFFFFFu, sum, 2, 16);
    sum += __shfl_down_sync(0xFFFFFFFFu, sum, 1, 16);
    if (lane16 == 0 && pop_idx < n) {
        out[pop_idx] = sum;
    }
}

static void CpuPopGrowthFp64(const float* sol, const float* pop, double* out, size_t n) {
    using namespace defines;
    for (size_t i = 0; i < n; ++i) {
        const double s = static_cast<double>(sol[i]);
        const double p = static_cast<double>(pop[i]);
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

static void CpuPopNeedsFp64(const float* w, const float* prices, double* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        double acc = 0.0;
        const float* row = w + i * 64;
        for (int g = 0; g < 64; ++g) {
            acc += static_cast<double>(row[g]) * static_cast<double>(prices[g]);
        }
        out[i] = acc;
    }
}

template <typename Fn>
static double MeasureGpuUs(cudaStream_t stream, int warmup, int iters, Fn&& fn) {
    cudaEvent_t ev0{}, ev1{};
    CUDA_CHECK(cudaEventCreate(&ev0));
    CUDA_CHECK(cudaEventCreate(&ev1));
    for (int i = 0; i < warmup; ++i) fn();
    CUDA_CHECK(cudaStreamSynchronize(stream));

    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(iters));
    for (int i = 0; i < iters; ++i) {
        CUDA_CHECK(cudaEventRecord(ev0, stream));
        fn();
        CUDA_CHECK(cudaEventRecord(ev1, stream));
        CUDA_CHECK(cudaEventSynchronize(ev1));
        float ms = 0.0f;
        CUDA_CHECK(cudaEventElapsedTime(&ms, ev0, ev1));
        samples.push_back(static_cast<double>(ms) * 1000.0);
    }
    CUDA_CHECK(cudaEventDestroy(ev0));
    CUDA_CHECK(cudaEventDestroy(ev1));
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
}

int main(int argc, char** argv) {
    std::string json_out = "native_cuda_results.json";
    if (argc >= 2) json_out = argv[1];

    int dev = 0;
    cudaDeviceProp prop{};
    CUDA_CHECK(cudaGetDevice(&dev));
    CUDA_CHECK(cudaGetDeviceProperties(&prop, dev));
    int driver_ver = 0, runtime_ver = 0;
    CUDA_CHECK(cudaDriverGetVersion(&driver_ver));
    CUDA_CHECK(cudaRuntimeGetVersion(&runtime_ver));

    std::printf("[CUDA] Device %d: %s (CC %d.%d, %d SMs, %.0f MiB VRAM, driver=%d, runtime=%d)\n",
        dev, prop.name, prop.major, prop.minor, prop.multiProcessorCount,
        static_cast<double>(prop.totalGlobalMem) / (1024.0 * 1024.0), driver_ver, runtime_ver);

    cudaStream_t stream{};
    CUDA_CHECK(cudaStreamCreate(&stream));

    std::mt19937 rng(18360101);
    std::uniform_real_distribution<float> sol_dist(0.5f, 40.0f);
    std::uniform_real_distribution<float> pop_dist(100.0f, 50000.0f);
    std::uniform_real_distribution<float> w_dist(0.0f, 2.5f);
    std::uniform_real_distribution<float> p_dist(10.0f, 120.0f);

    float prices[64];
    for (int g = 0; g < 64; ++g) prices[g] = p_dist(rng);
    CUDA_CHECK(cudaMemcpyToSymbol(c_MarketPrices16, prices, sizeof(prices)));

    // 1. Exact SoL knot + edge-case accuracy checks (N = 0, 1, 7, 15, 16, 17, 255, 256, 257, 10000)
    double max_pg_rel = 0.0, max_pn_strided_rel = 0.0, max_pn_coal_rel = 0.0;
    {
        const std::vector<float> knot_sol = {
            0.0f, 0.5f, 4.9999f, 5.0f, 5.0001f, 9.9999f, 10.0f, 10.0001f,
            14.9999f, 15.0f, 15.0001f, 24.9999f, 25.0f, 25.0001f, 50.0f, 100.0f
        };
        const size_t kn = knot_sol.size();
        std::vector<float> knot_pop(kn, 50000.0f), h_pg(kn);
        std::vector<double> ref_pg(kn);
        float *d_sol = nullptr, *d_pop = nullptr, *d_pg = nullptr;
        CUDA_CHECK(cudaMalloc(&d_sol, kn * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pop, kn * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pg, kn * sizeof(float)));
        CUDA_CHECK(cudaMemcpy(d_sol, knot_sol.data(), kn * sizeof(float), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_pop, knot_pop.data(), kn * sizeof(float), cudaMemcpyHostToDevice));
        PopGrowthKernel<<<1, 256, 0, stream>>>(d_sol, d_pop, d_pg, kn);
        CUDA_CHECK(cudaGetLastError());
        CUDA_CHECK(cudaStreamSynchronize(stream));
        CUDA_CHECK(cudaMemcpy(h_pg.data(), d_pg, kn * sizeof(float), cudaMemcpyDeviceToHost));
        CpuPopGrowthFp64(knot_sol.data(), knot_pop.data(), ref_pg.data(), kn);
        for (size_t i = 0; i < kn; ++i) {
            if (!std::isfinite(h_pg[i])) {
                std::fprintf(stderr, "Non-finite CUDA PopGrowth output at knot %zu!\n", i);
                return 1;
            }
            double denom = std::max(1.0, std::abs(ref_pg[i]));
            max_pg_rel = std::max(max_pg_rel, std::abs(static_cast<double>(h_pg[i]) - ref_pg[i]) / denom);
        }
        CUDA_CHECK(cudaFree(d_sol));
        CUDA_CHECK(cudaFree(d_pop));
        CUDA_CHECK(cudaFree(d_pg));
    }

    const size_t edge_sizes[] = {0, 1, 7, 15, 16, 17, 255, 256, 257, 10000};
    for (size_t n : edge_sizes) {
        if (n == 0) continue; // N=0 safe no-op boundary
        std::vector<float> h_sol(n), h_pop(n), h_pg(n), h_w(n * 64), h_pn_s(n), h_pn_c(n);
        std::vector<double> ref_pg(n), ref_pn(n);
        for (size_t i = 0; i < n; ++i) {
            h_sol[i] = sol_dist(rng);
            h_pop[i] = pop_dist(rng);
        }
        for (size_t i = 0; i < n * 64; ++i) h_w[i] = w_dist(rng);

        float *d_sol = nullptr, *d_pop = nullptr, *d_pg = nullptr, *d_w = nullptr, *d_pn_s = nullptr, *d_pn_c = nullptr;
        CUDA_CHECK(cudaMalloc(&d_sol, n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pop, n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pg,  n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_w,   n * 64 * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pn_s, n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pn_c, n * sizeof(float)));

        CUDA_CHECK(cudaMemcpy(d_sol, h_sol.data(), n * sizeof(float), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_pop, h_pop.data(), n * sizeof(float), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_w,   h_w.data(),   n * 64 * sizeof(float), cudaMemcpyHostToDevice));

        const unsigned int block = 256;
        const unsigned int grid = static_cast<unsigned int>((n + block - 1) / block);
        const unsigned int grid_coal = static_cast<unsigned int>((n + 15) / 16);
        PopGrowthKernel<<<grid, block, 0, stream>>>(d_sol, d_pop, d_pg, n);
        PopNeedsDot64Kernel<<<grid, block, 0, stream>>>(reinterpret_cast<const float4*>(d_w), d_pn_s, n);
        PopNeedsDot64CoalescedKernel<<<grid_coal, block, 0, stream>>>(reinterpret_cast<const float4*>(d_w), d_pn_c, n);
        CUDA_CHECK(cudaGetLastError());
        CUDA_CHECK(cudaStreamSynchronize(stream));

        CUDA_CHECK(cudaMemcpy(h_pg.data(),   d_pg,   n * sizeof(float), cudaMemcpyDeviceToHost));
        CUDA_CHECK(cudaMemcpy(h_pn_s.data(), d_pn_s, n * sizeof(float), cudaMemcpyDeviceToHost));
        CUDA_CHECK(cudaMemcpy(h_pn_c.data(), d_pn_c, n * sizeof(float), cudaMemcpyDeviceToHost));

        CpuPopGrowthFp64(h_sol.data(), h_pop.data(), ref_pg.data(), n);
        CpuPopNeedsFp64(h_w.data(), prices, ref_pn.data(), n);
        for (size_t i = 0; i < n; ++i) {
            double d1 = std::max(1.0, std::abs(ref_pg[i]));
            double d2 = std::max(1.0, std::abs(ref_pn[i]));
            max_pg_rel = std::max(max_pg_rel, std::abs(static_cast<double>(h_pg[i]) - ref_pg[i]) / d1);
            max_pn_strided_rel = std::max(max_pn_strided_rel, std::abs(static_cast<double>(h_pn_s[i]) - ref_pn[i]) / d2);
            max_pn_coal_rel = std::max(max_pn_coal_rel, std::abs(static_cast<double>(h_pn_c[i]) - ref_pn[i]) / d2);
        }

        CUDA_CHECK(cudaFree(d_sol));
        CUDA_CHECK(cudaFree(d_pop));
        CUDA_CHECK(cudaFree(d_pg));
        CUDA_CHECK(cudaFree(d_w));
        CUDA_CHECK(cudaFree(d_pn_s));
        CUDA_CHECK(cudaFree(d_pn_c));
    }
    std::printf("[CUDA TEST] Edge-case + SoL knot accuracy vs FP64: PopGrowth=%.3e, PopNeeds64(strided)=%.3e, PopNeeds64(coalesced)=%.3e\n",
        max_pg_rel, max_pn_strided_rel, max_pn_coal_rel);
    if (max_pg_rel >= 5e-5 || max_pn_strided_rel >= 1e-5 || max_pn_coal_rel >= 1e-5) {
        std::fprintf(stderr, "CUDA accuracy check FAILED!\n");
        return 1;
    }

    // 2. Roofline benchmark across N = 10k..1M (both GPU-resident and Pinned H2D+Kernel+D2H)
    const size_t sizes[] = {10000, 50000, 100000, 250000, 1000000};
    std::ofstream jout(json_out);
    jout << "{\n";
    jout << "  \"device\": \"" << prop.name << "\",\n";
    jout << "  \"cc\": \"" << prop.major << "." << prop.minor << "\",\n";
    jout << "  \"sms\": " << prop.multiProcessorCount << ",\n";
    jout << "  \"driver_version\": " << driver_ver << ",\n";
    jout << "  \"runtime_version\": " << runtime_ver << ",\n";
    jout << "  \"max_rel_err_vs_fp64\": {\"pop_growth\": " << max_pg_rel
         << ", \"pop_needs64_strided\": " << max_pn_strided_rel
         << ", \"pop_needs64_coalesced\": " << max_pn_coal_rel << "},\n";
    jout << "  \"results\": [\n";

    for (size_t si = 0; si < std::size(sizes); ++si) {
        const size_t n = sizes[si];
        const int iters = (n <= 100000) ? 51 : 25;
        const unsigned int block = 256;
        const unsigned int grid = static_cast<unsigned int>((n + block - 1) / block);
        const unsigned int grid_coal = static_cast<unsigned int>((n + 15) / 16);

        float *hp_sol = nullptr, *hp_pop = nullptr, *hp_pg = nullptr, *hp_w = nullptr, *hp_pn = nullptr;
        CUDA_CHECK(cudaMallocHost(&hp_sol, n * sizeof(float)));
        CUDA_CHECK(cudaMallocHost(&hp_pop, n * sizeof(float)));
        CUDA_CHECK(cudaMallocHost(&hp_pg,  n * sizeof(float)));
        CUDA_CHECK(cudaMallocHost(&hp_w,   n * 64 * sizeof(float)));
        CUDA_CHECK(cudaMallocHost(&hp_pn,  n * sizeof(float)));

        for (size_t i = 0; i < n; ++i) {
            hp_sol[i] = sol_dist(rng);
            hp_pop[i] = pop_dist(rng);
        }
        for (size_t i = 0; i < n * 64; ++i) hp_w[i] = w_dist(rng);

        float *d_sol = nullptr, *d_pop = nullptr, *d_pg = nullptr, *d_w = nullptr, *d_pn = nullptr;
        CUDA_CHECK(cudaMalloc(&d_sol, n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pop, n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pg,  n * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_w,   n * 64 * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_pn,  n * sizeof(float)));

        CUDA_CHECK(cudaMemcpy(d_sol, hp_sol, n * sizeof(float), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_pop, hp_pop, n * sizeof(float), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_w,   hp_w,   n * 64 * sizeof(float), cudaMemcpyHostToDevice));

        double pg_res_us = MeasureGpuUs(stream, 5, iters, [&]() {
            PopGrowthKernel<<<grid, block, 0, stream>>>(d_sol, d_pop, d_pg, n);
        });
        double pg_e2e_us = MeasureGpuUs(stream, 5, iters, [&]() {
            CUDA_CHECK(cudaMemcpyAsync(d_sol, hp_sol, n * sizeof(float), cudaMemcpyHostToDevice, stream));
            CUDA_CHECK(cudaMemcpyAsync(d_pop, hp_pop, n * sizeof(float), cudaMemcpyHostToDevice, stream));
            PopGrowthKernel<<<grid, block, 0, stream>>>(d_sol, d_pop, d_pg, n);
            CUDA_CHECK(cudaMemcpyAsync(hp_pg, d_pg, n * sizeof(float), cudaMemcpyDeviceToHost, stream));
        });

        double pn_strided_res_us = MeasureGpuUs(stream, 5, iters, [&]() {
            PopNeedsDot64Kernel<<<grid, block, 0, stream>>>(reinterpret_cast<const float4*>(d_w), d_pn, n);
        });
        double pn_coal_res_us = MeasureGpuUs(stream, 5, iters, [&]() {
            PopNeedsDot64CoalescedKernel<<<grid_coal, block, 0, stream>>>(reinterpret_cast<const float4*>(d_w), d_pn, n);
        });
        // Pinned PCIe transfer of only updated market prices (256B) + output (N*4B), weights stay GPU-resident!
        double pn_prices_only_us = MeasureGpuUs(stream, 5, iters, [&]() {
            CUDA_CHECK(cudaMemcpyToSymbolAsync(c_MarketPrices16, prices, sizeof(prices), 0, cudaMemcpyHostToDevice, stream));
            PopNeedsDot64CoalescedKernel<<<grid_coal, block, 0, stream>>>(reinterpret_cast<const float4*>(d_w), d_pn, n);
            CUDA_CHECK(cudaMemcpyAsync(hp_pn, d_pn, n * sizeof(float), cudaMemcpyDeviceToHost, stream));
        });
        // Full H2D of all weights + Kernel + D2H (worst-case non-resident)
        double pn_full_e2e_us = MeasureGpuUs(stream, 3, std::max(11, iters / 2), [&]() {
            CUDA_CHECK(cudaMemcpyAsync(d_w, hp_w, n * 64 * sizeof(float), cudaMemcpyHostToDevice, stream));
            PopNeedsDot64CoalescedKernel<<<grid_coal, block, 0, stream>>>(reinterpret_cast<const float4*>(d_w), d_pn, n);
            CUDA_CHECK(cudaMemcpyAsync(hp_pn, d_pn, n * sizeof(float), cudaMemcpyDeviceToHost, stream));
        });

        std::printf("  N=%7zu | PopGrowth(us): res=%6.1f e2e=%7.1f | PopNeeds64(us): strided=%6.1f coal=%6.1f prices+D2H=%7.1f full_e2e=%8.1f\n",
            n, pg_res_us, pg_e2e_us, pn_strided_res_us, pn_coal_res_us, pn_prices_only_us, pn_full_e2e_us);

        jout << "    {\"n\": " << n
             << ", \"pop_growth_us\": {\"gpu_resident\": " << pg_res_us << ", \"pinned_e2e\": " << pg_e2e_us << "}"
             << ", \"pop_needs64_us\": {\"gpu_resident_strided\": " << pn_strided_res_us
             << ", \"gpu_resident_coalesced\": " << pn_coal_res_us
             << ", \"resident_weights_d2h\": " << pn_prices_only_us
             << ", \"full_h2d_d2h\": " << pn_full_e2e_us << "}}"
             << (si + 1 < std::size(sizes) ? "," : "") << "\n";

        CUDA_CHECK(cudaFree(d_sol));
        CUDA_CHECK(cudaFree(d_pop));
        CUDA_CHECK(cudaFree(d_pg));
        CUDA_CHECK(cudaFree(d_w));
        CUDA_CHECK(cudaFree(d_pn));
        CUDA_CHECK(cudaFreeHost(hp_sol));
        CUDA_CHECK(cudaFreeHost(hp_pop));
        CUDA_CHECK(cudaFreeHost(hp_pg));
        CUDA_CHECK(cudaFreeHost(hp_w));
        CUDA_CHECK(cudaFreeHost(hp_pn));
    }
    jout << "  ]\n}\n";
    jout.close();

    CUDA_CHECK(cudaStreamDestroy(stream));
    std::printf("\nALL NATIVE CUDA 13.1 TESTS & BENCHMARKS PASSED.\n");
    return 0;
}
