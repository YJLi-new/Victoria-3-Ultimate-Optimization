// DirectCompute CS_5_0 Prototype for Batched Victoria 3 Pop x Goods Expense Matrix
// Demonstrates GPU-resident SoA execution (1 thread per Pop, 64 goods per Market).
// NOTE: As proven in benchmarks/roofline_results.json, GPU dispatch ONLY beats
// multi-core AVX2+FMA CPU when pop data lives persistently in SoA GPU buffers
// (avoiding per-tick AoS pointer-chasing gather + PCIe H2D/D2H round-trips).

cbuffer SimParams : register(b0)
{
    uint NumPops;
    uint NumGoods;
    uint Pad0;
    uint Pad1;
};

StructuredBuffer<float> PopWeights    : register(t0); // [NumPops * 64]
StructuredBuffer<uint>  PopMarketIdx  : register(t1); // [NumPops]
StructuredBuffer<float> MarketPrices  : register(t2); // [NumMarkets * 64]
RWStructuredBuffer<float> PopExpenses : register(u0); // [NumPops]

[numthreads(256, 1, 1)]
void CSMain(uint3 dtid : SV_DispatchThreadID)
{
    uint popIdx = dtid.x;
    if (popIdx >= NumPops) return;

    uint marketBase = PopMarketIdx[popIdx] * NumGoods;
    uint weightBase = popIdx * NumGoods;

    float sum = 0.0f;
    [unroll(8)]
    for (uint g = 0; g < NumGoods; ++g)
    {
        sum = mad(PopWeights[weightBase + g], MarketPrices[marketBase + g], sum);
    }
    PopExpenses[popIdx] = sum;
}
