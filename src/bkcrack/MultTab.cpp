#include "bkcrack/MultTab.hpp"

#include <algorithm>
#include <cassert>
#include <ranges>

template <std::size_t N>
    requires(N == 24 || N == 26)
const MultTab<N> MultTab<N>::instance;

template <std::size_t N>
    requires(N == 24 || N == 26)
MultTab<N>::MultTab()
{
    auto cutsLowByMsb = std::array<std::vector<std::uint32_t>, 256>{};

    // collect interval boundaries strictly in buckets
    for (auto x = std::uint32_t{}; x < 256; ++x)
        for (const auto cut : {x * multInv, x * multInv + maxdiff<N> + 1})
            if (cut & mask<0, 24>)
                cutsLowByMsb[msb(cut)].push_back(cut & mask<0, 24>);

    // deduplicate cuts in each bucket
    for (auto& pointsLow : cutsLowByMsb)
    {
        std::ranges::sort(pointsLow);
        const auto [first, last] = std::ranges::unique(pointsLow);
        pointsLow.erase(first, last);
    }

    const auto computeMultInvFiber =
        [](std::uint32_t point) -> std::pair<std::array<std::uint8_t, maxFiberSize>, std::uint8_t>
    {
        auto fiber = std::array<std::uint8_t, maxFiberSize>{};
        auto size  = std::uint8_t{};
        for (auto x = 0; x < 256; ++x)
            if (point - x * multInv <= maxdiff<N>)
            {
                assert(size < fiber.size());
                fiber[size++] = x;
            }
        return {fiber, size};
    };

    // compute fibers at each bucket start and for each collected cut
    for (auto msb = std::uint32_t{}; msb < 256; ++msb)
    {
        std::tie(multInvFibers[msb][0], multInvFiberSizes[msb][0]) = computeMultInvFiber(msb << 24);

        multInvCuts[msb].fill(1 << 24);
        const auto& cutsLow = cutsLowByMsb[msb];
        for (auto i = 0u; i < cutsLow.size(); ++i)
        {
            assert(i < multInvCuts[msb].size());
            multInvCuts[msb][i] = cutsLow[i];
            std::tie(multInvFibers[msb][i + 1], multInvFiberSizes[msb][i + 1]) =
                computeMultInvFiber(msb << 24 | cutsLow[i]);
        }
    }

    // check maxFiberSize and maxCuts are tight bounds
    assert(maxFiberSize == std::ranges::max(multInvFiberSizes | std::views::transform(std::ranges::max)));
    assert(maxCuts == std::ranges::max(cutsLowByMsb | std::views::transform(std::size<std::vector<std::uint32_t>>)));
}

template class MultTab<24>;
template class MultTab<26>;
