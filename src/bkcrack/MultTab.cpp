#include "bkcrack/MultTab.hpp"

#include <algorithm>

const MultTab MultTab::instance;

MultTab::MultTab()
{
    auto cutsLowByMsb = std::array<std::vector<std::uint32_t>, 256>{};

    // collect interval boundaries strictly in buckets
    for (auto x = std::uint32_t{}; x < 256; ++x)
        for (const auto cut : {x * multInv, x * multInv + maxdiff<24> + 1})
            if (cut & mask<0, 24>)
                cutsLowByMsb[msb(cut)].push_back(cut & mask<0, 24>);

    // deduplicate cuts in each bucket
    for (auto& pointsLow : cutsLowByMsb)
    {
        std::ranges::sort(pointsLow);
        const auto [first, last] = std::ranges::unique(pointsLow);
        pointsLow.erase(first, last);
    }

    const auto computeFiber = [](std::uint32_t point) -> std::vector<uint8_t>
    {
        auto fiber = std::vector<uint8_t>{};
        for (auto x = 0; x < 256; ++x)
            if (point - x * multInv <= maxdiff<24>)
                fiber.push_back(x);
        return fiber;
    };

    // compute fibers at each bucket start and for each collected cut
    for (auto msb = std::uint32_t{}; msb < 256; ++msb)
    {
        buckets[msb].fibers[0] = computeFiber(msb << 24);

        const auto& cutsLow = cutsLowByMsb[msb];
        for (auto i = 0u; i < cutsLow.size(); ++i)
        {
            buckets[msb].cuts[i]       = cutsLow[i];
            buckets[msb].fibers[i + 1] = computeFiber(msb << 24 | cutsLow[i]);
        }
    }
}
