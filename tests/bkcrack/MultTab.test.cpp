#include <bkcrack/MultTab.hpp>

#include <TestRunner.hpp>

#include <algorithm>
#include <random>

TEST("getMultInvFiber")
{
    auto generator = std::mt19937{};
    auto dist      = std::uniform_int_distribution<std::uint32_t>{};

    for (auto i = 0; i < 1'000; ++i)
    {
        const auto difference = dist(generator);

        auto reference = std::vector<std::uint8_t>{};
        for (auto x = 0; x < 256; ++x)
            if (difference - x * MultTab::multInv <= maxdiff<24>)
                reference.push_back(x);

        CHECK(std::ranges::equal(MultTab::getMultInvFiber(difference), reference));
    }
}
