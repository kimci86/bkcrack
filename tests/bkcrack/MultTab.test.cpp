#include <bkcrack/MultTab.hpp>

#include <TestRunner.hpp>

#include <algorithm>
#include <random>

namespace
{
constexpr auto bruteforceReference(std::uint32_t difference) -> std::vector<std::uint8_t>
{
    auto result = std::vector<std::uint8_t>{};
    for (auto x = 0; x < 256; ++x)
        if (difference - x * multInv <= maxdiff<24>)
            result.push_back(x);
    return result;
}
} // namespace

TEST("getMultInvFiber matches exhaustive reference at random points")
{
    auto generator = std::mt19937{};
    auto dist      = std::uniform_int_distribution<std::uint32_t>{};

    for (auto i = 0; i < 10'000; ++i)
    {
        const auto difference = dist(generator);
        const auto reference  = bruteforceReference(difference);
        const auto actual     = MultTab::getMultInvFiber(difference);
        CHECK(std::ranges::equal(actual, reference));
    }
}

TEST("getMultInvFiber matches exhaustive reference at every constant interval boundary")
{
    for (auto x = 0; x < 256; ++x)
        for (const auto point : {
                 x * multInv - 1,
                 x * multInv,
                 x * multInv + maxdiff<24>,
                 x * multInv + maxdiff<24> + 1,
             })
        {
            const auto expected = bruteforceReference(point);
            const auto actual   = MultTab::getMultInvFiber(point);
            CHECK(std::ranges::equal(actual, expected));
        }
}
