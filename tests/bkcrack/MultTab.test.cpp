#include <bkcrack/MultTab.hpp>

#include <TestRunner.hpp>

#include <algorithm>
#include <random>

namespace
{
template <std::size_t N>
constexpr auto bruteforceReference(std::uint32_t difference) -> std::vector<std::uint8_t>
{
    auto result = std::vector<std::uint8_t>{};
    for (auto x = 0; x < 256; ++x)
        if (difference - x * multInv <= maxdiff<N>)
            result.push_back(x);
    return result;
}
} // namespace

TEST("getMultInvFiber matches exhaustive reference at random points")
{
    const auto test = []<std::size_t N>
    {
        auto generator = std::mt19937{};
        auto dist      = std::uniform_int_distribution<std::uint32_t>{};

        for (auto i = 0; i < 10'000; ++i)
        {
            const auto difference = dist(generator);
            const auto reference  = bruteforceReference<N>(difference);
            const auto actual     = MultTab<N>::getMultInvFiber(difference);
            CHECK(std::ranges::equal(actual, reference));
        }
    };

    test.operator()<24>();
    test.operator()<26>();
}

TEST("getMultInvFiber matches exhaustive reference at every constant interval boundary")
{
    const auto test = []<std::size_t N>
    {
        for (auto x = 0; x < 256; ++x)
            for (const auto point : {
                     x * multInv - 1,
                     x * multInv,
                     x * multInv + maxdiff<N>,
                     x * multInv + maxdiff<N> + 1,
                 })
            {
                const auto expected = bruteforceReference<N>(point);
                const auto actual   = MultTab<N>::getMultInvFiber(point);
                CHECK(std::ranges::equal(actual, expected));
            }
    };

    test.operator()<24>();
    test.operator()<26>();
}
