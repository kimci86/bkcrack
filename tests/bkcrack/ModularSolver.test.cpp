#include <bkcrack/ModularSolver.hpp>

#include <TestRunner.hpp>

#include <algorithm>
#include <random>
#include <span>

namespace
{
constexpr auto bruteforceReference(std::uint32_t difference) -> std::vector<ModularSolver::Solution>
{
    auto result = std::vector<ModularSolver::Solution>{};
    for (auto x = 0; x < 256; ++x)
        if (difference - x * mult < 1u << 24)
            result.emplace_back(x, difference - x * mult);
    return result;
}
} // namespace

auto operator==(const ModularSolver::Solution& lhs, const ModularSolver::Solution& rhs) -> bool
{
    return std::tie(lhs.x, lhs.y) == std::tie(rhs.x, rhs.y);
}

TEST("getSolutions matches exhaustive reference at random points")
{
    auto generator = std::mt19937{};
    auto dist      = std::uniform_int_distribution<std::uint32_t>{};

    for (auto i = 0; i < 10'000; ++i)
    {
        const auto difference = dist(generator);
        const auto reference  = bruteforceReference(difference);
        const auto actual     = ModularSolver::getSolutions(difference);
        const auto validSpan  = std::span{actual.solutions}.first(actual.count);
        CHECK(std::ranges::equal(validSpan, reference));
    }
}

TEST("getSolutions matches exhaustive reference at every constant interval boundary")
{
    for (auto x = 0; x < 256; ++x)
        for (const auto point : {
                 x * mult - 1,
                 x * mult,
                 x * mult + (1u << 24) - 1,
                 x * mult + (1u << 24),
             })
        {
            const auto expected  = bruteforceReference(point);
            const auto actual    = ModularSolver::getSolutions(point);
            const auto validSpan = std::span{actual.solutions}.first(actual.count);
            CHECK(std::ranges::equal(validSpan, expected));
        }
}
