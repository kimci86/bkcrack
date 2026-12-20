#ifndef BKCRACK_MODULAR_SOLVER_HPP
#define BKCRACK_MODULAR_SOLVER_HPP

#include <bkcrack/types.hpp>

#include <array>
#include <cassert>
#include <cstdint>

/// Modular arithmetic utility
class ModularSolver
{
public:
    struct Solution
    {
        std::uint32_t x;
        std::uint32_t y;
    };

    struct Solutions
    {
        std::array<Solution, 2> solutions{};
        std::uint8_t            count{};
    };

    /// \returns pairs (x, y) satisfying difference == x * mult + y (mod 2^32) where 0 <= x < 256 and 0 <= y < 2^24.
    /// \note there are between 0 and 2 returned values, on average 1
    static constexpr auto getSolutions(std::uint32_t difference) -> Solutions
    {
        auto result = Solutions{};
        enumerate(difference,
                  [&result](std::uint32_t x, std::uint32_t y)
                  {
                      assert(result.count < result.solutions.size());
                      result.solutions[result.count++] = {x, y};
                  });
        return result;
    }

private:
    static constexpr std::uint32_t residualRange = 1u << 24;
    static constexpr std::uint32_t cellSize      = 1u << 27;
    static constexpr std::uint32_t gridStep      = 32 * mult;

    static_assert(residualRange < gridStep, "Ensures at most one solution per group");
    static_assert(cellSize < 8 * gridStep, "Ensures current group quotient q < 8");
    static_assert(cellSize - 31 * (mult - cellSize) >= 6 * gridStep, "Ensures previous group quotient q >= 6");

    static constexpr void enumerate(std::uint32_t difference, auto&& emit)
    {
        // The input domain is divided into 32 cells of size 2^27.
        // Only the cell containing input and the preceding cell can contain a solution.

        const auto cell   = difference >> 27;
        const auto offset = difference - mult * cell;

        // Current cell
        if (offset < cellSize) // use unsigned underflow to detect and skip negative offsets.
        {
            const auto quotient = offset / gridStep;
            const auto residual = offset - quotient * gridStep;
            if (residual < residualRange)
                emit(cell + (quotient << 5), residual);
        }

        // Previous cell modulo 32
        const auto previousCell   = (cell + 31u) & 31u;
        const auto secondOffset   = offset + mult - (cell == 0 ? gridStep : 0u);
        const auto secondQuotient = 6u + std::uint32_t{7u * gridStep <= secondOffset};
        const auto secondResidual = secondOffset - secondQuotient * gridStep;
        if (secondResidual < residualRange)
            emit(previousCell + (secondQuotient << 5), secondResidual);
    }
};

#endif // BKCRACK_MODULAR_SOLVER_HPP
