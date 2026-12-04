#ifndef BKCRACK_MULTTAB_HPP
#define BKCRACK_MULTTAB_HPP

#include <bkcrack/types.hpp>

#include <span>

/// Lookup tables for multiplication related computations
class MultTab
{
public:
    /// \return bytes x such that (difference - x*mult^-1) <= maxdiff<24>
    /// \note a fiber contains between 0 and 2 values, on average 1 + 2^-16
    static auto getMultInvFiber(std::uint32_t difference) -> std::span<const std::uint8_t>
    {
        const auto  high  = msb(difference);
        const auto  low   = difference & mask<0, 24>;
        const auto& cuts  = instance.multInvCuts[high];
        const auto  index = (cuts[0] <= low) + (cuts[1] <= low) + (cuts[2] <= low);
        return std::span{instance.multInvFibers[high][index]}.first(instance.multInvFiberSizes[high][index]);
    }

    /// Multiplicative constant used in traditional PKWARE encryption
    static constexpr std::uint32_t mult = 0x08088405;

    /// Multiplicative inverse of mult modulo 2^32
    static constexpr std::uint32_t multInv = 0xd94fa8cd;
    static_assert(mult * multInv == 1);

private:
    // initialize lookup tables
    MultTab();

    // Sets of x such that (difference - x*mult^-1) <= maxdiff<24> for a given msb(difference).
    // The bucket interval has up to three cuts, splitting the interval in up to four parts.
    std::array<std::array<std::array<std::uint8_t, 2>, 4>, 256> multInvFibers;
    std::array<std::array<std::uint8_t, 4>, 256>                multInvFiberSizes;
    std::array<std::array<std::uint32_t, 3>, 256>               multInvCuts;

    static const MultTab instance;
};

#endif // BKCRACK_MULTTAB_HPP
