#ifndef BKCRACK_MULTTAB_HPP
#define BKCRACK_MULTTAB_HPP

#include <bkcrack/types.hpp>

/// Lookup tables for multiplication related computations
class MultTab
{
public:
    /// \return a vector of bytes x such that (difference - x*mult^-1) <= maxdiff<24>
    /// \note the vector contains between 0 and 2 values, on average 1 + 2^-16
    static auto getMultInvFiber(std::uint32_t difference) -> const std::vector<std::uint8_t>&
    {
        const auto& [cuts, fibers] = instance.buckets[msb(difference)];
        const auto low24           = difference & mask<0, 24>;
        const auto index           = (cuts[0] <= low24) + (cuts[1] <= low24) + (cuts[2] <= low24);
        return fibers[index];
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
    struct FiberBucket
    {
        std::array<std::uint32_t, 3>             cuts{1u << 24, 1u << 24, 1u << 24};
        std::array<std::vector<std::uint8_t>, 4> fibers;
    };

    // Map msb(difference) to its fibers
    std::array<FiberBucket, 256> buckets;

    static const MultTab instance;
};

#endif // BKCRACK_MULTTAB_HPP
