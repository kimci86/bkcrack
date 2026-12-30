#ifndef BKCRACK_MULTTAB_HPP
#define BKCRACK_MULTTAB_HPP

#include <bkcrack/types.hpp>

#include <span>
#include <utility>

/// Lookup tables for multiplication related computations
template <std::size_t N>
    requires(N == 24 || N == 26)
class MultTab
{
public:
    /// \return bytes x such that (difference - x*mult^-1) <= maxdiff<N>
    /// \note If N == 24, then a fiber contains between 0 and 2 values, on average 1 + 2^-16.
    ///       If N == 26, then a fiber contains between 0 and 5 values, on average 4 + 2^-16.
    static auto getMultInvFiber(std::uint32_t difference) -> std::span<const std::uint8_t>
    {
        const auto  high  = msb(difference);
        const auto  low   = difference & mask<0, 24>;
        const auto& cuts  = instance.multInvCuts[high];
        const auto  index = [&]<std::size_t... Idx>(std::index_sequence<Idx...>)
        { return ((cuts[Idx] <= low) + ...); }(std::make_index_sequence<maxCuts>());
        return std::span{instance.multInvFibers[high][index]}.first(instance.multInvFiberSizes[high][index]);
    }

private:
    // initialize lookup tables
    MultTab();

    static constexpr auto maxFiberSize = N == 24 ? 2 : 5;
    static constexpr auto maxCuts      = N == 24 ? 3 : 4;

    // Sets of x such that (difference - x*mult^-1) <= maxdiff<N> for a given msb(difference).
    // The bucket interval has up to maxCuts cuts, splitting the interval in up to maxCuts + 1 parts.
    std::array<std::array<std::array<std::uint8_t, maxFiberSize>, maxCuts + 1>, 256> multInvFibers;
    std::array<std::array<std::uint8_t, maxCuts + 1>, 256>                           multInvFiberSizes;
    std::array<std::array<std::uint32_t, maxCuts>, 256>                              multInvCuts;

    static const MultTab instance;
};

extern template class MultTab<24>;
extern template class MultTab<26>;

#endif // BKCRACK_MULTTAB_HPP
