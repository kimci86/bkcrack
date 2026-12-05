#ifndef BKCRACK_KEYSTREAMTAB_HPP
#define BKCRACK_KEYSTREAMTAB_HPP

#include <bkcrack/types.hpp>

#include <span>

/// Lookup tables for keystream related computations
class KeystreamTab
{
public:
    /// \return the keystream byte ki associated to a Zi value
    /// \note Only Zi[2,16) is used
    static auto getByte(std::uint32_t zi) -> std::uint8_t
    {
        return instance.keystreamtab[(zi & mask<0, 16>) >> 2];
    }

    /// \return Zi[2,16) values having given [10,16) bits such that getByte(zi) is equal to ki
    /// \note there are between 0 and 5 returned values, on average 1
    static auto getZi_2_16(std::uint8_t ki, std::uint32_t zi_10_16) -> std::span<const std::uint32_t>
    {
        const auto z_bits = (zi_10_16 & mask<0, 16>) >> 10;
        return std::span{instance.keystreaminvfiltertab[ki][z_bits]}.first(instance.keystreaminvfiltersize[ki][z_bits]);
    }

    /// \return true if getZi_2_16 result is not empty, false otherwise
    static auto hasZi_2_16(std::uint8_t ki, std::uint32_t zi_10_16) -> bool
    {
        const auto z_bits = (zi_10_16 & mask<0, 16>) >> 10;
        return instance.keystreaminvfiltersize[ki][z_bits];
    }

private:
    // initialize lookup tables
    KeystreamTab();

    // lookup tables
    std::array<std::uint8_t, 1 << 14>                             keystreamtab;
    std::array<std::array<std::array<std::uint32_t, 5>, 64>, 256> keystreaminvfiltertab;
    std::array<std::array<std::uint8_t, 64>, 256>                 keystreaminvfiltersize;

    static const KeystreamTab instance;
};

#endif // BKCRACK_KEYSTREAMTAB_HPP
