#ifndef BKCRACK_TYPES_HPP
#define BKCRACK_TYPES_HPP

/// \file types.hpp
/// \brief Useful types, constants and utility functions

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

/// Base exception type
class BaseError : public std::runtime_error
{
public:
    /// Constructor
    explicit BaseError(const std::string& type, const std::string& description);
};

// utility functions

/// \return the least significant byte of x
constexpr auto lsb(std::uint32_t x) -> std::uint8_t
{
    return x;
}

/// \return the most significant byte of x
constexpr auto msb(std::uint32_t x) -> std::uint8_t
{
    return x >> 24;
}

// constants

/// Constant value for bit masking
template <int begin, int end>
constexpr auto mask = std::uint32_t{~0u << begin & ~0u >> (32 - end)};

/// \brief Maximum difference between 32-bits integers A and B[x,32)
/// knowing that A = B + b and b is a byte.
///
/// The following equations show how the difference is bounded by the given constants:
///
///     A = B + b
///     A = B[0,x) + B[x,32) + b
///     A - B[x,32) = B[0,x) + b
///     A - B[x,32) <= 0xffffffff[0,x) + 0xff
template <int x>
constexpr auto maxdiff = std::uint32_t{mask<0, x> + 0xff};

/// Multiplicative constant used in traditional PKWARE encryption
constexpr auto mult = std::uint32_t{0x08088405};

/// Multiplicative inverse of mult modulo 2^32
constexpr auto multInv = std::uint32_t{0xd94fa8cd};
static_assert(mult * multInv == 1);

/// Number of contiguous known plaintext bytes needed to run the optional Z reduction phase
constexpr std::size_t minContiguousSizeForReduction = 8;

/// Number of contiguous known plaintext bytes required by the attack
constexpr std::size_t minContiguousSizeForAttack = 7;

/// Total number of known plaintext bytes required by the attack
constexpr std::size_t attackSize = 12;

#endif // BKCRACK_TYPES_HPP
