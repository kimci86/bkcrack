#ifndef BKCRACK_CRC32TAB_HPP
#define BKCRACK_CRC32TAB_HPP

#include <bkcrack/types.hpp>

/// Lookup tables for CRC32 related computations
class Crc32Tab
{
public:
    /// \return CRC32 using a lookup table
    static auto crc32(std::uint32_t pval, std::uint8_t b) -> std::uint32_t
    {
        return pval >> 8 ^ instance.crctab[lsb(pval) ^ b];
    }

    /// \return CRC32^-1 using a lookup table
    static auto crc32inv(std::uint32_t crc, std::uint8_t b) -> std::uint32_t
    {
        return crc << 8 ^ instance.crcinvtab[msb(crc)] ^ b;
    }

    /// \return Yi[24,32) from Zi and Z{i-1} using CRC32^-1
    static auto getYi_24_32(std::uint32_t zi, std::uint32_t zim1) -> std::uint32_t
    {
        return (crc32inv(zi, 0) ^ zim1) << 24;
    }

    /// \return Z{i-1}[10,32) from Zi[2,32) using CRC32^-1
    static auto getZim1_10_32(std::uint32_t zi_2_32) -> std::uint32_t
    {
        return crc32inv(zi_2_32, 0) & mask<10, 32>; // discard 10 least significant bits
    }

    /// \param p p{i..i+3}
    /// \param x LSB(X{i+1..i+4})
    /// \return X{i+4} using plaintext and four X low bytes
    static auto getXip4(std::array<std::uint8_t, 4> p, std::array<std::uint8_t, 4> x) -> std::uint32_t
    {
        const auto C = [](std::uint32_t crc) { return crc32(crc, 0) & mask<8, 32>; };
        // Let's call xi = LSB(Xi). The function C above verifies the following equation:
        //   X{i+1} = crc32(Xi, pi) = C(Xi ^ pi) ^ x{i+1}
        // Applying it four times:
        //   X{i+4} = C(C(C(C(Xi ^ pi) ^ x{i+1} ^ p{i+1}) ^ x{i+2} ^ p{i+2}) ^ x{i+3} ^ p{i+3}) ^ x{i+4}
        // Using linearity in GF(2) and the fact that C^4 = 0:
        return C(C(C(x[0] ^ p[1]) ^ x[1] ^ p[2]) ^ x[2] ^ p[3]) ^ x[3];
    }

    /// \param p p{i..i+3}
    /// \param Xip4 X{i+4}
    /// \return Xi using plaintext and X{i+4}
    static auto getXi(std::array<std::uint8_t, 4> p, std::uint32_t Xip4) -> std::uint32_t
    {
        return crc32inv(crc32inv(crc32inv(crc32inv(Xip4, p[3]), p[2]), p[1]), p[0]);
    }

    /// \param p p{i..i+3}
    /// \param x LSB(X{i+1..i+4})
    /// \return Xi using plaintext and four X low bytes
    static auto getXi(std::array<std::uint8_t, 4> p, std::array<std::uint8_t, 4> x) -> std::uint32_t
    {
        const auto Xip4 = getXip4(p, x);
        return getXi(p, Xip4);
    }

    /// \param plaintextContribution LSB(getXi(p{i..i+3}, {0, 0, 0, 0}))
    /// \param x LSB(X{i+1..i+4})
    /// \return LSB(Xi) using lookup tables
    static auto getXi_0_8(std::uint8_t plaintextContribution, std::array<std::uint8_t, 4> x) -> std::uint8_t
    {
        return plaintextContribution ^ instance.xLsbContribution[0][x[0]] ^ instance.xLsbContribution[1][x[1]] ^
               instance.xLsbContribution[2][x[2]] ^ instance.xLsbContribution[3][x[3]];
    }

private:
    // initialize lookup tables
    Crc32Tab();

    // lookup tables
    std::array<std::uint32_t, 256> crctab;
    std::array<std::uint32_t, 256> crcinvtab;

    std::array<std::array<std::uint8_t, 256>, 4> xLsbContribution;

    static const Crc32Tab instance;
};

#endif // BKCRACK_CRC32TAB_HPP
