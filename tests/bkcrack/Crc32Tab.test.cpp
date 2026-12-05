#include <bkcrack/Crc32Tab.hpp>

#include <TestRunner.hpp>

#include <algorithm>
#include <random>
#include <string_view>

TEST("crc32")
{
    CHECK(Crc32Tab::crc32(0x00000000, 0x00) == 0x00000000);
    CHECK(Crc32Tab::crc32(0x12345678, 0x00) == 0x5ecccd58);
    CHECK(Crc32Tab::crc32(0x12345678, 0x42) == 0xc61eede4);
    CHECK(Crc32Tab::crc32(0x12345678, 0xff) == 0x73ce22d5);
    CHECK(Crc32Tab::crc32(0xffffffff, 0xff) == 0x00ffffff);
}

TEST("crc32inv")
{
    CHECK(Crc32Tab::crc32inv(0x00000000, 0x00) == 0x00000000);
    CHECK(Crc32Tab::crc32inv(0x5ecccd58, 0x00) == 0x12345678);
    CHECK(Crc32Tab::crc32inv(0xc61eede4, 0x42) == 0x12345678);
    CHECK(Crc32Tab::crc32inv(0x73ce22d5, 0xff) == 0x12345678);
    CHECK(Crc32Tab::crc32inv(0x00ffffff, 0xff) == 0xffffffff);
}

TEST("getYi_24_32")
{
    CHECK(Crc32Tab::getYi_24_32(0x00000000, 0x00000000) == 0x00000000);
    CHECK(Crc32Tab::getYi_24_32(0x5ecccd58, 0x12345678) == 0x00000000);
    CHECK(Crc32Tab::getYi_24_32(0xc61eede4, 0x12345678) == 0x42000000);
    CHECK(Crc32Tab::getYi_24_32(0x73ce22d5, 0x12345678) == 0xff000000);
    CHECK(Crc32Tab::getYi_24_32(0x00ffffff, 0xffffffff) == 0xff000000);
}

TEST("getZim1_10_32")
{
    CHECK(Crc32Tab::getZim1_10_32(0x00000000) == 0x00000000);
    CHECK(Crc32Tab::getZim1_10_32(0x5ecccd58) == 0x12345400);
    CHECK(Crc32Tab::getZim1_10_32(0xc61eede4) == 0x12345400);
    CHECK(Crc32Tab::getZim1_10_32(0x73ce22d5) == 0x12345400);
    CHECK(Crc32Tab::getZim1_10_32(0x00ffffff) == 0xfffffc00);
}

TEST("getXip4 and getXi")
{
    auto generator = std::mt19937{};
    auto dist32    = std::uniform_int_distribution<std::uint32_t>{};
    auto dist8     = std::uniform_int_distribution<int>{0, 255};

    for (auto i = 0; i < 1'000; ++i)
    {
        auto p = std::array<std::uint8_t, 4>{};
        std::ranges::generate(p, [&] { return dist8(generator); });

        auto x = std::array<std::uint32_t, 5>{};
        x[0]   = dist32(generator);
        for (int i = 0; i < 4; i++)
            x[i + 1] = Crc32Tab::crc32(x[i], p[i]);

        CHECK(Crc32Tab::getXip4(p, {lsb(x[1]), lsb(x[2]), lsb(x[3]), lsb(x[4])}) == x[4]);
        CHECK(Crc32Tab::getXi(p, x[4]) == x[0]);
        CHECK(Crc32Tab::getXi(p, {lsb(x[1]), lsb(x[2]), lsb(x[3]), lsb(x[4])}) == x[0]);
        const auto plaintextContribution = lsb(Crc32Tab::getXi(p, {0, 0, 0, 0}));
        CHECK(Crc32Tab::getXi_0_8(plaintextContribution, {lsb(x[1]), lsb(x[2]), lsb(x[3]), lsb(x[4])}) == lsb(x[0]));
    }
}

TEST("compute message CRC-32")
{
    const auto message = std::string_view{"Hello World!"};

    auto crc = 0xffffffff;
    for (const auto byte : message)
        crc = Crc32Tab::crc32(crc, byte);
    crc ^= 0xffffffff;

    CHECK(crc == 0x1c291ca3);
}
