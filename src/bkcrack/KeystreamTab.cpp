#include "bkcrack/KeystreamTab.hpp"

#include <cassert>

const KeystreamTab KeystreamTab::instance;

KeystreamTab::KeystreamTab()
{
    for (auto z_2_16 = std::uint32_t{}; z_2_16 < 1 << 16; z_2_16 += 4)
    {
        const auto k = lsb((z_2_16 | 2) * (z_2_16 | 3) >> 8);

        keystreamtab[z_2_16 >> 2] = k;
        const auto i              = keystreaminvfiltersize[k][z_2_16 >> 10]++;
        assert(i < keystreaminvfiltertab[k][z_2_16 >> 10].size());
        keystreaminvfiltertab[k][z_2_16 >> 10][i] = z_2_16;
    }
}
