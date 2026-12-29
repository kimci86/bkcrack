#include "bkcrack/Attack.hpp"

#include <bkcrack/Crc32Tab.hpp>
#include <bkcrack/KeystreamTab.hpp>
#include <bkcrack/ModularSolver.hpp>
#include <bkcrack/MultTab.hpp>
#include <bkcrack/log.hpp>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <thread>

/// Class to carry out the attack for a given Z[2,32) value
class Attack
{
public:
    /// \brief Constructor
    /// \param data Data used to carry out the attack
    /// \param index Index of Z[2,32) values passed to carry out the attack
    /// \param solutions Shared output vector for valid keys
    /// \param solutionsMutex Mutex to protect \a solutions from concurrent access
    /// \param exhaustive True to try and find all valid keys,
    ///                   false to stop searching after the first one is found
    /// \param progress Object to report progress
    Attack(const Data& data, std::size_t index, std::vector<Keys>& solutions, std::mutex& solutionsMutex,
           bool exhaustive, Progress& progress);

    /// Carry out the attack for the given Z[2,32) value
    void carryout(std::uint32_t z7_2_32);

private:
    // iterate recursively over Z-lists
    void exploreZlists(int i);

    // iterate recursively over Y-lists
    void exploreYlists(int i);

    // filter derived X-list using Y1 constraint
    void testXlist();

    // filter reconstructed state using remaining plaintext
    void testSolution();

    const Data& data;

    const std::size_t index; // starting index of the used plaintext and keystream

    std::vector<Keys>& solutions; // shared output vector of valid keys
    std::mutex&        solutionsMutex;
    const bool         exhaustive;
    Progress&          progress;

    std::array<std::uint32_t, minContiguousSizeForAttack> zlist;
    std::array<std::uint32_t, minContiguousSizeForAttack> ylist; // the first element is not used
    std::array<std::uint32_t, minContiguousSizeForAttack> xlist; // the first four elements are not used

    std::uint8_t plaintextContributionX3_0_8;
};

Attack::Attack(const Data& data, std::size_t index, std::vector<Keys>& solutions, std::mutex& solutionsMutex,
               bool exhaustive, Progress& progress)
: data{data}
, index{index + 1 - minContiguousSizeForAttack}
, solutions{solutions}
, solutionsMutex{solutionsMutex}
, exhaustive{exhaustive}
, progress{progress}
, plaintextContributionX3_0_8{lsb(Crc32Tab::getXi({data.plaintext[this->index + 3], data.plaintext[this->index + 4],
                                                   data.plaintext[this->index + 5], data.plaintext[this->index + 6]},
                                                  {0, 0, 0, 0}))}
{
}

void Attack::carryout(std::uint32_t z7_2_32)
{
    zlist[7] = z7_2_32;
    exploreZlists(7);
}

void Attack::exploreZlists(int i)
{
    if (i != 0) // the Z-list is not complete so generate Z{i-1}[2,32) values
    {
        // get Z{i-1}[10,32) from CRC32^-1
        const auto zim1_10_32 = Crc32Tab::getZim1_10_32(zlist[i]);

        // get Z{i-1}[2,16) values from keystream byte k{i-1} and Z{i-1}[10,16)
        for (const auto zim1_2_16 : KeystreamTab::getZi_2_16(data.keystream[index + i - 1], zim1_10_32))
        {
            // add Z{i-1}[2,32) to the Z-list
            zlist[i - 1] = zim1_10_32 | zim1_2_16;

            // find Zi[0,2) from CRC32^1
            zlist[i] &= mask<2, 32>; // discard 2 least significant bits
            zlist[i] |= (Crc32Tab::crc32inv(zlist[i], 0) ^ zlist[i - 1]) >> 8;

            // get Y{i+1}[24,32)
            if (i < 7)
                ylist[i + 1] = Crc32Tab::getYi_24_32(zlist[i + 1], zlist[i]);

            exploreZlists(i - 1);
        }
    }
    else // the Z-list is complete so iterate over possible Y values
    {
        // get Y1[26,32) from Z1 and Z0[2,32)
        ylist[1] = Crc32Tab::getYi_24_32(zlist[1], zlist[0]) & mask<26, 32>;

        // guess Y3[8,24) and keep prod == (Y3[8,32) - 1) * mult^-1
        const auto y3_24_32 = ylist[3] & mask<24, 32>;
        const auto bound    = maxdiff<24> + (ylist[2] & mask<24, 32>);
        for (auto y3_8_24 = std::uint32_t{}, prod = multInv * y3_24_32 - multInv; y3_8_24 < 1u << 24;
             y3_8_24 += 1u << 8, prod += multInv << 8)
        {
            // get possible Y3[0,8) values compatible with Y3[8,32) and Y2[24,32)
            for (const auto y3_0_8 : MultTab<24>::getMultInvFiber(bound - prod))
            {
                ylist[3] = y3_24_32 | y3_8_24 | y3_0_8;
                exploreYlists(3);
            }
        }
    }
}

void Attack::exploreYlists(int i)
{
    if (i != 7) // the Y-list is not complete so generate Y{i+1} values
    {
        const auto base               = mult * ylist[i] + 1;
        const auto upper              = (ylist[i + 1] & mask<24, 32>) | mask<0, 24>;
        const auto [solutions, count] = ModularSolver::getSolutions(upper - base);
        if (0u < count)
        {
            xlist[i + 1] = solutions[0].x;
            ylist[i + 1] = upper - solutions[0].y;
            exploreYlists(i + 1);
        }
        if (1u < count)
        {
            xlist[i + 1] = solutions[1].x;
            ylist[i + 1] = upper - solutions[1].y;
            exploreYlists(i + 1);
        }
    }
    else // the Y-list is complete so check if the corresponding X-list is valid
        testXlist();
}

void Attack::testXlist()
{
    // compute X3[0,8)
    const auto x3_0_8 =
        Crc32Tab::getXi_0_8(plaintextContributionX3_0_8, {lsb(xlist[4]), lsb(xlist[5]), lsb(xlist[6]), lsb(xlist[7])});

    // check that X3[0,8) fits with Y1[26,32)
    if (((ylist[3] - 1) * multInv - x3_0_8 - 1) * multInv - ylist[1] <= maxdiff<26>)
        testSolution();
}

void Attack::testSolution()
{
    // compute X7
    const auto p = std::array{data.plaintext[index + 3], data.plaintext[index + 4], data.plaintext[index + 5],
                              data.plaintext[index + 6]};
    xlist[7]     = Crc32Tab::getXip4(p, {lsb(xlist[4]), lsb(xlist[5]), lsb(xlist[6]), lsb(xlist[7])});

    // decipher and filter by comparing with remaining contiguous plaintext forward
    auto keysForward = Keys{xlist[7], ylist[7], zlist[7]};
    keysForward.update(data.plaintext[index + 7]);
    for (auto p = data.plaintext.begin() + index + 8, c = data.ciphertext.begin() + data.offset + index + 8;
         p != data.plaintext.end(); ++p, ++c)
    {
        if ((*c ^ keysForward.getK()) != *p)
            return;
        keysForward.update(*p);
    }

    auto indexForward = data.offset + data.plaintext.size();

    // compute X3
    const auto x3 = Crc32Tab::getXi(p, xlist[7]);

    // and also backward
    auto keysBackward = Keys{x3, ylist[3], zlist[3]};
    for (auto p = std::reverse_iterator{data.plaintext.begin() + index + 3},
              c = std::reverse_iterator{data.ciphertext.begin() + data.offset + index + 3};
         p != data.plaintext.rend(); ++p, ++c)
    {
        keysBackward.updateBackward(*c);
        if ((*c ^ keysBackward.getK()) != *p)
            return;
    }

    auto indexBackward = data.offset;

    // continue filtering with extra known plaintext
    for (const auto& [extraIndex, extraByte] : data.extraPlaintext)
    {
        auto p = std::uint8_t{};
        if (extraIndex < indexBackward)
        {
            keysBackward.updateBackward(data.ciphertext, indexBackward, extraIndex);
            indexBackward = extraIndex;
            p             = data.ciphertext[indexBackward] ^ keysBackward.getK();
        }
        else
        {
            keysForward.update(data.ciphertext, indexForward, extraIndex);
            indexForward = extraIndex;
            p            = data.ciphertext[indexForward] ^ keysForward.getK();
        }

        if (p != extraByte)
            return;
    }

    // all tests passed so the keys are found

    // get the keys associated with the initial state
    keysBackward.updateBackward(data.ciphertext, indexBackward, 0);

    {
        const auto lock = std::scoped_lock{solutionsMutex};
        solutions.push_back(keysBackward);
    }

    progress.log([&keysBackward](std::ostream& os) { os << "Keys: " << keysBackward << std::endl; });

    if (!exhaustive)
        progress.state = Progress::State::EarlyExit;
}

auto attack(const Data& data, const std::vector<std::uint32_t>& zi_2_32_vector, int& start, std::size_t index, int jobs,
            const bool exhaustive, Progress& progress) -> std::vector<Keys>
{
    const auto* candidates = zi_2_32_vector.data();
    const auto  size       = static_cast<int>(zi_2_32_vector.size());

    auto solutions      = std::vector<Keys>{};
    auto solutionsMutex = std::mutex{};
    auto worker         = Attack{data, index, solutions, solutionsMutex, exhaustive, progress};

    progress.done  = start;
    progress.total = size;

    const auto threadCount        = std::clamp(jobs, 1, size);
    auto       threads            = std::vector<std::thread>{};
    auto       nextCandidateIndex = std::atomic<int>{start};
    for (auto i = 0; i < threadCount; ++i)
        threads.emplace_back(
            [&nextCandidateIndex, size, &progress, candidates, worker]() mutable
            {
                for (auto i = nextCandidateIndex++; i < size; i = nextCandidateIndex++)
                {
                    worker.carryout(candidates[i]);
                    progress.done++;

                    if (progress.state != Progress::State::Normal)
                        break;
                }
            });
    for (auto& thread : threads)
        thread.join();

    start = std::min(nextCandidateIndex.load(), size);

    return solutions;
}
