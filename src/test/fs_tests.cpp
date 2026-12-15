// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/fs_helpers.h>

#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <fstream>
#include <ios>
#include <string>
#include <vector>

#ifndef WIN32
#include <unistd.h>
#endif

BOOST_FIXTURE_TEST_SUITE(fs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fsbridge_pathtostring)
{
    std::string u8_str = "fs_tests_₿_🏃";
    std::u8string str8{u8"fs_tests_₿_🏃"};
    BOOST_CHECK_EQUAL(fs::PathToString(fs::PathFromString(u8_str)), u8_str);
    BOOST_CHECK_EQUAL(fs::u8path(u8_str).utf8string(), u8_str);
    BOOST_CHECK_EQUAL(fs::path(str8).utf8string(), u8_str);
    BOOST_CHECK(fs::path(str8).u8string() == str8);
    BOOST_CHECK_EQUAL(fs::PathFromString(u8_str).utf8string(), u8_str);
    BOOST_CHECK_EQUAL(fs::PathToString(fs::u8path(u8_str)), u8_str);
#ifndef WIN32
    // On non-windows systems, verify that arbitrary byte strings containing
    // invalid UTF-8 can be round tripped successfully with PathToString and
    // PathFromString. On non-windows systems, paths are just byte strings so
    // these functions do not do any encoding. On windows, paths are Unicode,
    // and these functions do encoding and decoding, so the behavior of this
    // test would be undefined.
    std::string invalid_u8_str = "\xf0";
    BOOST_CHECK_EQUAL(invalid_u8_str.size(), 1);
    BOOST_CHECK_EQUAL(fs::PathToString(fs::PathFromString(invalid_u8_str)), invalid_u8_str);
#endif
}

BOOST_AUTO_TEST_CASE(fsbridge_stem)
{
    std::string test_filename = "fs_tests_₿_🏃.dat";
    std::string expected_stem = "fs_tests_₿_🏃";
    BOOST_CHECK_EQUAL(fs::PathToString(fs::PathFromString(test_filename).stem()), expected_stem);
}

BOOST_AUTO_TEST_CASE(fsbridge_fstream)
{
    fs::path tmpfolder = m_args.GetDataDirBase();
    // tmpfile1 should be the same as tmpfile2
    fs::path tmpfile1 = tmpfolder / fs::u8path("fs_tests_₿_🏃");
    fs::path tmpfile2 = tmpfolder / fs::path(u8"fs_tests_₿_🏃");
    {
        std::ofstream file{tmpfile1};
        file << "bitcoin";
    }
    {
        std::ifstream file{tmpfile2};
        std::string input_buffer;
        file >> input_buffer;
        BOOST_CHECK_EQUAL(input_buffer, "bitcoin");
    }
    {
        std::ifstream file{tmpfile1, std::ios_base::in | std::ios_base::ate};
        std::string input_buffer;
        file >> input_buffer;
        BOOST_CHECK_EQUAL(input_buffer, "");
    }
    {
        std::ofstream file{tmpfile2, std::ios_base::out | std::ios_base::app};
        file << "tests";
    }
    {
        std::ifstream file{tmpfile1};
        std::string input_buffer;
        file >> input_buffer;
        BOOST_CHECK_EQUAL(input_buffer, "bitcointests");
    }
    {
        std::ofstream file{tmpfile2, std::ios_base::out | std::ios_base::trunc};
        file << "bitcoin";
    }
    {
        std::ifstream file{tmpfile1};
        std::string input_buffer;
        file >> input_buffer;
        BOOST_CHECK_EQUAL(input_buffer, "bitcoin");
    }
    {
        // Join an absolute path and a relative path.
        fs::path p = fsbridge::AbsPathJoin(tmpfolder, fs::u8path("fs_tests_₿_🏃"));
        BOOST_CHECK(p.is_absolute());
        BOOST_CHECK_EQUAL(tmpfile1, p);
    }
    {
        // Join two absolute paths.
        fs::path p = fsbridge::AbsPathJoin(tmpfile1, tmpfile2);
        BOOST_CHECK(p.is_absolute());
        BOOST_CHECK_EQUAL(tmpfile2, p);
    }
    {
        // Ensure joining with empty paths does not add trailing path components.
        BOOST_CHECK_EQUAL(tmpfile1, fsbridge::AbsPathJoin(tmpfile1, ""));
        BOOST_CHECK_EQUAL(tmpfile1, fsbridge::AbsPathJoin(tmpfile1, {}));
    }
}

BOOST_AUTO_TEST_CASE(rename)
{
    const fs::path tmpfolder{m_args.GetDataDirBase()};

    const fs::path path1{tmpfolder / "a"};
    const fs::path path2{tmpfolder / "b"};

    const std::string path1_contents{"1111"};
    const std::string path2_contents{"2222"};

    {
        std::ofstream file{path1};
        file << path1_contents;
    }

    {
        std::ofstream file{path2};
        file << path2_contents;
    }

    // Rename path1 -> path2.
    BOOST_CHECK(RenameOver(path1, path2));

    BOOST_CHECK(!fs::exists(path1));

    {
        std::ifstream file{path2};
        std::string contents;
        file >> contents;
        BOOST_CHECK_EQUAL(contents, path1_contents);
    }
    fs::remove(path2);
}

BOOST_AUTO_TEST_CASE(allocate_file_range_preserves_existing_data)
{
    constexpr size_t EXISTING_SIZE{65536 + 16384};
    constexpr size_t EXTENSION_SIZE{32768};
    constexpr size_t ALLOCATED_SIZE{EXISTING_SIZE + EXTENSION_SIZE};
    const fs::path path{m_args.GetDataDirBase() / "allocate_file_range.dat"};

    std::vector<unsigned char> expected(EXISTING_SIZE);
    for (size_t i{0}; i < expected.size(); ++i) {
        expected[i] = static_cast<unsigned char>((i * 37 + 11) & 0xff);
    }
    {
        std::ofstream out{path, std::ios::binary};
        BOOST_REQUIRE(out.is_open());
        out.write(reinterpret_cast<const char*>(expected.data()), expected.size());
        BOOST_REQUIRE(out.good());
    }

    FILE* file{fsbridge::fopen(path, "rb+")};
    BOOST_REQUIRE(file != nullptr);
    AllocateFileRange(file, 0, ALLOCATED_SIZE);
    BOOST_REQUIRE_EQUAL(std::fclose(file), 0);

    BOOST_REQUIRE_EQUAL(fs::file_size(path), ALLOCATED_SIZE);
    std::vector<unsigned char> actual(ALLOCATED_SIZE);
    {
        std::ifstream in{path, std::ios::binary};
        BOOST_REQUIRE(in.is_open());
        in.read(reinterpret_cast<char*>(actual.data()), actual.size());
        BOOST_REQUIRE_EQUAL(static_cast<size_t>(in.gcount()), actual.size());
    }
    BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin(), actual.begin() + EXISTING_SIZE, expected.begin(), expected.end());
    const std::vector<unsigned char> zero_extension(EXTENSION_SIZE);
    BOOST_CHECK_EQUAL_COLLECTIONS(actual.begin() + EXISTING_SIZE, actual.end(), zero_extension.begin(), zero_extension.end());

    fs::remove(path);
}

#ifndef __MINGW64__ // no symlinks on mingw
BOOST_AUTO_TEST_CASE(create_directories)
{
    // Test fs::create_directories workaround.
    const fs::path tmpfolder{m_args.GetDataDirBase()};

    const fs::path dir{tmpfolder / "a"};
    fs::create_directory(dir);
    BOOST_CHECK(fs::exists(dir));
    BOOST_CHECK(fs::is_directory(dir));
    BOOST_CHECK(!fs::create_directories(dir));

    const fs::path symlink{tmpfolder / "b"};
    fs::create_directory_symlink(dir, symlink);
    BOOST_CHECK(fs::exists(symlink));
    BOOST_CHECK(fs::is_symlink(symlink));
    BOOST_CHECK(fs::is_directory(symlink));
    BOOST_CHECK(!fs::create_directories(symlink));

    fs::remove(symlink);
    fs::remove(dir);
}
#endif // __MINGW64__

#ifndef WIN32
BOOST_AUTO_TEST_CASE(trusted_executable_path)
{
    const fs::path root{fs::canonical(m_args.GetDataDirBase())};
    const fs::path dir{root / "handler"};
    const fs::perms rwxr_xr_x{fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                              fs::perms::others_read | fs::perms::others_exec};
    fs::create_directories(dir);
    fs::permissions(dir, rwxr_xr_x);
    const fs::path script{dir / "install-os-handler.sh"};
    std::ofstream{script} << "#!/bin/sh\n";
    fs::permissions(script, rwxr_xr_x);
    if (!TrustedExecutablePath(script)) {
        // A test directory below a foreign or world-writable, non-sticky directory.
        BOOST_TEST_MESSAGE("skipped: the test directory itself is not trusted");
        return;
    }

    BOOST_CHECK(TrustedExecutablePath(script) == script);
    // Group write is allowed: most distributions give each user a private group.
    fs::permissions(script, fs::perms::group_write, fs::perm_options::add);
    BOOST_CHECK(TrustedExecutablePath(script) == script);

    // A symlink is resolved, and the target is what gets checked and returned.
    const fs::path link{root / "link.sh"};
    fs::create_symlink(script, link);
    BOOST_CHECK(TrustedExecutablePath(link) == script);

    BOOST_CHECK(!TrustedExecutablePath(dir / "missing.sh"));
    BOOST_CHECK(!TrustedExecutablePath(dir));

    // A second hard link could give a root-owned program the expected name.
    const fs::path hard{dir / "hard.sh"};
    fs::create_hard_link(script, hard);
    BOOST_CHECK(!TrustedExecutablePath(script));
    BOOST_CHECK(!TrustedExecutablePath(hard));
    fs::remove(hard);
    BOOST_CHECK(TrustedExecutablePath(script) == script);

    // A file other users may write is refused, also through the symlink.
    fs::permissions(script, fs::perms::others_write, fs::perm_options::add);
    BOOST_CHECK(!TrustedExecutablePath(script));
    BOOST_CHECK(!TrustedExecutablePath(link));
    fs::permissions(script, fs::perms::others_write, fs::perm_options::remove);

    // A directory other users may write lets them replace the file, unless it is sticky.
    fs::permissions(dir, fs::perms::others_write, fs::perm_options::add);
    BOOST_CHECK(!TrustedExecutablePath(script));
    fs::permissions(dir, fs::perms::sticky_bit, fs::perm_options::add);
    BOOST_CHECK(TrustedExecutablePath(script) == script);
    fs::permissions(dir, fs::perms::others_write | fs::perms::sticky_bit, fs::perm_options::remove);

    // The same holds for every directory further up.
    fs::permissions(root, fs::perms::others_write, fs::perm_options::add);
    BOOST_CHECK(!TrustedExecutablePath(script));
    fs::permissions(root, fs::perms::others_write, fs::perm_options::remove);
    BOOST_CHECK(TrustedExecutablePath(script) == script);

    // Seen as another user, our file is refused, while a root-owned one is accepted.
    if (geteuid() != 0) {
        const uint32_t other{static_cast<uint32_t>(geteuid()) + 1};
        BOOST_CHECK(!TrustedExecutablePath(script, other));
        BOOST_CHECK(!TrustedExecutablePath(link, other));
        const fs::path sh{"/bin/sh"};
        if (fs::exists(sh)) {
            BOOST_CHECK(TrustedExecutablePath(sh, other).has_value());
            // A link another user made must not lend its name to a root-owned program.
            const fs::path link_to_sh{root / "sh-link"};
            fs::create_symlink(sh, link_to_sh);
            BOOST_CHECK(TrustedExecutablePath(link_to_sh).has_value());
            BOOST_CHECK(!TrustedExecutablePath(link_to_sh, other));
            // The same for a link to a directory in the middle of the path.
            const fs::path mid{root / "mid"};
            fs::create_directory_symlink(sh.parent_path(), mid);
            BOOST_CHECK(TrustedExecutablePath(mid / "sh").has_value());
            BOOST_CHECK(!TrustedExecutablePath(mid / "sh", other));
        }
    }
}
#endif // WIN32

BOOST_AUTO_TEST_SUITE_END()
