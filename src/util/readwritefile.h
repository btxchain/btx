// Copyright (c) 2015-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_UTIL_READWRITEFILE_H
#define BITCOIN_UTIL_READWRITEFILE_H

#include <util/fs.h>

#include <cstdio>
#include <functional>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

/** Read full contents of a file and return them in a std::string.
 * Returns a pair <status, string>.
 * If an error occurred, status will be false, otherwise status will be true and the data will be returned in string.
 *
 * @param maxsize Puts a maximum size limit on the file that is read. If the file is larger than this, truncated data
 *         (with len > maxsize) will be returned.
 */
std::pair<bool,std::string> ReadBinaryFile(const fs::path &filename, size_t maxsize=std::numeric_limits<size_t>::max());

/** Write contents of std::string to a file.
 * @return true on success.
 */
bool WriteBinaryFile(const fs::path &filename, const std::string &data);

//! Sync and close the staged file before replacement, then attempt to sync the destination directory.
//! A nonempty staging directory must be on the same filesystem as the destination.
bool WriteBinaryFileAtomically(const fs::path& filename, std::string_view data);
//! replace, when given, takes the place of the final rename. It gets the synced staged file and either
//! moves it onto filename and returns true, or returns false, and the staged file is removed. If it
//! throws, the staged file is removed and the exception propagates.
bool WriteBinaryFileAtomically(const fs::path& filename, std::string_view data, const fs::path& staging_dir,
                               const std::function<bool(const fs::path& staged)>& replace = {});

//! Write to a staged binary file. The callback returns false on write failure and must not close it.
//! replace: as above.
bool WriteBinaryFileAtomically(const fs::path& filename, const std::function<bool(std::FILE*)>& write, const fs::path& staging_dir = {},
                               const std::function<bool(const fs::path& staged)>& replace = {});

#endif // BITCOIN_UTIL_READWRITEFILE_H
