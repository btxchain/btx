// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_MODELNET_JSON_NUMBER_H
#define BITCOIN_MODELNET_JSON_NUMBER_H

#include <univalue.h>
#include <util/strencodings.h>

#include <string>

namespace modelnet {

/** Read an optional whole number, given as a JSON number or as its decimal
 *  text. A missing or null field leaves out unchanged. Anything else ("500 GB",
 *  "1k", "", -1 for an unsigned field) fails: reading only the leading digits,
 *  or none, would turn a limit into another one or into no limit. */
template <typename T>
bool ReadWholeNumber(const UniValue& o, const std::string& key, T& out, std::string& err)
{
    if (!o.exists(key) || o[key].isNull()) return true;
    const UniValue& v = o[key];
    if (v.isNum() || v.isStr()) {
        if (const auto n = ToIntegral<T>(v.getValStr())) {
            out = *n;
            return true;
        }
    }
    err = key + " must be a whole number without a unit";
    return false;
}

} // namespace modelnet

#endif // BITCOIN_MODELNET_JSON_NUMBER_H
