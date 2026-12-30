#!/usr/bin/env python3
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test RPC help output."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

from collections import defaultdict
import os
import re


def parse_string(s):
    assert s[0] == '"'
    assert s[-1] == '"'
    return s[1:-1]


def process_mapping(fname):
    """Find and parse conversion table in implementation file `fname`."""
    cmds = []
    in_rpcs = False
    with open(fname, "r", encoding="utf8") as f:
        for line in f:
            line = line.rstrip()
            if not in_rpcs:
                if line == 'static const CRPCConvertParam vRPCConvertParams[] =':
                    in_rpcs = True
            else:
                if line.startswith('};'):
                    in_rpcs = False
                elif '{' in line and '"' in line:
                    m = re.search(
                        r'{ *("[^"]*"), *([0-9]+) *, *("[^"]*") *'
                        r'(?:, *(?:/\*also_string=\*/)?(true|false) *'
                        r'(?:, *(?:/\*json_object=\*/)?(?:true|false) *)?)?},', line)
                    assert m, 'No match to table expression: %s' % line
                    name = parse_string(m.group(1))
                    idx = int(m.group(2))
                    argname = parse_string(m.group(3))
                    also_string = m.group(4) == 'true'
                    cmds.append((name, idx, argname, also_string))
    assert not in_rpcs and cmds
    return cmds


class HelpRpcTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.supports_cli = False

    def run_test(self):
        checks = [self.test_client_conversion_table, self.test_argument_names,
                  self.test_categories, self.dump_help]
        if self.is_wallet_compiled():
            checks.append(self.wallet_help)

        failures = []
        for check in checks:
            try:
                check()
            except Exception as error:
                self.log.exception("RPC help check failed: %s", check.__name__)
                failures.append(f"{check.__name__}: {error}")
        if failures:
            raise AssertionError("RPC help checks failed:\n" + "\n".join(failures))

    def test_client_conversion_table(self):
        file_conversion_table = os.path.join(self.config["environment"]["SRCDIR"], 'src', 'rpc', 'client.cpp')
        mapping_client = process_mapping(file_conversion_table)
        # Ignore echojson in client table
        mapping_client = [m for m in mapping_client if m[0] != 'echojson']

        mapping_server = self.nodes[0].help("dump_all_command_conversions")
        # Filter all RPCs whether they need conversion
        mapping_server_conversion = set(tuple(m[:3]) for m in mapping_server if not m[3])

        # These string arguments also take an options object. Their also_string
        # row parses a JSON object and passes any other text through.
        string_or_object = {
            ("createconsolidationtx", 0, "change_address"),
            ("exportmodelrecovery", 0, "release_id"),
            ("getmodel", 1, "mode"),
            ("preparemodelfunding", 0, "release_id"),
        }
        server_string_args = set(tuple(m[:3]) for m in mapping_server if m[3])
        for m in mapping_client:
            if m[:3] in string_or_object:
                assert m[3] and m[:3] in server_string_args, "{} is no longer an also_string row on a string argument".format(m)
        mapping_client = [m[:3] for m in mapping_client if m[:3] not in string_or_object]

        # importmatmulattestations is an alias of submitmatmulattestations
        # (rpc/matmul_trusted.cpp). The conversion dump lists the command under
        # its own name only, so the alias rows must equal the command's rows.
        aliases = {"importmatmulattestations": "submitmatmulattestations"}
        for alias, target in aliases.items():
            alias_rows = sorted(m[1:] for m in mapping_client if m[0] == alias)
            target_rows = sorted(m[1:] for m in mapping_client if m[0] == target)
            assert alias_rows == target_rows, "alias {} rows {} differ from {} rows {}".format(alias, alias_rows, target, target_rows)
        mapping_client = [m for m in mapping_client if m[0] not in aliases]

        # Only check if all RPC methods have been compiled (i.e. wallet is enabled)
        if self.is_wallet_compiled() and sorted(mapping_client) != sorted(mapping_server_conversion):
            raise AssertionError("RPC client conversion table ({}) and RPC server named arguments mismatch!\n{}".format(
                file_conversion_table,
                set(mapping_client).symmetric_difference(mapping_server_conversion),
            ))

    def test_argument_names(self):
        mapping_server = self.nodes[0].help("dump_all_command_conversions")
        # Check for conversion difference by argument name.
        # It is preferable for API consistency that arguments with the same name
        # have the same conversion, so bin by argument name.
        all_methods_by_argname = defaultdict(list)
        converts_by_argname = defaultdict(list)
        for m in mapping_server:
            all_methods_by_argname[m[2]].append(m[0])
            converts_by_argname[m[2]].append(m[3])

        for argname, convert in converts_by_argname.items():
            if all(convert) != any(convert):
                # Only allow dummy and psbt to fail consistency check, and three
                # names that mean different things in different RPCs: profile
                # (a name, or bridge_buildproofprofile's label object), format
                # (bridge_decryptviewgrant's payload format string) and account
                # (getbalance's string, an index number elsewhere).
                assert argname in ['dummy', "psbt", "profile", "format", "account"], ('WARNING: conversion mismatch for argument named %s (%s)' % (argname, list(zip(all_methods_by_argname[argname], converts_by_argname[argname]))))

    def test_categories(self):
        node = self.nodes[0]

        # wrong argument count
        assert_raises_rpc_error(-1, 'help', node.help, 'foo', 'bar')

        # invalid argument
        assert_raises_rpc_error(-3, "JSON value of type number is not of expected type string", node.help, 0)

        # help of unknown command
        assert_equal(node.help('foo'), 'help: unknown command: foo')

        # command titles
        titles = [line[3:-3] for line in node.help().splitlines() if line.startswith('==')]

        components = ['Blockchain', 'Commercial', 'Computenet', 'Control', 'Mining', 'Network', 'Rawtransactions', 'Stats', 'Swapnet', 'Util']

        if self.config['components'].getboolean('ENABLE_MODELNET'):
            components.append('Modelnet')

        if self.is_wallet_compiled():
            components.extend(['Bridge', 'Shielded', 'Wallet'])

        if self.is_external_signer_compiled():
            components.append('Signer')

        if self.is_zmq_compiled():
            components.append('Zmq')

        assert_equal(titles, sorted(components))

    def dump_help(self):
        dump_dir = os.path.join(self.options.tmpdir, 'rpc_help_dump')
        os.mkdir(dump_dir)
        calls = [line.split(' ', 1)[0] for line in self.nodes[0].help().splitlines() if line and not line.startswith('==')]
        for call in calls:
            with open(os.path.join(dump_dir, call), 'w', encoding='utf-8') as f:
                # Make sure the node can generate the help at runtime without crashing
                f.write(self.nodes[0].help(call))

    def wallet_help(self):
        assert 'getnewaddress ( "label" "address_type" )' in self.nodes[0].help('getnewaddress')
        self.restart_node(0, extra_args=['-nowallet=1'])
        assert 'getnewaddress ( "label" "address_type" )' in self.nodes[0].help('getnewaddress')


if __name__ == '__main__':
    HelpRpcTest(__file__).main()
