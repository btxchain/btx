#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. MIT license.
"""Native wallet database migration, recovery identity and failure-state regression.

This isolated regtest executes the actual btx-wallet migrator and btxd readers.
PUBLIC_TEST exercises formats and native interoperability; it is not a FIPS claim.
"""
from contextlib import closing
from io import BytesIO
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import tempfile
from test_framework.messages import deser_string, ser_string
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletCryptoCoreProtection(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)
        parser.add_argument("--wallet-tool",default=os.environ.get("BTX_WALLET_TOOL"))

    def set_test_params(self):
        self.num_nodes=1;self.setup_clean_chain=True;self.wallet_names=[False]
        self.extra_args=[["-modelnet=0","-swapnet=0","-keypool=3","-autoshieldcoinbase=0"]]

    def skip_test_if_missing_module(self):self.skip_if_no_wallet()

    def run_test(self):
        if not self.options.wallet_tool:raise AssertionError("--wallet-tool must select the actual compiled btx-wallet")
        node=self.nodes[0]
        old="old protection password\nwith CR\r NUL\x00 and 日本語"
        new="new protection password\nwith CR\r NUL\x00 and 日本語"
        node.createwallet("source",descriptors=True)
        source=node.get_wallet_rpc("source")
        source.encryptwallet(old)
        source.walletpassphrase(old,60)
        address=source.getnewaddress()
        zaddr=source.z_getnewaddress()
        assert source.z_validateaddress(zaddr)["ismine"]
        previous=source.getaddressinfo(address)
        before_descriptors=source.listdescriptors()["descriptors"]
        message="BTX CryptoCore native recovery identity"
        signature=source.signmessage(address,message)
        assert node.verifymessage(address,signature,message)
        source.walletlock()
        # A block connected while the wallet is locked leaves its public shielded
        # tree and scan cursor in a plaintext tree-only state record.
        self.generate(node,1,sync_fun=self.no_op)
        assert_equal(source.getwalletinfo()["lastprocessedblock"]["height"],1)
        wallets=Path(node.datadir_path)/"regtest"/"wallets"
        source_file=wallets/"source"/"wallet.dat"
        self.stop_node(0)
        state_key=ser_string(b"shieldedstate")

        def shielded_state(path):
            with closing(sqlite3.connect(path)) as database:
                row=database.execute("SELECT value FROM main WHERE key=?",(state_key,)).fetchone()
            return None if row is None else bytes(row[0])

        tree_only=shielded_state(source_file)
        assert tree_only is not None
        original=source_file.read_bytes()
        with tempfile.TemporaryDirectory(prefix="btx-wallet-protection-",dir=Path.home()) as directory:
            root=Path(directory);root.chmod(0o700)
            manifest=root/"provider.json";manifest.write_text(json.dumps({"version":1,"mode":"PUBLIC_TEST"}));manifest.chmod(0o600)
            destination=root/"protected"

            def migrate(password,target,wallet="source"):
                old_read,old_write=os.pipe();new_read,new_write=os.pipe()
                for fd,text in [(old_write,password),(new_write,new)]:
                    raw=text.encode();os.write(fd,struct.pack(">I",len(raw))+raw);os.close(fd)
                try:
                    return subprocess.run([self.options.wallet_tool,"-regtest","-datadir="+str(node.datadir_path),
                        "-wallet="+wallet,"-walletcryptocoremanifest="+str(manifest),"-walletcryptocoretest=1",
                        "-walletpassphrasebinary=1","-walletpassphrasefd="+str(old_read),"-walletnewpassphrasefd="+str(new_read),
                        "-walletmigrationdestination="+str(target),"migrateprotection"],pass_fds=(old_read,new_read),
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=120)
                finally:os.close(old_read);os.close(new_read)

            rejected=migrate("wrong password",destination)
            assert rejected.returncode!=0 and not destination.exists()
            assert_equal(source_file.read_bytes(),original)
            result=migrate(old,destination)
            assert result.returncode==0,result.stderr
            assert (destination/"wallet.dat").exists()
            assert_equal(source_file.read_bytes(),original)
            protected=(destination/"wallet.dat").read_bytes()
            assert b"BTXAUTH2" in protected and protected!=original
            assert_equal(shielded_state(destination/"wallet.dat"),tree_only)
            duplicate=migrate(old,destination)
            assert duplicate.returncode!=0
            assert_equal((destination/"wallet.dat").read_bytes(),protected)
            # Plaintext shielded state that is not exactly tree-only still blocks migration.
            (wallets/"altered").mkdir()
            altered_file=wallets/"altered"/"wallet.dat";altered_file.write_bytes(original)
            record=deser_string(BytesIO(tree_only));assert_equal(ser_string(record),tree_only)
            with closing(sqlite3.connect(altered_file)) as database,database:
                database.execute("UPDATE main SET value=? WHERE key=?",(ser_string(record+b"\x00"),state_key))
            altered=migrate(old,root/"altered",wallet="altered")
            assert altered.returncode!=0 and not (root/"altered").exists()
            assert "plaintext key material in encrypted wallet requires native recovery" in altered.stderr,altered.stderr

            base=self.extra_args[0]
            self.start_node(0,extra_args=base+["-wallet="+str(destination),"-walletcryptocoremanifest="+str(manifest),"-walletcryptocoretest=1"])
            protected_wallet=node.get_wallet_rpc(str(destination))
            assert_equal(protected_wallet.getwalletinfo()["unlocked_until"],0)
            assert_raises_rpc_error(-14,"passphrase",protected_wallet.walletpassphrase,old,60)
            # An invalid new password must not leave the previously locked wallet unlocked.
            assert_raises_rpc_error(-14,"passphrase",protected_wallet.walletpassphrasechange,new,"short")
            assert_equal(protected_wallet.getwalletinfo()["unlocked_until"],0)
            protected_wallet.walletpassphrase(new,60)
            assert_equal(protected_wallet.z_validateaddress(zaddr)["ismine"],True)
            after=protected_wallet.getaddressinfo(address)
            assert_equal(after["ismine"],previous["ismine"])
            assert_equal(after["scriptPubKey"],previous["scriptPubKey"])
            after_descriptors=protected_wallet.listdescriptors()["descriptors"]
            assert_equal({x["desc"] for x in after_descriptors},{x["desc"] for x in before_descriptors})
            updated=protected_wallet.signmessage(address,message)
            assert node.verifymessage(address,updated,message)
            protected_wallet.walletlock()
            rotated="rotated protected wallet password"
            protected_wallet.walletpassphrasechange(new,rotated)
            assert_equal(protected_wallet.getwalletinfo()["unlocked_until"],0)
            assert_raises_rpc_error(-14,"passphrase",protected_wallet.walletpassphrase,new,60)
            protected_wallet.walletpassphrase(rotated,60)
            assert node.verifymessage(address,protected_wallet.signmessage(address,message),message)
            protected_wallet.walletlock()
            self.stop_node(0)
            # A protected wallet never falls back to CBC when its format header is altered.
            with sqlite3.connect(destination/"wallet.dat") as database:
                rows=database.execute("SELECT key,value FROM main").fetchall()
                seed=[(key,value) for key,value in rows if key[1:1+key[0]]==b"pqmasterseedcrypt"]
                assert len(seed)==1
                key,data=seed[0];data=bytearray(data);position=data.index(b"BTXAUTH2");data[position]^=1
                database.execute("UPDATE main SET value=? WHERE key=?",(bytes(data),key))
            self.start_node(0,extra_args=base+["-wallet="+str(destination),"-walletcryptocoremanifest="+str(manifest),"-walletcryptocoretest=1"])
            corrupted=node.get_wallet_rpc(str(destination))
            assert_raises_rpc_error(-1,"unreadable or corrupted",corrupted.walletpassphrase,rotated,60)
            assert_equal(corrupted.getwalletinfo()["unlocked_until"],0)
            assert_raises_rpc_error(-13,"walletpassphrase",corrupted.signmessage,address,message)
            self.stop_node(0)
            # Keep the framework teardown operating on the unmodified original.
            self.start_node(0,extra_args=base+["-wallet=source"])
            source=node.get_wallet_rpc("source");source.walletpassphrase(old,60)
            assert node.verifymessage(address,source.signmessage(address,message),message)
            source.walletlock()


if __name__=="__main__":WalletCryptoCoreProtection(__file__).main()
