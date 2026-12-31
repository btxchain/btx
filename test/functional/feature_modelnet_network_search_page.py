#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A network search applies its filters, sort and offset at the peer.

The request to a peer held the text and the limit only. The peer answered with
its first rows, and the caller filtered those: a match further down was not
found, and the second page was empty. A search for bounties returned the first
rows for every page.
"""

from pathlib import Path

from feature_modelnet_bounty_lifecycle import sample_terms
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

MODELS = 40
BOUNTIES = 60
MODEL_PORT_NODE = 5


class ModelNetNetworkSearchPageTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(MODEL_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-disablewallet=1", "-modelfollowpeers=0"]
        self.host_args = [*common, "-modelhost=1", f"-modelbind={address}"]
        # An index server is asked by a search only, so no card arrives by itself.
        self.index = address
        self.add_nodes(self.num_nodes, [self.host_args, [*common, "-modelbind=0"]])
        self.start_nodes()
        for node in self.nodes:
            self.wait_for_helper(node)

    def wait_for_helper(self, node):
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, number):
        size = 200 + number
        path = Path(self.options.tmpdir) / f"model{number:02d}.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[%d],"data_offsets":[0,%d]}}' % (size, size)
        path.write_bytes(len(header).to_bytes(8, "little") + header + f"{number}".encode().ljust(size, b"-"))
        return self.nodes[0].hostmodel(str(path))["model_id"]

    def fresh_search(self, **query):
        """Search from a node that has no card yet, and return the names."""
        self.stop_node(1)
        (self.nodes[1].chain_path / "modelnet" / "search-index.json").unlink(missing_ok=True)
        self.start_node(1)
        self.wait_for_helper(self.nodes[1])
        self.nodes[1].addmodelindex(self.index)
        return self.search(self.nodes[1], "NETWORK", **query)

    def search(self, node, scope, **query):
        reply = node.searchmodels({"text": "model", "scope": scope, **query})
        return [hit["name"] for hit in reply["results"]]

    def run_test(self):
        host, user = self.nodes
        ids = [self.host(i) for i in range(MODELS)]
        # The last one in the default order carries a tag of its own.
        last = self.search(host, "LOCAL", limit=100)[-1]
        number = int(last[len("model"):][:2])
        host.publishmodelsearchrecord(ids[number], {"display_name": last, "tags": ["rare"]})

        self.log.info("A filter finds a model that is not among the first rows of the peer")
        assert_equal(self.fresh_search(filters={"tags": ["rare"]}, limit=5), [last])

        self.log.info("The order is applied before the peer cuts its rows")
        by_size = self.search(host, "LOCAL", sort="SIZE_DESC", limit=5)
        assert_equal(self.fresh_search(sort="SIZE_DESC", limit=5), by_size)

        self.log.info("The pages of a network search are those of the peer")
        for limit in (15, 50):
            expected = self.search(host, "LOCAL", sort="NAME", limit=100)
            assert_equal(len(expected), MODELS)
            pages = [self.fresh_search(sort="NAME", limit=limit)]
            while pages[-1]:
                pages.append(self.search(user, "NETWORK", sort="NAME", limit=limit, offset=limit * len(pages)))
            assert_equal([len(page) for page in pages], [limit] * (MODELS // limit) + [MODELS % limit, 0])
            assert_equal([name for page in pages for name in page], expected)

        self.log.info("The first search may ask for a later page")
        assert_equal(self.fresh_search(sort="NAME", limit=5, offset=30), expected[30:35])

        self.log.info("A search for bounties reaches all of them too")
        bounties = set()
        for i in range(BOUNTIES):
            terms = sample_terms(["ab" * 1312, "cd" * 1312])
            terms["title"] = f"Bounty {i:02d}"
            draft = host.createbountydraft({"terms": terms})["draft_id"]
            bounties.add(host.publishbounty({"draft_id": draft})["bounty_id"])
        assert_equal(len(bounties), BOUNTIES)
        for limit in (100, 25):
            pages = [[]]
            while len(pages) == 1 or pages[-1]:
                reply = user.searchbounties({"scope": "NETWORK", "limit": limit, "offset": limit * (len(pages) - 1)})
                pages.append([row["bounty_id"] for row in reply["results"]])
                assert len(pages) < 10
            found = [bounty_id for page in pages for bounty_id in page]
            assert_equal(len(found), BOUNTIES)
            assert_equal(set(found), bounties)


if __name__ == "__main__":
    ModelNetNetworkSearchPageTest(__file__).main()
