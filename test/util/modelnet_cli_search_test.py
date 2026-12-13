#!/usr/bin/env python3
"""Exercise btx-model search with a local fixture for the helper's RPC contract."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


CLI = Path(os.environ.get(
    "BTX_MODEL_SCRIPT",
    Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model",
))


class ModelSearchFitsTest(unittest.TestCase):
    def search(self, *args, remaining=60, apply_size_filter=True):
        cli = runpy.run_path(str(CLI))
        calls = []
        catalog = [
            {"model_id": "large", "size_bytes": 100, "format": "gguf"},
            {"model_id": "small", "size_bytes": 50, "format": "gguf"},
            {"model_id": "other-format", "size_bytes": 40, "format": "safetensors"},
            {"model_id": "tiny", "size_bytes": 20, "format": "gguf"},
        ]

        def helper(_socket, method, params, **kwargs):
            calls.append((method, params))
            if method == "checkmodelsetup":
                return {"remaining_bytes": remaining, "quota": 110}, None
            self.assertEqual(method, "searchmodels")
            query, = params
            filters = query.get("filters", query.get("filter", {}))
            selected_format = filters.get("format", query.get("format") if "filters" not in query else None)
            largest = filters.get("max_size_bytes", -1) if apply_size_filter else -1
            matching = [
                card for card in catalog
                if (not selected_format or card["format"] == selected_format)
                and (largest < 0 or card["size_bytes"] <= largest)
            ]
            # The release's SearchIndex applies size filters before offset and limit.
            matching.sort(key=lambda card: -card["size_bytes"])
            offset = query.get("offset", 0)
            page = matching[offset:offset + query.get("limit", 50)]
            return {"results": page, "results_returned": len(page)}, None

        stdout = io.StringIO()
        with patch.dict(cli["main"].__globals__, {"_try_rpc": helper}), contextlib.redirect_stdout(stdout):
            cli["main"](["--json", "--socket", "./e2e-scratch/modeld.sock", "search", *args])
        result = json.loads(stdout.getvalue())
        return result, calls

    def test_fit_is_applied_to_the_limited_local_page(self):
        result, calls = self.search("--fits", "--sort", "size_desc", "--limit", "1", "--format", "gguf")
        self.assertEqual([row["model_id"] for row in result["results"]], ["small"])
        self.assertEqual(calls[1][1][0]["filters"], {"format": "gguf", "max_size_bytes": 60})
        self.assertTrue(result["results"][0]["fits_storage"])
        self.assertEqual(result["results_returned"], 1)

    def test_stricter_maximum_and_other_filters_still_apply(self):
        result, calls = self.search("--fits", "--limit", "1", "--format", "gguf", "--max-size-bytes", "45")
        self.assertEqual([row["model_id"] for row in result["results"]], ["tiny"])
        query, = next(params for method, params in calls if method == "searchmodels")
        self.assertEqual(query["filters"], {"format": "gguf", "max_size_bytes": 45})

    def test_explicit_json_query_retains_legacy_filters_and_format(self):
        query = {"format": "gguf", "filter": {"max_size_bytes": 45}, "limit": 1}
        result, calls = self.search("--fits", json.dumps(query))
        self.assertEqual([row["model_id"] for row in result["results"]], ["tiny"])
        actual, = next(params for method, params in calls if method == "searchmodels")
        self.assertEqual(actual, {"scope": "LOCAL", **query})

    def test_flags_preserve_saved_legacy_size_limit(self):
        saved = json.dumps({"filter": {"max_size_bytes": 45}, "limit": 1})
        result, calls = self.search("--fits", "--format", "gguf", "--sort", "size_desc", saved)
        self.assertEqual([row["model_id"] for row in result["results"]], ["tiny"])
        self.assertEqual(calls[1][1][0]["filter"], {"format": "gguf", "max_size_bytes": 45})

    def test_size_flag_preserves_saved_top_level_format(self):
        saved = json.dumps({"format": "gguf", "limit": 1})
        result, calls = self.search("--max-size-bytes", "45", "--sort", "size_desc", saved)
        self.assertEqual([row["model_id"] for row in result["results"]], ["tiny"])
        self.assertNotIn("filters", calls[0][1][0])

    def test_flags_preserve_canonical_filter_precedence(self):
        saved = json.dumps({
            "format": "safetensors",
            "filter": {"max_size_bytes": 20},
            "filters": {"format": "gguf", "max_size_bytes": 45},
            "limit": 1,
        })
        result, calls = self.search("--fits", "--max-size-bytes", "50", "--sort", "size_desc", saved)
        self.assertEqual([row["model_id"] for row in result["results"]], ["small"])
        self.assertEqual(calls[1][1][0]["filters"], {"format": "gguf", "max_size_bytes": 50})

    def test_plain_local_and_remote_fits_keep_the_original_search(self):
        result, calls = self.search("--limit", "1")
        self.assertEqual([row["model_id"] for row in result["results"]], ["large"])
        self.assertEqual(calls, [("searchmodels", [{"scope": "LOCAL", "limit": 1}])])
        result, calls = self.search("--scope", "NETWORK", "--fits", "--limit", "1")
        self.assertEqual(result["results"], [])
        self.assertEqual(calls, [
            ("searchmodels", [{"scope": "NETWORK", "limit": 1}]),
            ("checkmodelsetup", []),
        ])

    def test_no_budget_and_helper_that_ignores_cap_stay_conservative(self):
        for remaining in (0, None):
            with self.subTest(remaining=remaining):
                result, calls = self.search("--fits", "--limit", "1", remaining=remaining)
                self.assertEqual(result["results"], [])
                query, = next(params for method, params in calls if method == "searchmodels")
                self.assertNotIn("filters", query)
        result, _ = self.search("--fits", "--limit", "1", apply_size_filter=False)
        self.assertEqual(result["results"], [])
        self.assertEqual(result["fits"]["dropped_too_large"], 1)


if __name__ == "__main__":
    unittest.main()
