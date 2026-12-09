import unittest
from datetime import date

from ecology.assessment import assess, placement
from ecology.demo import DEMO_SETTINGS, demo_items, snapshots
from ecology.domain import DEFAULT_RULES


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.today = date(2026, 12, 9)
        self.items = demo_items(self.today, "owner")

    def test_fixed_inventory_and_comparison(self):
        result = assess(self.items, self.today, DEMO_SETTINGS, DEFAULT_RULES)
        self.assertEqual(result["count"], 25)
        self.assertEqual(result["logical"], 29281746944)
        self.assertEqual(result["duplicate"]["count"], 4)
        self.assertEqual(result["quality"]["any"]["count"], 3)
        methods = result["methods"]
        self.assertEqual(methods["replica"]["physical"], 3 * result["logical"])
        self.assertEqual(methods["ec"]["physical"], 3 * result["logical"] // 2)
        self.assertGreater(methods["ec"]["index"], methods["tier"]["index"])
        self.assertGreater(methods["tier"]["index"], methods["replica"]["index"])
        self.assertGreater(methods["tier"]["archive_saving"], 0)
        for row in methods.values():
            self.assertEqual(row["max_lost"], 0)
            self.assertEqual(row["physical"], sum(row["nodes"]))
            self.assertAlmostEqual(row["toxicity"] + row["index"], 100)
        self.assertGreater(methods["ec"]["max_rebuild_read"], methods["replica"]["max_rebuild_read"])

    def test_overlap_and_unknown_access(self):
        result = assess(self.items, self.today, DEMO_SETTINGS, DEFAULT_RULES)
        unknown = next(x for x in self.items if x["name"] == "events_unknown.log")
        self.assertIn("Неполные поля", result["flags"][unknown["id"]])
        self.assertNotIn("Без обращений", result["flags"][unknown["id"]])
        summed = sum(result[key]["bytes"] for key in ("duplicate", "copies", "dark", "expired"))
        self.assertLess(result["waste"]["bytes"], summed)
        self.assertFalse(set(result["delete_ids"]) & set(result["archive_ids"]))

    def test_small_object_padding(self):
        item = {"id": "tiny", "size": 5}
        chunks, required = placement(item, "ec", False)
        self.assertEqual((len(chunks), required, sum(chunks.values())), (6, 4, 12))
        chunks, required = placement(item, "replica", False)
        self.assertEqual((len(chunks), required, sum(chunks.values())), (3, 1, 15))

    def test_empty_inventory(self):
        result = assess([], self.today, DEMO_SETTINGS, DEFAULT_RULES)
        self.assertIsNone(result["methods"]["ec"]["index"])
        self.assertEqual(result["quality"]["any"]["share"], 0)
        self.assertIsNone(result["compression_factor"])

    def test_reproducible_series(self):
        reports = list(snapshots(self.items, self.today))
        self.assertEqual([row["count"] for row in reports], [11, 14, 25])
        self.assertEqual(reports[-1], assess(self.items, self.today, DEMO_SETTINGS, DEFAULT_RULES))
