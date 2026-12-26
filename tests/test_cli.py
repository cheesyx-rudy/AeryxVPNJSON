import json
import sys
import unittest
from unittest.mock import patch

from aeryx_json_parser import __main__ as cli


class CliExitCodeTests(unittest.TestCase):
    def _run(self, counts, publish_status="published"):
        report = {
            "counts": counts,
            "publish": {"status": publish_status},
        }
        with patch.object(sys, "argv", ["aeryx-json-parser"]), patch.object(
            cli, "run_pipeline", return_value=report
        ):
            return cli.main()

    def test_nonzero_parsed_nodes_succeeds_without_legacy_unique_nodes(self):
        self.assertEqual(self._run({"parsed_nodes": 25006, "candidate_nodes": 7602}), 0)

    def test_empty_parse_returns_failure(self):
        self.assertEqual(self._run({"parsed_nodes": 0, "candidate_nodes": 0}), 1)

    def test_safety_stop_has_distinct_exit_code(self):
        self.assertEqual(
            self._run(
                {"parsed_nodes": 25006, "candidate_nodes": 0},
                publish_status="safety_stop_candidate_only",
            ),
            3,
        )


if __name__ == "__main__":
    unittest.main()
