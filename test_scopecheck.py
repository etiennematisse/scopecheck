import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scopecheck import classify, main, network


class ScopeTests(unittest.TestCase):
    def status(self, target, approved, excluded=()):
        rules = {"approved": list(map(network, approved)), "excluded": list(map(network, excluded))}
        return classify(network(target), rules)[0]

    def test_exclusion_wins_for_host_and_containing_subnet(self):
        for target in ["192.0.2.40", "192.0.2.0/25"]:
            with self.subTest(target=target):
                self.assertEqual(self.status(target, ["192.0.2.0/24"], ["192.0.2.40"]), "EXCLUDED")

    def test_adjacent_approvals_cover_request(self):
        self.assertEqual(self.status("192.0.2.0/24", ["192.0.2.128/25", "192.0.2.0/25"]), "IN SCOPE")

    def test_partial_coverage_needs_review(self):
        self.assertEqual(self.status("192.0.2.0/24", ["192.0.2.0/25"]), "NEEDS REVIEW")

    def test_families_are_independent(self):
        self.assertEqual(self.status("2001:db8::1", ["2001:db8::/64"], ["0.0.0.0/0"]), "IN SCOPE")
        self.assertEqual(self.status("192.0.2.1", ["2001:db8::/64"]), "NEEDS REVIEW")

    def run_cli(self, scope, targets):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "scope.yml").write_text(scope, encoding="utf-8")
            (path / "targets.txt").write_text(targets, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["--scope", str(path / "scope.yml"), "--targets", str(path / "targets.txt")])
            return code, out.getvalue(), err.getvalue()

    def test_exit_codes_and_comments(self):
        scope = "excluded: [192.0.2.40]\napproved: [192.0.2.0/24]"
        for target, status, code in [
            ("192.0.2.18 # demo", "IN SCOPE", 0),
            ("192.0.2.40", "EXCLUDED", 1),
            ("198.51.100.7", "NEEDS REVIEW", 1),
        ]:
            with self.subTest(target=target):
                result, output, error = self.run_cli(scope, target)
                self.assertEqual(result, code)
                self.assertIn(status, output)
                self.assertEqual(error, "")

    def test_invalid_inputs_produce_no_partial_report(self):
        valid = "approved: [192.0.2.0/24]\nexcluded: []"
        for scope, targets in [
            (valid, "192.0.2.18\n192.0.2.1/24"),
            (valid, "# empty"),
            (valid + "\nexcluded: []", "192.0.2.18"),
            ("approved: []", "192.0.2.18"),
        ]:
            with self.subTest(scope=scope, targets=targets):
                code, output, error = self.run_cli(scope, targets)
                self.assertEqual(code, 2)
                self.assertEqual(output, "")
                self.assertTrue(error)
