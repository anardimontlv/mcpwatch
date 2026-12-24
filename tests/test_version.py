import re, unittest, pathlib
import mcpwatch


class VersionTest(unittest.TestCase):
    def test_matches_pyproject(self):
        want = re.search(r'^version = "([^"]+)"', (pathlib.Path(__file__).parent.parent / "pyproject.toml").read_text(), re.M).group(1)
        self.assertEqual(mcpwatch.__version__, want)


if __name__ == "__main__":
    unittest.main()
