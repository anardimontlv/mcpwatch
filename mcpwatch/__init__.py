import pathlib, re


def _version():
    # A source checkout (the daily index runs from one) reads pyproject.toml; an installed package reads its metadata.
    try:
        return re.search(r'^version = "([^"]+)"', (pathlib.Path(__file__).parent.parent / "pyproject.toml").read_text(), re.M).group(1)
    except (OSError, AttributeError):
        pass
    try:
        from importlib.metadata import version
        return version("mcpwatch-io")
    except Exception:
        return "unknown"


__version__ = _version()
