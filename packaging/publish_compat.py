"""Use the same signed-set and dual source gates as launcher releases."""
from publish_release import cli

if __name__ == "__main__":
    raise SystemExit(cli(compat=True))
