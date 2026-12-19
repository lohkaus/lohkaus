"""``python -m syslog_exporter`` entry point (also the zipapp entry point)."""

import sys

from syslog_exporter.cli import main

if __name__ == "__main__":
    sys.exit(main())
