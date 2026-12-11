"""Allow ``python -m kltip.cli``."""

import sys

from kltip.cli.app import main

sys.exit(main())
