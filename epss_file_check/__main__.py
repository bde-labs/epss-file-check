import sys

from .cli import main

sys.stdout.reconfigure(errors='backslashreplace')
sys.stderr.reconfigure(errors='backslashreplace')
sys.exit(main(sys.argv[1:]))
