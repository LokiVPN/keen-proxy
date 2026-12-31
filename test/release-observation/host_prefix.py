"""Frozen bootstrap; the candidate backend is loaded only after the prefix."""
import importlib
import os
from pathlib import Path
import sys

from host_prefix_core import Prefix


if __name__=='__main__':
    prefix=Prefix(Path(sys.argv[1]))
    backend=importlib.import_module(os.environ.get('KEENPROXY_PREFIX_BACKEND','host_control'))
    prefix.backend_file=backend.__file__
    backend.serve(prefix.control,prefix=prefix)
