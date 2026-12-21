# -*- coding: utf-8 -*-
import os

try:
    from pathlib import Path
except ImportError:
    Path = None


def home():
    return os.path.expanduser("~")
