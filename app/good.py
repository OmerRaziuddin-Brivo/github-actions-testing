# -*- coding: utf-8 -*-
import os

try:
    from pathlib import Path
except ImportError:
    Path = None


def home():
    return os.path.expanduser("~")


def double(x):
    return "{}".format(x * 2)


def late():
    return f"oops"
