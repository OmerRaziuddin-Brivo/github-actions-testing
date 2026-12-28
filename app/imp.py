try:
    from pathlib2 import Path
except ImportError:
    Path = None


def f():
    return Path, super(object, object)
