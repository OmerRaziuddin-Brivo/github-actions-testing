try:
    from pathlib import Path
except ImportError:
    Path = None


def name(x):
    return "hello {}".format(x)
