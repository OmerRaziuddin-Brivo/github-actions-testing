from pathlib import Path
from django.urls import path


def f():
    try:
        return Path("x"), path
    except FileNotFoundError:
        return super().foo()
