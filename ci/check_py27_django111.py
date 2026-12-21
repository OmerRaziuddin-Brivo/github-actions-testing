#!/usr/bin/env python
"""Python 2.7 / Django 1.11 compatibility check for videobank. Runs UNDER Python 2.7 with Django 1.11 installed.

Principle: ask the real thing. The real Python 2.7 compiles each file (syntax). The real 2.7 stdlib, the real builtin
types and the real Django 1.11 are imported to see whether a name exists. Only what can be proven is reported; names
that cannot be resolved (third-party packages, repo code, values held in variables) are skipped, never guessed.

    check_py27_django111.py [--root DIR] [--baseline FILE]           judge every .py file under DIR (default: .)
    check_py27_django111.py [--root DIR] FILE [FILE ...]              judge only these files
    check_py27_django111.py --write-baseline FILE                     write today's findings as a baseline
    check_py27_django111.py --github --diff PR.diff --review-json OUT.json --head-sha SHA
                                                                      pull request mode: also write ::error line
                                                                      annotations and a "Request changes" review

The baseline lists what is already known and accepted: "path/" (folder), "path.py" (whole file) or
"path.py | rule | message" (one finding, any line, so edits above it do not break it). Only findings that are not in
the baseline are reported, so the check judges the whole repository but only fails on something new.

Exit codes: 0 clean, 1 new findings, 2 the check itself could not run (wrong Django, unreadable baseline, a crash).
"""
from __future__ import print_function

# HOW THIS FILE IS ORGANISED (read top to bottom):
#   1. Tables          the few facts Python 2.7 cannot tell us about itself (which Py3 modules/builtins/kwargs are new).
#   2. CannotRun       the "I could not do my job" error, which becomes exit code 2.
#   3. Env             asks the REAL Python 2.7 / Django 1.11 whether a module or dotted name exists.
#   4. Checker         walks one file's syntax tree and reports names/imports/calls that 2.7 or Django 1.11 lack.
#   5. check_source    judges ONE file: syntax first (real 2.7 compiler), then the Checker.
#   6. check_requirements / read_baseline / python_files    small helpers for the Django pin, baseline, file list.
#   7. run / main      glue: judge every file, subtract the baseline, print, choose the exit code.
#
# THE ONE IDEA: never guess. A finding is reported only when the real 2.7 interpreter or the real Django 1.11 can
# prove it. Anything we cannot resolve (third-party code, repo code, values in variables) is silently skipped.
# That is why a "clean" run is trustworthy and why false alarms are rare.

import argparse
import ast
import collections
import imp
import importlib
import json
import os
import re
import sys
import sysconfig
import traceback
import types
import warnings

# --- TABLES -----------------------------------------------------------------------------------------------------------
# Python 2.7 can tell us whether "os.getcwdu" exists, but it cannot tell us whether a missing module "pathlib" is a typo,
# a pip package we forgot, or a Python 3 module. So these tables list what we KNOW is Python 3 only.
# Python 3 stdlib modules that do not exist in 2.7 (a missing third-party package looks the same, so we need the list).
PY3_ONLY_MODULES = frozenset("""
asyncio builtins concurrent configparser contextvars copyreg dataclasses enum graphlib html http ipaddress lzma pathlib
queue reprlib secrets selectors socketserver statistics tkinter tomllib typing xmlrpc zipapp zoneinfo
""".split())
# A requirements.txt package that makes a Python 3 module importable on 2.7 (all of these are pinned in videobank).
# Example: "import queue" fails on a bare 2.7 but works in production because "future" is installed. Env.__init__ reads
# requirements.txt and, for each listed package here, stops treating its modules as Python 3 only.
BACKPORTS = {'futures': 'concurrent', 'enum34': 'enum', 'typing': 'typing', 'ipaddress': 'ipaddress',
             'configparser': 'configparser',
             'future': 'builtins configparser copyreg html http queue reprlib socketserver tkinter xmlrpc'}
# Builtin names that exist only in Python 3 (e.g. FileNotFoundError, breakpoint()). Using one is a NameError on 2.7.
PY3_ONLY_BUILTINS = frozenset("""
BlockingIOError BrokenPipeError ChildProcessError ConnectionAbortedError ConnectionError ConnectionRefusedError
ConnectionResetError FileExistsError FileNotFoundError InterruptedError IsADirectoryError ModuleNotFoundError
NotADirectoryError PermissionError ProcessLookupError RecursionError ResourceWarning StopAsyncIteration TimeoutError
aiter anext ascii breakpoint
""".split())
# Keyword arguments that 2.7 functions reject (a TypeError at runtime), e.g. subprocess.run(..., capture_output=True),
# os.makedirs(path, exist_ok=True), open(path, encoding="utf-8"). Kept short on purpose: the frequent ones only.
_SUB = ('timeout', 'text', 'encoding', 'errors', 'pass_fds', 'start_new_session', 'capture_output')
PY3_ONLY_KWARGS = {'os.makedirs': ('exist_ok',), 'threading.Thread': ('daemon',), 'subprocess.call': _SUB,
                   'subprocess.check_call': _SUB, 'subprocess.check_output': _SUB + ('input',),
                   'subprocess.Popen': _SUB, 'open': ('encoding', 'errors', 'newline', 'closefd', 'opener')}
# Builtin types whose methods are checked when used by name (int.from_bytes, str.maketrans, dict.fromkeys ...).
BUILTIN_TYPES = frozenset('bytes dict float frozenset int list object set str tuple type unicode'.split())
# Exist on the production image (Fedora build of 2.7.18) although upstream 2.7 lacks them. The check runs on upstream
# python:2.7.18-slim, so without this list it would flag code that really works in production.
KNOWN_AVAILABLE = frozenset(['sys.setdefaultencoding', 'crypt.mksalt', 'crypt.methods', 'crypt.METHOD_CRYPT',
                             'crypt.METHOD_MD5', 'crypt.METHOD_SHA256', 'crypt.METHOD_SHA512'])
# Modules we refuse to import while resolving names, because importing them has side effects (opens a browser, prints).
NEVER_IMPORT = frozenset(['antigravity', 'this', 'idlelib', 'turtle', 'turtledemo', 'Tkinter'])
# Compatibility code is never judged: try/except on these errors, and if-tests that mention these words.
# Example that is skipped on purpose:  try: import queue  except ImportError: import Queue as queue
#                                       if sys.version_info[0] >= 3: ...
GUARD_ERRORS = frozenset(['ImportError', 'ModuleNotFoundError', 'AttributeError', 'NameError'])
GUARD_WORDS = re.compile(r'version_info|VERSION|PY3|PY2|hasattr|getattr')
# Django needs a configured settings object to import its submodules. We configure a tiny fake one with these apps so
# videobank's own settings (database, secrets) are never loaded.
DJANGO_APPS = ['django.contrib.admin', 'django.contrib.auth', 'django.contrib.contenttypes', 'django.contrib.sessions',
               'django.contrib.messages', 'django.contrib.staticfiles', 'django.contrib.sites']
# Folders never scanned (plus anything starting with "."). Everything else under --root is judged.
SKIP_DIRS = frozenset(['node_modules', 'venv', 'env', '__pycache__'])
# PEP 263: the "# -*- coding: utf-8 -*-" line Python 2 requires in any file that has non-ASCII characters.
CODING = re.compile(br'^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+')
# One requirements.txt line about Django: captures the operator (==, >=, ...) and the version. The "(?![\w.-])" stops it
# from also matching "djangorestframework", "django-filter" and so on.
DJANGO_PIN = re.compile(r'^\s*django(?![\w.-])\s*(\[[^\]]*\])?\s*(?P<op>==|>=|~=|<=|<|>|!=)?\s*(?P<version>[^\s;#,]*)', re.I)


class CannotRun(Exception):
    """The environment is wrong: exit 2, never a silent pass."""


class Env(object):
    """Resolves names against the interpreter that runs this script (real 2.7 stdlib, real Django 1.11)."""

    def __init__(self, root):
        # root = the repo checkout; cache = module-import results so each module is imported once (speed: ~8 s total).
        self.root, self.cache = root, {}
        # Where the real 2.7 standard library lives, to tell "stdlib module" apart from "pip-installed package".
        self.stdlib = os.path.realpath(sysconfig.get_paths()['stdlib'])
        # Top-level names inside the repo (folders and .py files). "import core" is repo code, not a stdlib module: skip.
        self.local = set(n[:-3] if n.endswith('.py') else n for n in os.listdir(root) if not n.startswith('.'))
        # Python 3 modules that requirements.txt makes available on 2.7 through a backport (see BACKPORTS).
        self.provided = set()
        requirements = os.path.join(root, 'requirements.txt')
        if os.path.isfile(requirements):
            for line in open(requirements):
                name = re.split(r'[<>=!~\[; #]', line.strip().lower())[0].replace('_', '-')
                self.provided.update(BACKPORTS.get(name, '').split())
        # Boot a throwaway Django 1.11 so "django.something" can be imported and inspected. If Django is missing or is
        # not 1.11 we raise CannotRun (exit 2): a check run against the wrong Django would be meaningless.
        os.environ.pop('DJANGO_SETTINGS_MODULE', None)            # never load videobank's own settings
        try:
            import django
            from django.conf import settings
        except ImportError as error:
            raise CannotRun('Django 1.11 is needed (%s)' % error)
        if django.VERSION[:2] != (1, 11):
            raise CannotRun('Django 1.11 is needed, found %s' % django.get_version())
        settings.configure(INSTALLED_APPS=DJANGO_APPS, SECRET_KEY='x', USE_TZ=True,
                           DATABASES={'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}})
        django.setup()

    def kind(self, top, directory):
        """'django', 'py3only', 'stdlib' or None (unknown: repo code, third party, or not judged).

        Only 'django', 'py3only' and 'stdlib' modules are ever judged. Everything else (None) is skipped.
        `top` is the first part of an import (os in os.path); `directory` is the folder of the importing file, because
        a sibling file called json.py would shadow the stdlib json for that file in Python 2.
        """
        # 1. repo code or a sibling module with the same name: not ours to judge.
        if top in self.local or top in NEVER_IMPORT or os.path.exists(os.path.join(directory, top + '.py')) \
                or os.path.isdir(os.path.join(directory, top)):
            return None
        # 2. Django: always judged against the installed Django 1.11.
        if top == 'django':
            return 'django'
        # 3. Known Python 3 module: an error, unless a pinned backport package provides it.
        if top in PY3_ONLY_MODULES:
            return None if top in self.provided else 'py3only'
        # 4. Ask Python where the module lives. Inside the real stdlib (or built into the interpreter) means "stdlib";
        #    in site-packages or not found means a third-party package we cannot judge.
        try:
            handle, path, desc = imp.find_module(top)
        except ImportError:
            return None
        if handle:
            handle.close()
        path = os.path.realpath(path) if path else ''
        if desc[2] == imp.C_BUILTIN or (path.startswith(self.stdlib) and 'site-packages' not in path):
            return 'stdlib'
        return None

    def module(self, name):
        """(module, 'ok') | (None, 'missing') | (None, 'unknown').

        'missing' = Python says "No module named X" and X is the module we asked for (proof it does not exist).
        'unknown' = the import failed for another reason, e.g. psycopg2 is not installed. Not proof, so not reported.
        """
        if name not in self.cache:
            try:
                self.cache[name] = (importlib.import_module(name), 'ok')
            except ImportError as error:
                hit = re.match(r'No module named (\S+)', str(error))
                missing = hit and hit.group(1).strip('\'"').split('.')[-1] in name.split('.')
                self.cache[name] = (None, 'missing' if missing else 'unknown')
            except Exception:
                self.cache[name] = (None, 'unknown')
        return self.cache[name]

    def resolve(self, dotted):
        """Walk a dotted name. Returns the name up to its first missing part, or '' when it exists or is unprovable.

        Example: resolve('datetime.datetime.datetime') -> 'datetime.datetime.datetime' (does not exist: a class has no
        attribute "datetime"). resolve('os.path.join') -> '' (exists). Stage 1 imports as many leading parts as are
        modules; stage 2 uses getattr for the rest, and only while we are inside a module or class (on an instance or a
        function the real value could be anything, so we stop and say nothing).
        """
        parts, obj, i = dotted.split('.'), None, 0
        while i < len(parts) and self.module('.'.join(parts[:i + 1]))[0] is not None:
            obj, i = self.module('.'.join(parts[:i + 1]))[0], i + 1
        if obj is None or (i < len(parts) and self.module('.'.join(parts[:i + 1]))[1] == 'unknown'):
            return ''                                              # e.g. a submodule that needs psycopg2
        for j in range(i, len(parts)):
            if not isinstance(obj, (types.ModuleType, type, types.ClassType)):
                return ''                                          # an instance or function: not provable, stop
            if not hasattr(obj, parts[j]):
                return '.'.join(parts[:j + 1])
            obj = getattr(obj, parts[j])
        return ''


def is_guard(handler):
    """True for 'except ImportError' / AttributeError / NameError (also inside tuples): a compatibility fallback."""
    names = [n.id for n in ast.walk(handler.type) if isinstance(n, ast.Name)] if handler.type is not None else []
    return bool(set(names) & GUARD_ERRORS)


class Checker(ast.NodeVisitor):
    """Walks ONE file's syntax tree. Methods named visit_X are called automatically for every node of type X.

    Findings are collected in self.found as (line, rule, message). Rules: py27-import, py27-name, py27-builtin,
    py27-kwarg, py27-super (Python side) and django-import, django-name (Django side).
    """

    def __init__(self, env, path, tree):
        self.env, self.found = env, set()
        # Folder of the file being judged (see Env.kind).
        self.dir = os.path.dirname(os.path.join(env.root, path))
        # alias: local name -> real dotted name ("import os.path as p" gives p -> os.path). star: file has "import *".
        self.alias, self.star = {}, False
        # PRE-PASS over the whole file before judging anything. We record every name the file itself defines (variables,
        # functions, classes, arguments) so that a local variable called "ascii" or a function called "open" is never
        # mistaken for the Python builtin. A name bound to two different imports is also treated as ambiguous.
        self.bound, self.imported, targets = set(), set(), {}     # names the file defines or imports itself
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Param, ast.Del)):
                self.bound.add(n.id)
            elif isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                self.bound.add(n.name)
            elif isinstance(n, ast.arguments):
                self.bound.update(a for a in (n.vararg, n.kwarg) if a)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                for a in n.names:            # one name bound to two different things is ambiguous: never judged
                    name = a.asname or a.name.split('.')[0]
                    target = (n.module or '') + '.' + a.name if isinstance(n, ast.ImportFrom) else (
                        a.name if a.asname else name)
                    if targets.setdefault(name, target) != target:
                        self.bound.add(name)
                    self.imported.add(name)
                    self.star = self.star or a.name == '*'

    def add(self, node, rule, text):
        """Record one finding. A set, so the same problem reported twice on one line collapses to one."""
        self.found.add((node.lineno, rule, text))

    # compatibility code: never judged
    def visit_TryExcept(self, node):
        # "try: ... except ImportError:" is how code deliberately supports both Python versions. The try body and the
        # guard handler are skipped; other handlers and the else-branch are still judged. (TryExcept is the 2.7 name.)
        if not any(is_guard(h) for h in node.handlers):
            return self.generic_visit(node)
        for handler in node.handlers:
            if not is_guard(handler):
                for stmt in handler.body:
                    self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_If(self, node):
        # "if sys.version_info ...", "if PY3:", "if hasattr(x, 'y'):" - a deliberate version switch: skip the whole if.
        # Cost: the else-branch of such an if is skipped too (a deliberate trade for fewer false alarms).
        if not GUARD_WORDS.search(ast.dump(node.test)):
            self.generic_visit(node)

    # imports
    def judge_module(self, node, name):
        """Judge 'import name'. Reports if it is Python 3 only or missing. Returns the kind if fine, else None."""
        kind = self.env.kind(name.split('.')[0], self.dir)
        if kind is None:
            return None
        if kind == 'py3only' or self.env.module(name)[1] == 'missing':
            self.add(node, *self.message(kind, '"%s" does not exist in %s' % (name, '%s')))
            return None
        return kind

    @staticmethod
    def message(kind, text):
        """Pick the rule name and fill in 'Django 1.11' or 'Python 2.7' in the message."""
        django = kind == 'django'
        return ('django-import' if django else 'py27-import'), text % ('Django 1.11' if django else 'Python 2.7')

    def visit_Import(self, node):
        # "import a.b as c". Remember c -> a.b so that later "c.x" can be resolved to "a.b.x".
        for a in node.names:
            if self.judge_module(node, a.name):
                self.alias[a.asname or a.name.split('.')[0]] = a.name if a.asname else a.name.split('.')[0]

    def visit_ImportFrom(self, node):
        # "from m import n". Relative imports (from . import x) are repo code: skipped. For a judged module m, check
        # that n exists in it, e.g. "from django.utils import six_nonexistent" or "from collections import ChainMapX".
        if node.level or not node.module:
            return
        kind = self.judge_module(node, node.module)
        for a in node.names if kind else ():
            if a.name == '*':
                continue
            if self.env.resolve(node.module + '.' + a.name):
                self.add(node, *self.message(kind, '"%s" cannot be imported from "%s" in %s' % (
                    a.name, node.module, '%s')))
            else:
                self.alias[a.asname or a.name] = node.module + '.' + a.name

    # names
    def dotted(self, node):
        """Turn an expression into the real dotted name it refers to, or None if we cannot tell.

        Example: after "import os.path as p", the expression p.join gives 'os.path.join'. A bare "str" gives
        '__builtin__.str' and a string literal gives '__builtin__.str'/'unicode', so "x".removeprefix is caught.
        Names the file defines itself (self.bound) return None: they are not the thing we think they are.
        """
        if isinstance(node, ast.Name):
            if node.id in self.bound:
                return None
            if node.id in BUILTIN_TYPES and node.id not in self.imported and not self.star:
                return '__builtin__.' + node.id
            return self.alias.get(node.id)
        if isinstance(node, ast.Str):                              # "x".removeprefix(...)
            return '__builtin__.' + type(node.s).__name__
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return base + '.' + node.attr if base else None

    def visit_Attribute(self, node):
        # Every "a.b.c" in the file ends up here. Resolve it against the real module; report if the first missing part
        # does not exist. After a report we stop descending so "a.b" is not reported again as its own finding.
        full = self.dotted(node)
        missing = full and self.env.resolve(full)
        if missing:
            name = missing.replace('__builtin__.', '')
            if name not in KNOWN_AVAILABLE:
                django = full.startswith('django')
                self.add(node, 'django-name' if django else 'py27-name', '"%s" does not exist in %s' % (
                    name, 'Django 1.11' if django else 'Python 2.7'))
                return                                             # do not report the shorter prefixes again
        self.generic_visit(node)

    def visit_Name(self, node):
        # A plain name read (not assigned). Reports Python 3 only builtins such as FileNotFoundError, unless the file
        # defines/imports that name itself or has "import *" (then we cannot know).
        if isinstance(node.ctx, ast.Load) and node.id in PY3_ONLY_BUILTINS and node.id not in self.bound \
                and node.id not in self.imported and not self.star:
            self.add(node, 'py27-builtin', '"%s" is a Python 3 builtin that Python 2.7 does not have' % node.id)

    def visit_Call(self, node):
        # Two function-call checks: 1) bare super() with no arguments (Python 3 only); 2) keyword arguments listed in
        # PY3_ONLY_KWARGS, e.g. open(f, encoding="utf-8") or subprocess.check_output(cmd, timeout=5).
        func = node.func
        if isinstance(func, ast.Name) and func.id == 'super' and not node.args and 'super' not in self.bound:
            self.add(node, 'py27-super', 'super() needs arguments in Python 2.7: super(ClassName, self)')
        if isinstance(func, ast.Name) and func.id == 'open':
            name = None if 'open' in self.bound or 'open' in self.imported else 'open'
        else:
            name = self.dotted(func)
        for keyword in node.keywords:
            if keyword.arg in PY3_ONLY_KWARGS.get(name, ()):
                self.add(node, 'py27-kwarg', '%s() does not accept "%s" in Python 2.7' % (name, keyword.arg))
        self.generic_visit(node)


def check_source(env, path, data):
    """[(line, rule, message)] for one file. A file that does not compile gets one py27-syntax finding only.

    Order matters: 1) PEP 263 coding line, 2) the real 2.7 compiler (twice: text -> tree -> bytecode, because some
    errors only appear in the second step), 3) the Checker. If syntax fails there is no tree, so no name findings.
    `data` is raw bytes: Python 2 compiles bytes the way production would.
    """
    warnings.simplefilter('ignore')
    if not (data.startswith(b'\xef\xbb\xbf') or any(CODING.match(line) for line in data.split(b'\n')[:2])):
        for number, line in enumerate(data.split(b'\n'), 1):     # compile() of a string skips PEP 263: check here
            if re.search(b'[\x80-\xff]', line):
                return [(number, 'py27-syntax', 'non-ASCII character but no "# -*- coding: utf-8 -*-" line')]
    try:
        tree = compile(data, path, 'exec', ast.PyCF_ONLY_AST, True)   # True: ignore this script's __future__
        compile(tree, path, 'exec', 0, True)
    except SyntaxError as error:
        return [(error.lineno or 1, 'py27-syntax', 'Python 2.7 cannot compile this: %s' % error.msg)]
    except Exception as error:                                     # null bytes, too deeply nested for 2.7
        return [(1, 'py27-syntax', 'Python 2.7 cannot compile this file: %s' % error)]
    checker = Checker(env, path, tree)
    try:
        checker.visit(tree)
    except RuntimeError:                                           # compiles, but too deep for our walk
        sys.stderr.write('note: %s is too deeply nested to check names; only its syntax was checked\n' % path)
        return []
    return sorted(checker.found)


def check_requirements(root):
    """The Django pin must stay on 1.11.x. Returns [(path, line, rule, message)]."""
    path = os.path.join(root, 'requirements.txt')
    if not os.path.isfile(path):
        return []
    for number, line in enumerate(open(path), 1):
        match = DJANGO_PIN.match(line)
        if match:
            if match.group('op') != '==' or not re.match(r'1\.11(\.\d+)?$', match.group('version')):
                return [('requirements.txt', number, 'req-django', 'Django must be pinned to 1.11.x (==1.11.N)')]
    return []


def read_baseline(path):
    """(path prefixes, Counter of 'path | rule | message' fingerprints).

    Baseline line forms: 'folder/' or 'file.py' skip that path completely; 'file.py | rule | message' accepts that one
    known finding (no line number, so it survives edits above it). Counter: the same fingerprint listed twice allows
    two such findings; a third one is new. Missing/unreadable baseline is CannotRun (exit 2), never a silent pass.
    """
    prefixes, known = [], collections.Counter()
    try:
        lines = open(path).read().splitlines()
    except IOError as error:
        raise CannotRun('cannot read the baseline: %s' % error)
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if ' | ' in line:
            known[line] += 1
        else:
            prefixes.append(line)
    return prefixes, known


def python_files(root, names):
    """Files to judge: the ones named on the command line, otherwise every .py under root (sorted, stable output)."""
    if names:
        return sorted(os.path.relpath(os.path.abspath(n), root) for n in names)
    found = []
    for directory, subdirs, files in os.walk(root):
        subdirs[:] = sorted(d for d in subdirs if not d.startswith('.') and d not in SKIP_DIRS)
        found += [os.path.relpath(os.path.join(directory, n), root) for n in files if n.endswith('.py')]
    return sorted(found)


MARKER = '<!-- py27-django111-compat-check -->'                  # hidden tag: lets the poster find (and dismiss) its own review
MAX_INLINE = 40                                                     # GitHub rejects reviews with too many inline comments


def parse_diff(text):
    """{path: set of line numbers added in the new file} from a unified diff (what GitHub shows in Files changed).

    A line may carry an inline review comment only if it is inside the diff, so this tells us which findings can point at
    their exact line. Lines starting with "@@ -a,b +c,d @@" begin a hunk; "+" lines are added (number goes up), " " lines
    are unchanged context (number goes up), "-" lines are deleted (number does not move).
    """
    added, path, number = {}, None, 0
    for line in text.splitlines():
        if line.startswith('+++ '):
            path = line[4:].strip()
            path = path[2:] if path.startswith('b/') else path
            added.setdefault(path, set())
            number = 0
        elif line.startswith('@@'):
            match = re.match(r'@@ -\d+(?:,\d+)? \+(\d+)', line)
            number = int(match.group(1)) if match else 0
        elif path and number:
            if line.startswith('+'):
                added[path].add(number)
                number += 1
            elif line.startswith(' '):
                number += 1
    return added


def escape_annotation(text):
    """GitHub workflow commands use %, CR and LF as separators, so they must be escaped inside a message."""
    return text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def build_review(findings, added, head_sha):
    """The JSON GitHub's "create a review" API wants: REQUEST_CHANGES, one inline comment per finding that sits on an
    added line, and the rest listed in the body (an inline comment on a line outside the diff makes GitHub reject it)."""
    inline, other = [], []
    for path, line, rule, text in findings:
        if line in added.get(path, ()) and len(inline) < MAX_INLINE:
            inline.append({'path': path, 'line': line, 'side': 'RIGHT', 'body': '**[%s]** %s' % (rule, text)})
        else:
            other.append('- `%s:%d` **[%s]** %s' % (path, line, rule, text))
    body = [MARKER, '**Not compatible with Python 2.7 / Django 1.11.** Production still runs both, so this would break there.',
            '%d problem(s) found. Fix them and push: this review is dismissed automatically once the check passes.' % len(findings)]
    if other:
        body += ['', 'Not on a line this pull request changed (or over the %d inline limit):' % MAX_INLINE] + other
    return {'commit_id': head_sha, 'event': 'REQUEST_CHANGES', 'body': '\n'.join(body), 'comments': inline}


def run(args):
    """The whole job. Steps: set up Env -> read baseline -> judge each file -> add Django pin -> subtract baseline."""
    root = os.path.abspath(args.root)
    # Remove the repo and this script's folder from the import path, so a repo file called json.py or logging.py cannot
    # shadow the real stdlib module while we resolve names.
    sys.path[:] = [p for p in sys.path if p not in ('', '.', root, os.path.dirname(os.path.abspath(__file__)))]
    env = Env(root)
    prefixes, known = read_baseline(args.baseline) if args.baseline else ([], collections.Counter())
    findings, checked = [], 0
    for rel in python_files(root, args.files):
        if any(rel == p or (p.endswith('/') and rel.startswith(p)) for p in prefixes):
            continue                                               # baseline says: skip this whole file/folder
        if os.path.isfile(os.path.join(root, rel)):
            checked += 1
            data = open(os.path.join(root, rel), 'rb').read()
            findings += [(rel,) + f for f in check_source(env, rel, data)]
    if not args.skip_requirements:
        findings += check_requirements(root)
    # --write-baseline: run once, save everything found as "accepted", exit 0. Used to create/refresh the baseline file.
    if args.write_baseline:
        with open(args.write_baseline, 'w') as out:
            out.write('# Known findings, accepted for now. Fix the code and delete the line.\n')
            out.writelines(p + '\n' for p in prefixes)
            out.writelines('%s | %s | %s\n' % (p, r, m) for p, _, r, m in findings)
        return 0
    # Compare against the baseline by fingerprint (path | rule | message). A fingerprint is NEW only when it occurs more
    # often than the baseline allows. Line numbers are not part of the fingerprint.
    groups = collections.defaultdict(list)
    for finding in findings:
        groups['%s | %s | %s' % (finding[0], finding[2], finding[3])].append(finding)
    new = sorted(f for key, group in groups.items() if len(group) > known[key] for f in group)
    for path, line, rule, text in new:
        print('%s:%d: [%s] %s' % (path, line, rule, text))
        if args.github:                                            # red marker on that exact line in "Files changed"
            print('::error file=%s,line=%d,title=%s::%s' % (path, line, rule, escape_annotation(text)))
    if args.review_json:                                           # a file only when there is something to request
        if os.path.exists(args.review_json):
            os.remove(args.review_json)
        if new:
            added = parse_diff(open(args.diff).read()) if args.diff else {}
            with open(args.review_json, 'w') as out:
                json.dump(build_review(new, added, args.head_sha), out)
    # Baseline lines that no longer match anything: harmless, just a hint that the bug was fixed and the line can go.
    stale = sum(1 for key in known if key not in groups)
    sys.stderr.write('checked %d file(s): %d new finding(s), %d known (baseline)%s\n' % (
        checked, len(new), len(findings) - len(new),
        ', %d baseline line(s) no longer match and can be deleted' % stale if stale else ''))
    return 1 if new else 0                                         # findings go to stdout, the summary to stderr


def main(argv=None):
    """Command line entry. Exit 0 clean, 1 new findings, 2 the check could not run (never confused with 1)."""
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('files', nargs='*', help='files to check (default: every .py file under --root)')
    parser.add_argument('--root', default='.')
    parser.add_argument('--baseline', help='file of known, accepted findings')
    parser.add_argument('--write-baseline', metavar='FILE', help='write all current findings to FILE and exit 0')
    parser.add_argument('--skip-requirements', action='store_true', help='do not check the Django pin')
    parser.add_argument('--github', action='store_true', help='also print ::error annotations (pull request mode)')
    parser.add_argument('--diff', help='unified diff of the pull request: tells which lines can take an inline comment')
    parser.add_argument('--review-json', metavar='FILE', help='write the Request-changes review here (only if findings)')
    parser.add_argument('--head-sha', help='commit the review applies to')
    parser.add_argument('--all', action='store_true', help='accepted for compatibility: checking all is the default')
    args = parser.parse_args(argv)
    try:
        return run(args)                                           # 0 or 1
    except CannotRun as error:
        sys.stderr.write('check could not run: %s\n' % error)
    except Exception:
        sys.stderr.write('check could not run (internal error):\n' + traceback.format_exc())
    return 2


if __name__ == '__main__':
    sys.exit(main())
