"""Vendor parsers. Each module registers its classes with ``@register``."""

from __future__ import annotations

import importlib
import importlib.util
import os

from .base import REGISTRY, Context, Parser, build_parsers, make_record, register  # noqa: F401

BUILTIN = ("paloalto", "fortinet", "cisco", "checkpoint", "juniper", "nsx", "pfsense", "iptables", "azure", "squid", "cef",
           "generic")


def load_all() -> None:
    for mod in BUILTIN:
        importlib.import_module("%s.%s" % (__name__, mod))


def load_plugin(path: str) -> None:
    """Load an extra parser module from a .py file (it registers itself with @register)."""
    name = "syslog_exporter_plugin_%s" % os.path.splitext(os.path.basename(path))[0]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load plugin %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
