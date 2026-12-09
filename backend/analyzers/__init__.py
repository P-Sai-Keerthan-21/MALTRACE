"""Registry of analysis modules.

An analyzer is a class with ``availability()``. Modules that run in a child process also
have ``run(path, declared_name, options)`` returning a ModuleResult dict (see
docs/INTEGRATION_ARCHITECTURE.md, section 5).

Nothing in this package may import ``backend.config`` or the database: worker processes
load it with a minimal environment. Whether a module can run on this server is answered by
``backend.modules``, which also knows the configuration.
"""
import importlib
from typing import Optional, Tuple

MODULES = ("static", "network", "disk", "dynamic")

# The module queued automatically for each kind of evidence
AUTOMATIC_MODULE = {"file": "static", "pcap": "network", "disk_image": "disk"}

# name -> "module:Class". A module that is not listed here is not available.
REGISTRY = {
    "static": "backend.analyzers.static:StaticAnalyzer",
    "network": "backend.analyzers.network:NetworkAnalyzer",
    "disk": "backend.analyzers.disk:DiskAnalyzer",
    "dynamic": "backend.analyzers.dynamic:DynamicAnalyzer",     # reads sandbox reports
}


def load_spec(spec: str):
    module_name, _, class_name = spec.partition(":")
    return getattr(importlib.import_module(module_name), class_name)()


def load(name: str) -> Optional[object]:
    spec = REGISTRY.get(name)
    return load_spec(spec) if spec else None


def availability(name: str) -> Tuple[bool, str]:
    analyzer = load(name)
    if analyzer is None:
        return False, "Not implemented yet."
    return analyzer.availability()
