"""Vulture whitelist: names vulture reports as unused that are used through a framework."""

_ = None

# PyYAML's emitter calls increase_indent(flow, indentless); the override in render-docs.py
# must keep the parameter to match that signature.
_.indentless
