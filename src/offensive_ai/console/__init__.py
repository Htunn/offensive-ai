"""
Optional local read-only web console (SPEC-008).

Browses a ``--store sqlite`` ``DualGraphStore`` database (engagements, Asset Graph,
Exploration Graph, findings, exploit chains, egress probes, and redacted
``http_evidence``) in a localhost-only browser UI.

This package is imported lazily from ``cli.py::console_command`` so the base
``offensive-ai`` install has zero impact when the console is never used (AC-5).
"""

from __future__ import annotations
