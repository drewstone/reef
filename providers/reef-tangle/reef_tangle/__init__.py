"""Tangle cloud sandbox provider for Reef.

A deployment selects this package by class reference, not by a built-in name:

    sandbox:
      harness-runs:
        provider: reef_tangle.executor:TangleExecutor
        tangle_environment: <image with bubblewrap, python3 and the program>
"""

from reef_tangle.executor import TangleExecutor, TangleSession

__all__ = ["TangleExecutor", "TangleSession"]
