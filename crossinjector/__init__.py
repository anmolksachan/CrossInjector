"""CrossInjector - XSS research and testing framework.

Originally created by Anmol K Sachan (@FR13ND0x7F). This package is the
next-generation engine: a modular, evidence-based detection pipeline that
replaces the original single-file reflection check.

The guiding principle: a reflected string is NOT a vulnerability. Findings
carry an explicit confidence level backed by evidence (where input reflected,
in what context, which characters survived, and - in later milestones - whether
a browser actually executed it).
"""

__version__ = "2.0.0-dev"
__author__ = "Anmol K Sachan (@FR13ND0x7F)"
__license__ = "MIT"

from .findings import Finding, Confidence  # noqa: E402
from .contexts import Context  # noqa: E402

__all__ = ["Finding", "Confidence", "Context", "__version__", "__author__"]
