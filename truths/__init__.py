"""Deprecated shim: `truths` moved to the `telperion` package (fleet v0.4.11, telperion 0.1.0).

Everything here is telperion itself, aliased module by module, so `truths.X is telperion.X`.
Import `telperion` directly; this shim goes away in a later fleet version.
"""
import sys
import warnings

import telperion
import telperion.api
import telperion.reports
import telperion.schema

warnings.warn("`truths` is deprecated; import `telperion` instead (fleet v0.4.11)",
              DeprecationWarning, stacklevel=2)

for _name in ("schema", "reports", "api"):
    sys.modules[f"{__name__}.{_name}"] = getattr(telperion, _name)
    globals()[_name] = getattr(telperion, _name)

from telperion import (  # noqa: E402,F401
    SCHEMA_VERSION, EntityRef, Fact, ForgedEvidenceError, GateKind, GateReport, Observation, Predicate,
    ReportSigner, Sandbox, SignedReport, Status, TruthsError, TruthStore, UnpinnedRunnerError, runner_config_hash,
)
