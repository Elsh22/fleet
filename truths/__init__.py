"""truths: gate-verified facts about a codebase (SPEC v0.4.1, section 2).

The noun layer. `fleet` imports `truths`; `truths` never imports `fleet`.
"""

from truths.schema import (  # noqa: F401
    SCHEMA_VERSION, EntityRef, Fact, GateKind, Observation, Predicate, Sandbox, Status,
)
from truths.reports import GateReport, ReportSigner, SignedReport, runner_config_hash  # noqa: F401
from truths.api import TruthStore, TruthsError, ForgedEvidenceError, UnpinnedRunnerError  # noqa: F401
