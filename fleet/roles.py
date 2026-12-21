"""Lane roles, shared by the sandbox and the adapters.

Kept in its own module so gate and merge code (sandbox, deps, bundles) can name a role
without importing fleet.adapters, whose package init loads every CLI adapter.
"""

from __future__ import annotations

from enum import Enum


class Role(str, Enum):
    BUILD = "build"     # may edit files and run commands inside the lane
    REVIEW = "review"   # read-only
