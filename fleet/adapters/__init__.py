"""Model adapters (SPEC v0.4.3 build step 4): Claude Code, Codex, Gemini CLI, local Ollama.

Each adapter turns a Request into an argv and turns the CLI's own JSON output into one
normalized AdapterResult. Outcomes are classified from structured error fields and error
events only, never from the answer text, so an answer that talks about "429" is still OK.
"""

from fleet.adapters.base import AdapterResult, Outcome, Request, Role  # noqa: F401
from fleet.adapters.claude_code import ClaudeCodeAdapter  # noqa: F401
from fleet.adapters.codex import CodexAdapter  # noqa: F401
from fleet.adapters.gemini import GeminiAdapter  # noqa: F401
from fleet.adapters.ollama import OllamaAdapter  # noqa: F401
from fleet.adapters.runner import run, cli_version  # noqa: F401
from fleet.adapters.events import Disposition, disposition  # noqa: F401
from fleet.adapters.versions import TESTED_VERSIONS, is_tested  # noqa: F401

ADAPTERS = {a.cli: a for a in (ClaudeCodeAdapter(), CodexAdapter(), GeminiAdapter())}
