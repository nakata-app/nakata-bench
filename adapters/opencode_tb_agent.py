"""Harbor's OpenCode agent with an idle reaper, for the nakata-vs-OpenCode comparison.

`opencode run` sometimes keeps running after its final step_finish (reason "stop"),
so every trial sat until the task timeout (fix-git: done in ~90 s, killed at 900 s).
This copy of OpenCode.run() kills the process once the last event is a "stop" and the
log has been silent for 60 s. Reward and token counts are unaffected; only idle wall
time is cut.
"""
from __future__ import annotations

import shlex

from harbor.agents.installed.base import NonZeroAgentExitCodeError, with_prompt_template
from harbor.agents.installed.opencode import OpenCode
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

IDLE_AFTER_STOP_SEC = 30


class OpenCodeReaped(OpenCode):
    @with_prompt_template
    async def run(self, instruction: str, environment: BaseEnvironment, context: AgentContext) -> None:
        self._instruction = instruction
        if not self.model_name or "/" not in self.model_name:
            raise ValueError("Model name must be in the format provider/model_name")

        env = dict(self.model_connection.env)
        env["OPENCODE_FAKE_VCS"] = "git"
        env["XDG_DATA_HOME"] = (self.environment_logs_dir / "opencode" / "xdg-data").as_posix()
        env["XDG_STATE_HOME"] = (self.environment_logs_dir / "opencode" / "xdg-state").as_posix()

        skills_command = self._build_register_skills_command()
        if skills_command:
            await self.exec_as_agent(environment, command=skills_command, env=env)
        mcp_command = self._build_register_config_command()
        if mcp_command:
            await self.exec_as_agent(environment, command=mcp_command, env=env)

        cli_flags = self.build_cli_flags()
        cli_flags_arg = (cli_flags + " ") if cli_flags else ""
        resume_flag = "--continue " if self._resume else ""
        execution_model = (
            self._execution_model_name()
            if hasattr(self, "_execution_model_name")
            else self.model_name
        )
        log = shlex.quote((self.environment_logs_dir / self._OUTPUT_FILENAME).as_posix())
        command = (
            "[ -f ~/.nvm/nvm.sh ] && . ~/.nvm/nvm.sh; "
            f"opencode --model={shlex.quote(execution_model)} run --format=json "
            f"{resume_flag}{cli_flags_arg}--thinking "
            f"--dangerously-skip-permissions -- {shlex.quote(instruction)} "
            f"> {log} 2>&1 </dev/null & pid=$!; "
            f"while kill -0 $pid 2>/dev/null; do sleep 10; "
            f"if tail -n 1 {log} | grep -q '\"reason\":\"stop\"' && "
            f"[ $(( $(date +%s) - $(stat -c %Y {log}) )) -ge {IDLE_AFTER_STOP_SEC} ]; then "
            f"echo '[reaper] killed idle opencode after final stop' >&2; "
            f"kill -TERM $pid 2>/dev/null; sleep 2; kill -KILL $pid 2>/dev/null; break; fi; done; "
            "wait $pid 2>/dev/null; true"
        )
        await self.exec_as_agent(environment, command=command, env=env)

        if messages := self._error_messages():
            raise NonZeroAgentExitCodeError("OpenCode emitted error event(s): " + "; ".join(messages[:3]))
