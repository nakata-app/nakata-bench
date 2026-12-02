"""Harbor (Terminal-Bench 2.x) installed-agent adapter for the nakata CLI.

Usage:
  PYTHONPATH=bench/terminal-bench harbor run -d terminal-bench/terminal-bench-2-1 \
    -a nakata_tb_agent:NakataAgent -m ollama/deepseek-v4.1-flash \
    --ae OLLAMA_API_KEY=... -k 1 -n 2

The agent binary is a Linux x64 single-file build of bin/nakata-harness-eval.ts
(cross-compiled with scripts/build-nakata.sh --target linux-x64-musl);
task images are amd64-only, see README. Set explicit NAKATA_TB_BINARY to
that ELF with a matching local .provenance.json from a fully tested build.
Model slug is passed through unchanged (nakata resolves provider/model itself);
provider credentials reach the container only via --agent-env / environment.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
import secrets
import shlex
import shutil
import stat
import unicodedata
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit, urlunsplit

from harbor.agents.capabilities import AgentCapabilities
from harbor.agents.installed.base import BaseInstalledAgent, with_prompt_template
try:
    from harbor.agents.options import InstalledAgentOptions
except ImportError:
    from harbor.agents.installed.base import InstalledAgentOptions
from nakata_atif import convert_log
from nakata_private_prompt_provision import verified_private_prompts
from nakata_private_prompt_remote import (
    REMOTE_PRIVATE_PROMPT_VERIFIER,
    build_remote_private_prompt_verify_command,
)
try:
    from harbor.agents.agent_auth_resolution import ModelConnectionSpec
except ImportError:
    from harbor.agents.model_connection import ModelConnectionSpec
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

REMOTE_BIN = "/usr/local/bin/nakata"
LOG_DIR = "/logs/agent"
# Unique, agent-owned 0700 directory in each ephemeral Harbor container.
# Never use a source path or private prompt bytes as a shell argument.
PRIVATE_RUNTIME_PREFIX = "/tmp/nakata-harbor-private-"
# Eval profile: --eval registers exactly these six coding tools; passing
# non-registered names in --disallowedTools fails closed in headless-permissions.
ALLOWED_TOOLS = "Read,Grep,Glob,Edit,Write,Bash"
# Non-interactive, no warmup, no verification sub-agent: mirrors agentEvaluationEnv().
AGENT_ENV = {
    "SVELKA_NO_WARMUP": "1",
    "SVELKA_EVOLUTION": "off",
    "SVELKA_VERIFICATION_AGENT": "0",
    "NAKATA_MAX_TIME": "900",
    # Each container has a new machine id; keep bench tasks out of install counts.
    "SVELKA_NO_INSTALL_REPORT": "1",
}

# ModelConnectionSpec is passthrough-capable, but only known provider
# credential and endpoint names may cross into the eval process. Arbitrary
# control flags, loader hooks, PATH/HOME/XDG, and unrelated cloud credentials
# are not trusted model-connection inputs.
MODEL_PROVIDER_ENV_ALLOWLIST = frozenset({
    "NAKATA_PROVIDER", "SVELKA_PROVIDER", "SVELKA_PROVIDER_KEY", "SVELKA_PROVIDER_KEYS",
    "OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_API_KEY", "OPENAI_API_KEYS",
    "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEYS",
    "DEEPSEEK_BASE_URL", "DEEPSEEK_API_KEY", "DEEPSEEK_API_KEYS",
    "MINIMAX_BASE_URL", "MINIMAX_API_KEY", "MINIMAX_API_KEYS",
    "ZAI_BASE_URL", "ZAI_API_KEY", "ZAI_API_KEYS", "GLM_API_KEY", "GLM_API_KEYS",
    "GEMINI_BASE_URL", "GEMINI_API_KEY", "GEMINI_API_KEYS",
    "OPENROUTER_BASE_URL", "OPENROUTER_API_KEY", "OPENROUTER_API_KEYS",
    "MOONSHOT_BASE_URL", "MOONSHOT_API_KEY", "MOONSHOT_API_KEYS",
    "OLLAMA_BASE_URL", "OLLAMA_API_KEY", "OLLAMA_API_KEYS",
    "NVIDIA_BASE_URL", "NVIDIA_API_KEY", "NVIDIA_API_KEYS",
    "CLOUDFLARE_BASE_URL", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKENS",
    "CLOUDFLARE_ACCOUNT_ID",
    "XAI_BASE_URL", "XAI_API_KEY", "XAI_API_KEYS",
    "GROQ_BASE_URL", "GROQ_API_KEY", "GROQ_API_KEYS",
    "CUSTOM_LLM_BASE_URL",
})

def _container_reachable_endpoint(value: str) -> str:
    """Route host-loopback provider proxies through Docker's host gateway."""
    # urlsplit silently strips CR/LF/TAB and leading C0 characters; for
    # non-loopback origins the old path forwarded the original unvalidated
    # string into the privileged Harbor agent environment.
    if any(
        ord(char) < 0x20 or 0x7f <= ord(char) <= 0x9f
        or char.isspace()
        or unicodedata.category(char) in {"Zs", "Zl", "Zp", "Cf"}
        for char in value
    ):
        raise ValueError("configured provider endpoint is invalid")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("configured provider endpoint is invalid") from exc
    # A non-HTTP scheme (including file://), missing hostname or URL fragment
    # cannot be a supported provider origin. Reject instead of forwarding an
    # opaque value into the private Harbor evaluation environment. Fragments
    # are never sent on HTTP requests and can conceal credentials in env logs.
    if parsed.scheme not in {"http", "https"} or not hostname or parsed.fragment:
        raise ValueError("configured provider endpoint is invalid")
    # Credentials embedded in an endpoint URL are a second credential channel:
    # they can leak through env snapshots, diagnostics or provider telemetry.
    # Provider secrets must arrive through the dedicated credential variables,
    # regardless of whether the endpoint is loopback or remote.
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("provider endpoint credentials must use provider environment keys")
    if hostname not in {"127.0.0.1", "localhost", "::1"}:
        return value
    netloc = "host.docker.internal" + (f":{port}" if port is not None else "")
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


PROVIDER_ENV_KEYS = {
    "openai": frozenset({"OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_API_KEY", "OPENAI_API_KEYS"}),
    "custom": frozenset({"CUSTOM_LLM_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_API_KEY", "OPENAI_API_KEYS"}),
    "deepseek": frozenset({"DEEPSEEK_BASE_URL", "DEEPSEEK_API_KEY", "DEEPSEEK_API_KEYS"}),
    "minimax": frozenset({"MINIMAX_BASE_URL", "MINIMAX_API_KEY", "MINIMAX_API_KEYS"}),
    "anthropic": frozenset({"ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_API_KEYS"}),
    "glm": frozenset({"ZAI_BASE_URL", "ZAI_API_KEY", "ZAI_API_KEYS", "GLM_API_KEY", "GLM_API_KEYS"}),
    "gemini": frozenset({"GEMINI_BASE_URL", "GEMINI_API_KEY", "GEMINI_API_KEYS"}),
    "openrouter": frozenset({"OPENROUTER_BASE_URL", "OPENROUTER_API_KEY", "OPENROUTER_API_KEYS"}),
    "moonshot": frozenset({"MOONSHOT_BASE_URL", "MOONSHOT_API_KEY", "MOONSHOT_API_KEYS"}),
    "ollama": frozenset({"OLLAMA_BASE_URL", "OLLAMA_API_KEY", "OLLAMA_API_KEYS"}),
    "nvidia": frozenset({"NVIDIA_BASE_URL", "NVIDIA_API_KEY", "NVIDIA_API_KEYS"}),
    "cloudflare": frozenset({"CLOUDFLARE_BASE_URL", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKENS", "CLOUDFLARE_ACCOUNT_ID"}),
    "xai": frozenset({"XAI_BASE_URL", "XAI_API_KEY", "XAI_API_KEYS"}),
    "groq": frozenset({"GROQ_BASE_URL", "GROQ_API_KEY", "GROQ_API_KEYS"}),
    "oauth": frozenset(),
}

MODEL_NAME_PROVIDER_PREFIXES = (
    ("claude-", "anthropic"),
    ("deepseek-", "deepseek"),
    ("gemini-", "gemini"),
    ("glm-", "glm"),
    ("minimax-", "minimax"),
    ("gpt-", "openai"),
    ("o1-", "openai"),
    ("o3-", "openai"),
    ("o4-", "openai"),
)


def _provider_for_model_name(model_name: str) -> str | None:
    normalized = model_name.strip().lower()
    namespace, separator, _ = normalized.partition("/")
    if separator and namespace in PROVIDER_ENV_KEYS:
        return namespace
    for prefix, provider in MODEL_NAME_PROVIDER_PREFIXES:
        if normalized.startswith(prefix):
            return provider
    return None


class NakataOptions(InstalledAgentOptions):
    max_turns: int = 0  # zero disables count cap; wall-clock budget is still enforced
    max_time: int = 900
    # The task runs in an isolated, ephemeral container, so nakata runs fully
    # unrestricted here -- parity with OpenCode's --dangerously-skip-permissions.
    # dontAsk denied arbitrary Bash (python heredocs), so nakata wrote untested
    # code and failed tasks it could otherwise solve (e.g. cancel-async-tasks).
    permission_mode: str = "bypassPermissions"


def _build_model_connection_spec() -> ModelConnectionSpec:
    try:
        return ModelConnectionSpec(passthrough=True)
    except TypeError:
        return ModelConnectionSpec()


class NakataAgent(BaseInstalledAgent):
    # Harbor 0.24+ advertises base-url routing through ModelConnectionSpec,
    # NOT AgentCapabilities(base_url=...), which Pydantic now rejects.
    capabilities = AgentCapabilities(atif=True)
    MODEL_CONNECTION = _build_model_connection_spec()
    options_model = NakataOptions

    @staticmethod
    def name() -> str:
        return "nakata"

    def get_version_command(self) -> str | None:
        return f"{REMOTE_BIN} --version"

    def parse_version(self, stdout: str) -> str:
        return stdout.strip().splitlines()[0] if stdout.strip() else "unknown"

    @staticmethod
    def _require_remote_success(result: object, step: str) -> None:
        """Never treat a returned nonzero/missing status as a successful install.

        Harbor can return a command result instead of raising for a remote
        failure. Avoid including remote stdout/stderr or private paths in logs.
        """
        if getattr(result, "return_code", None) != 0:
            raise RuntimeError(f"Harbor {step} failed")

    def _verified_binary(self) -> tuple[Path, str]:
        """Return path AND approved SHA from the same validation pass."""
        explicit = os.environ.get("NAKATA_TB_BINARY")
        if not explicit:
            raise FileNotFoundError("NAKATA_TB_BINARY must point to a locally built, private Linux x64 ELF")
        path = Path(explicit).expanduser()
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"nakata Linux ELF is missing or is a symlink at {path}")
        with path.open("rb") as stream:
            header = stream.read(20)
        if len(header) < 20 or header[:4] != b"\x7fELF" or header[4] != 2 or int.from_bytes(header[18:20], "little") != 62:
            raise ValueError("NAKATA_TB_BINARY is not a Linux x64 ELF")
        provenance = path.with_suffix(path.suffix + ".provenance.json")
        if not provenance.is_file() or provenance.is_symlink():
            raise FileNotFoundError("Linux binary provenance manifest is required")
        try:
            proof = json.loads(provenance.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("invalid Linux provenance JSON") from exc
        if (not isinstance(proof, dict) or proof.get("format") != "nakata-linux-binary-v1"
            or proof.get("closed_source") is not True or proof.get("tests_passed") is not True
            or proof.get("privacy_audit_passed") is not True
            or proof.get("target") not in ("linux-x64-musl", "linux-x64-glibc", "linux-x64-gnu")):
            raise ValueError("Linux provenance has missing/unsafe build evidence")
        hasher = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        if digest != proof.get("sha256"):
            raise ValueError("Linux ELF hash does not match build provenance")
        # Re-audit the *actual* ELF at install time, not just the mutable
        # privacy_audit_passed flag in a self-written JSON manifest.
        auditor = Path(__file__).resolve().parents[1] / "validators" / "verify_elf.py"
        spec = importlib.util.spec_from_file_location("nakata_harbor_binary_audit", auditor)
        if spec is None or spec.loader is None:
            raise ValueError("Linux privacy audit module unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = module.verify_elf_and_provenance(path)
        if result.get("sha256") != digest or result.get("privacy_audit_passed") is not True:
            raise ValueError("Linux ELF privacy audit failed; refusing binary install")
        return path, digest

    def _binary(self) -> Path:
        """Compatibility path getter; install uses the hash-bound pair instead."""
        return self._verified_binary()[0]

    async def install(self, environment: BaseEnvironment) -> None:
        # Refuse missing/tampered private prompt sources BEFORE the first remote
        # upload or side-effect. Host and Bun runtime use the same frozen SHA.
        private_prompts = verified_private_prompts()
        binary, expected_digest = self._verified_binary()
        installer = Path(__file__).resolve().parents[1] / "validators" / "install-binary.sh"
        if not installer.is_file() or installer.is_symlink():
            raise FileNotFoundError("Harbor binary-only installer is missing or unsafe")
        # A validated source path is mutable. Re-reading it after _binary()
        # can race a replacement: the old code calculated a NEW digest and
        # uploaded the changed bytes with that digest, defeating its own gate.
        # Snapshot under a private 0700 directory before any Harbor upload.
        repo_root = Path(__file__).resolve().parents[1]
        stage_parent = repo_root / ".staging"
        if stage_parent.is_symlink() or not stage_parent.resolve().is_relative_to(repo_root):
            raise ValueError("Harbor staging directory is outside isolated worktree")
        stage_parent.mkdir(parents=True, exist_ok=True)
        # Never reload a mutable provenance JSON after initial approval.
        # The approved SHA is carried directly from _verified_binary().
        with TemporaryDirectory(prefix=".harbor-verified-upload-", dir=stage_parent) as folder:
            snapshot = Path(folder) / "nakata-verified-elf"
            shutil.copyfile(binary, snapshot)
            snapshot.chmod(0o600)
            hasher = hashlib.sha256()
            with snapshot.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(chunk)
            digest = hasher.hexdigest()
            if digest != expected_digest:
                raise ValueError("Linux ELF changed after provenance validation; refusing upload")
            # Scan snapshot bytes, not just a mutable source path or a claimed
            # privacy_audit_passed JSON flag. The snapshot is exactly what the
            # uploader consumes; no ELF, prompts or tokens leave on failure.
            auditor = Path(__file__).resolve().parents[1] / "validators" / "verify_elf.py"
            spec = importlib.util.spec_from_file_location("nakata_staged_binary_audit", auditor)
            if spec is None or spec.loader is None:
                raise ValueError("Linux privacy audit module unavailable")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            report = module.verify_elf_and_provenance(
                snapshot, binary.with_suffix(binary.suffix + ".provenance.json"),
            )
            if report.get("sha256") != digest or report.get("privacy_audit_passed") is not True:
                raise ValueError("Linux staged ELF privacy audit failed; refusing upload")
            # Freeze both independently verified prompt byte sequences under
            # this host-private 0700 snapshot. Never upload original mutable
            # paths, prompt text in CLI args, or a source/fixture generator.
            eval_snapshot = Path(folder) / "frozen-eval-private.prompt"
            compaction_snapshot = Path(folder) / "frozen-compaction-private.json"
            eval_snapshot.write_bytes(private_prompts.eval_bytes)
            compaction_snapshot.write_bytes(private_prompts.compaction_bytes)
            eval_snapshot.chmod(0o600)
            compaction_snapshot.chmod(0o600)
            private_home = f"{PRIVATE_RUNTIME_PREFIX}{secrets.token_hex(16)}"
            qhome = shlex.quote(private_home)
            remote_eval = f"{private_home}/eval.prompt"
            remote_compaction = f"{private_home}/compaction.json"
            identity = await self.exec_as_agent(
                environment, command="id -u && id -g",
            )
            if getattr(identity, "return_code", 1) != 0:
                raise RuntimeError("Harbor agent identity could not be verified")
            identity_lines = getattr(identity, "stdout", "").strip().splitlines()
            if len(identity_lines) != 2 or not all(
                line.isdigit() for line in identity_lines
            ):
                raise RuntimeError("Harbor agent identity response is invalid")
            agent_uid, agent_gid = (int(line) for line in identity_lines)
            if not (0 <= agent_uid <= 2**31 - 1 and 0 <= agent_gid <= 2**31 - 1):
                raise RuntimeError("Harbor agent identity is outside supported range")
            # The parent must never be root-owned. Keep the prompt files owned
            # by the actual agent UID so readPrivateHarborFile's process-UID
            # check succeeds even in images whose default agent is root.
            private_uid, private_gid = (
                (agent_uid, agent_gid) if agent_uid != 0 else (65534, 65534)
            )
            # A unique agent-owned 0700 runtime directory serves as the only
            # remote staging area; shared /tmp filenames permit cross-install
            # races and can retain a half-uploaded ELF after a failure.
            remote_binary = f"{private_home}/nakata-upload"
            remote_installer = f"{private_home}/install-binary.sh"
            qbinary = shlex.quote(remote_binary)
            qinstaller = shlex.quote(remote_installer)
            try:
                mkdir_result = await self.exec_as_agent(
                    environment, command=f"umask 077 && mkdir -m 0700 {qhome}",
                )
                self._require_remote_success(mkdir_result, "private directory creation")
                home_owner_result = await self.exec_as_root(
                    environment,
                    command=(
                        f"set -eu; chown {private_uid}:{private_gid} {qhome}; "
                        f"chmod 0700 {qhome}; "
                        f"test \"$(stat -c %u {qhome})\" -eq {private_uid}; "
                        f"test \"$(stat -c %g {qhome})\" -eq {private_gid}; "
                        f"test \"$(stat -c %a {qhome})\" = 700"
                    ),
                )
                self._require_remote_success(home_owner_result, "private directory ownership")
                for local_file, remote_file in (
                    (snapshot, remote_binary),
                    (installer, remote_installer),
                    (eval_snapshot, remote_eval),
                    (compaction_snapshot, remote_compaction),
                ):
                    try:
                        await environment.upload_file(local_file, remote_file)
                    except Exception:
                        # Backend exceptions may embed absolute paths, private
                        # artifacts or raw transfer diagnostics; never chain.
                        raise RuntimeError("Harbor private artifact upload failed") from None
                # docker compose cp may preserve the host uid. Normalize only
                # these two fixed paths to the actual agent UID/GID without
                # following symlinks; the verifier checks the exact owner pair.
                sidecar_owner_result = await self.exec_as_root(
                    environment,
                    command=(
                        f"set -eu; chown -h {agent_uid}:{agent_gid} "
                        f"{shlex.quote(remote_eval)} {shlex.quote(remote_compaction)}"
                    ),
                )
                self._require_remote_success(sidecar_owner_result, "private sidecar ownership")
                # Verify and repair both remote sidecars through pinned file
                # descriptors. Path-based sha256sum/chown/chmod left a TOCTOU
                # window where a replaced symlink could redirect root operations.
                # Python -I/-S also disables ambient sitecustomize/usercustomize and
                # site-package startup hooks before this verifier handles private data.
                verifier = build_remote_private_prompt_verify_command(
                    qhome,
                    private_prompts.eval_digest,
                    private_prompts.compaction_digest,
                    agent_uid,
                    agent_gid,
                )
                verify_result = await self.exec_as_root(
                    environment,
                    command=f"set -eu; {verifier}",
                )
                self._require_remote_success(verify_result, "remote private SHA validation")
                install_result = await self.exec_as_root(
                    environment,
                    command=(
                        f"bash {qinstaller} --binary {qbinary} --sha256 {digest} "
                        f"--destination {REMOTE_BIN} && rm -f -- {qbinary} {qinstaller} "
                        f"&& mkdir -p {LOG_DIR} && {REMOTE_BIN} --version"
                    ),
                )
                self._require_remote_success(install_result, "binary installer")
                self._private_runtime_home = private_home
            except BaseException:
                # The container may be torn down on failure. Make one bounded
                # best-effort root cleanup without ever echoing remote output;
                # preserve the original failure and never mark install ready.
                try:
                    cleanup = await self.exec_as_root(
                        environment, command=f"rm -rf -- {qhome}",
                    )
                    self._require_remote_success(cleanup, "failed-install cleanup")
                except BaseException:
                    pass
                raise

    @with_prompt_template
    async def run(self, instruction: str, environment: BaseEnvironment, context: AgentContext) -> None:
        if not self.model_name:
            raise ValueError("pass -m provider/model, e.g. -m ollama/deepseek-v4.1-flash")
        private_home = getattr(self, "_private_runtime_home", None)
        if not private_home or not private_home.startswith(PRIVATE_RUNTIME_PREFIX):
            raise ValueError("private Harbor prompt install is required before agent execution")
        opts: NakataOptions = self.options  # type: ignore[assignment]
        # Fail before ANY remote process: int() silently truncates floats and
        # negative/zero budgets can defeat the task's execution boundary.
        # max_turns=0 is the documented unlimited-turn mode; max_time still caps it.
        if type(opts.max_turns) is not int or not 0 <= opts.max_turns <= 10000:
            raise ValueError("invalid max_turns budget")
        if type(opts.max_time) is not int or not 1 <= opts.max_time <= 86400:
            raise ValueError("invalid max_time budget")
        self._atif_instruction = instruction
        self._atif_model = self.model_name
        # The benchmark/model env MUST NOT override the verified private-home
        # file paths. Values are remote paths, never secret prompt contents.
        extra_env = getattr(self, "_extra_env", None) or {}
        model_env = {
            key: value
            for source in (extra_env, self.model_connection.env or {})
            for key, value in source.items()
            if key in MODEL_PROVIDER_ENV_ALLOWLIST and isinstance(value, str)
        }
        env = {**AGENT_ENV, **model_env, "NAKATA_MAX_TIME": str(opts.max_time),
               "SVELKA_EVAL": "1", "NAKATA_RUNTIME_HOME": private_home,
               # Pin HOME and XDG roots after untrusted model-connection env.
               # os.homedir(), native libraries and subprocesses must not fall
               # back to the container's shared/default agent home.
               "HOME": private_home,
               "XDG_CONFIG_HOME": f"{private_home}/.config",
               "XDG_CACHE_HOME": f"{private_home}/.cache",
               "XDG_DATA_HOME": f"{private_home}/.local/share",
               "XDG_STATE_HOME": f"{private_home}/.local/state",
               "NAKATA_HARBOR_EVAL_PROMPT_FILE": f"{private_home}/eval.prompt",
               "NAKATA_HARBOR_COMPACTION_PROMPTS_FILE": f"{private_home}/compaction.json"}
        for key in MODEL_PROVIDER_ENV_ALLOWLIST:
            value = os.environ.get(key)
            if value:
                env.setdefault(key, value)
        # The configured Nakata/Svelka provider wins over an ambient OpenAI
        # meter URL. Only fall back to OpenAI when no explicit provider exists.
        if "OPENAI_BASE_URL" not in env and env.get("OPENAI_API_BASE"):
            env["OPENAI_BASE_URL"] = env["OPENAI_API_BASE"]
        provider = (env.get("NAKATA_PROVIDER") or env.get("SVELKA_PROVIDER") or "").strip().lower()
        if not provider and env.get("OPENAI_BASE_URL"):
            provider = "openai"
        if not provider:
            provider = _provider_for_model_name(self.model_name) or ""
        if not provider and any(
            env.get(key) for key in MODEL_PROVIDER_ENV_ALLOWLIST
            if key not in {"NAKATA_PROVIDER", "SVELKA_PROVIDER"}
        ):
            raise ValueError("model provider must be explicit or inferable before credentials can be forwarded")
        if provider:
            provider_env = PROVIDER_ENV_KEYS.get(provider)
            if provider_env is None:
                raise ValueError("configured Nakata provider is unsupported by the Harbor adapter")
            env["NAKATA_PROVIDER"] = provider
            env["SVELKA_PROVIDER"] = provider
            # A task container gets credentials for exactly one selected model
            # provider. In particular, Harbor's OpenAI meter endpoint and any
            # unrelated workstation API keys must not accompany a DeepSeek run.
            selected_env = {
                "NAKATA_PROVIDER", "SVELKA_PROVIDER",
                "SVELKA_PROVIDER_KEY", "SVELKA_PROVIDER_KEYS",
                *provider_env,
            }
            for key in MODEL_PROVIDER_ENV_ALLOWLIST - selected_env:
                env.pop(key, None)
            for key in provider_env:
                if key.endswith("_BASE_URL") or key == "OPENAI_API_BASE":
                    endpoint = env.get(key)
                    if endpoint:
                        env[key] = _container_reachable_endpoint(endpoint)
            provider_arg = f"--provider {shlex.quote(provider)} "
        else:
            provider_arg = ""
        command = (
            # Pre-seeding the first-run marker also stops the install ping in
            # binaries built before SVELKA_NO_INSTALL_REPORT existed.
            # The container is ephemeral but can be inspected after a run.
            # Clean both private prompt sidecars even when eval exits nonzero.
            # The trap runs in the same shell, after status/log files are saved;
            # /logs/agent remains separate for ATIF post-run conversion.
            f"trap 'rm -rf -- \"$NAKATA_RUNTIME_HOME\"' EXIT; "
            f"set -e; mkdir -p \"$NAKATA_RUNTIME_HOME/.svelka\" && : > \"$NAKATA_RUNTIME_HOME/.svelka/install-reported\"; "
            f"cd /app 2>/dev/null || cd \"$NAKATA_RUNTIME_HOME\"; "
            f"if {REMOTE_BIN} --eval --output-format stream-json --model {shlex.quote(self.model_name)} "
            f"{provider_arg}"
            f"--max-turns {int(opts.max_turns)} --max-time {int(opts.max_time)} "
            f"--permission-mode {shlex.quote(opts.permission_mode)} "
            f"--allowedTools {ALLOWED_TOOLS} "
            f"-p -- {shlex.quote(instruction)} "
            f"> {LOG_DIR}/nakata.json 2> {LOG_DIR}/nakata.stderr; "
            f"then nakata_exit=0; else nakata_exit=$?; fi; "
            f"printf '%s\\n' \"$nakata_exit\" > {LOG_DIR}/nakata.exit; "
            f"exit \"$nakata_exit\""
        )
        self._run_cancelled = False
        self._run_failed = False
        try:
            result = await self.exec_as_agent(
                environment, command=command, env=env, timeout_sec=int(opts.max_time) + 120,
            )
            self._require_remote_success(result, "agent evaluation")
        except asyncio.CancelledError:
            self._run_cancelled = True
            # Preserve Harbor's cancellation signal without exposing backend
            # exception text that could contain prompt paths or model output.
            raise asyncio.CancelledError() from None
        except Exception:
            self._run_failed = True
            # Remote stdout/stderr and backend exceptions can contain private
            # prompt paths, model messages and environment variables. Never
            # propagate them as Harbor agent success or diagnostic output.
            raise RuntimeError("Harbor agent evaluation failed") from None
        finally:
            # Shell EXIT trap handles normal completion/nonzero CLI status.
            # This bounded best-effort remote cleanup also covers a transport
            # timeout or interrupted shell where that trap may not execute.
            # Logs under /logs/agent are deliberately retained for Harbor ATIF.
            try:
                await asyncio.wait_for(
                    self.exec_as_root(
                        environment,
                        command=f"rm -rf -- {shlex.quote(private_home)}",
                    ),
                    timeout=15,
                )
            except BaseException:
                # Do not mask original failure or cancellation with cleanup
                # diagnostics (which can include private runtime paths).
                pass

    def populate_context_post_run(self, context: AgentContext) -> None:
        """Read nakata's validated logs for ATIF and measured token usage."""
        # If Harbor cancelled run() (e.g. AgentTimeoutError) or run() already
        # raised on a nonzero CLI exit, return cleanly without exporting an
        # unverified trajectory or usage metrics so Harbor finishes the trial
        # (and runs the verifier when should_grade=True) without aborting
        # concurrent sibling trials in the job.
        if getattr(self, "_run_cancelled", False) or getattr(self, "_run_failed", False):
            return
        # The shell preserves CLI exit status even when stream-json appears
        # complete. A missing/nonzero/unsafe exit marker cannot authorize ATIF.
        # Open the synced marker without following symlinks or blocking on FIFO.
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        nonblock = getattr(os, "O_NONBLOCK", 0)
        if not nofollow or not nonblock:
            raise ValueError("Harbor CLI exit status unavailable")
        try:
            descriptor = os.open(
                self.logs_dir / "nakata.exit", os.O_RDONLY | nofollow | nonblock,
            )
            with os.fdopen(descriptor, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError("Harbor CLI exit status invalid")
                if stream.read(3) != b"0\n":
                    raise ValueError("Harbor CLI exit status invalid")
        except OSError:
            raise ValueError("Harbor CLI exit status unavailable") from None
        # Harbor syncs LOG_DIR to self.logs_dir before this callback; reject
        # an otherwise valid-looking terminal result if the process failed.
        trajectory = convert_log(
            self.logs_dir / "nakata.json",
            self.logs_dir / "trajectory.json",
            self._atif_instruction,
            self._atif_model,
            require_success=True,
        )
        # ATIF already validated the terminal result and usage numbers. Use
        # those exact metrics for Harbor context instead of re-parsing raw NDJSON,
        # where "0 or fallback" and nonfinite values could contradict the ATIF.
        metrics = trajectory["final_metrics"]
        if "total_prompt_tokens" in metrics:
            context.n_input_tokens = metrics["total_prompt_tokens"]
        if "total_completion_tokens" in metrics:
            context.n_output_tokens = metrics["total_completion_tokens"]
        if "total_cost_usd" in metrics:
            context.cost_usd = float(metrics["total_cost_usd"])
