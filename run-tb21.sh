#!/usr/bin/env bash
# Reproducible Harbor 0.27.0 / Terminal-Bench 2.1 runner for closed-source Nakata ELF builds.
# Verifies ELF SHA-256 + provenance before execution and validates official ATIF-v1.8 outputs after.
set -euo pipefail

BINARY=""
DATASET=""
MODEL=""
TASKS=""
CONCURRENCY="2"
MAX_TIME="3600"
OUT_DIR=""
DRY_RUN="0"
HARBOR_BIN="${HARBOR_BIN:-harbor}"
HARBOR_PYTHON="${NAKATA_HARBOR_PYTHON:-$HOME/.local/share/uv/tools/harbor/bin/python}"
AGENT_ENV_ARGS=()

usage() {
  cat <<'EOF'
Usage: run-tb21.sh --binary <ELF> --dataset <TB21_DIR> --model <provider/model> --out <OUT_DIR> [options]

Options:
  --binary <path>       Audited closed-source Linux x64 glibc ELF (with sibling .provenance.json)
  --dataset <path>      Local Terminal-Bench 2.1 dataset directory
  --model <slug>        Model slug (e.g. deepseek/deepseek-v4.1-flash, openai/gpt-5, anthropic/claude-sonnet-4-5)
  --tasks <csv>         Comma-separated Terminal-Bench task names (optional; runs full dataset if omitted)
  --concurrency <n>     Harbor concurrent trials (default: 2)
  --max-time <sec>      Nakata internal wall-clock budget in seconds (default: 3600; Harbor enforces task timeout)
  --ae <KEY=VAL>        Forward provider env variable into Harbor agent container (repeatable)
  --out <dir>           Output directory for Harbor job results
  --dry-run             Verify ELF provenance and print command without executing Harbor
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --dataset) DATASET="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --tasks) TASKS="$2"; shift 2 ;;
    --concurrency) CONCURRENCY="$2"; shift 2 ;;
    --max-time) MAX_TIME="$2"; shift 2 ;;
    --ae) AGENT_ENV_ARGS+=(--ae "$2"); shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$BINARY" ] && [ -n "$DATASET" ] && [ -n "$MODEL" ] && [ -n "$OUT_DIR" ] || {
  echo "error: --binary, --dataset, --model, and --out are required" >&2
  usage >&2
  exit 2
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
[ -d "$DATASET" ] || { echo "error: dataset directory not found: $DATASET" >&2; exit 2; }

python3 "$SCRIPT_DIR/validators/verify_elf.py" "$BINARY"

CMD=(
  "$HARBOR_BIN" run
  -p "$DATASET"
  -a nakata_tb_agent:NakataAgent
  -m "$MODEL"
  --ak "max_time=$MAX_TIME"
  -k 1
  -n "$CONCURRENCY"
  -o "$OUT_DIR"
)

if [ -n "$TASKS" ]; then
  IFS=',' read -r -a TASK_LIST <<< "$TASKS"
  for task in "${TASK_LIST[@]}"; do
    trimmed="$(printf '%s' "$task" | xargs)"
    [ -n "$trimmed" ] && CMD+=(-i "$trimmed")
  done
fi

if [ "${#AGENT_ENV_ARGS[@]}" -gt 0 ]; then
  CMD+=("${AGENT_ENV_ARGS[@]}")
fi

if [ "$DRY_RUN" = "1" ]; then
  printf 'dry-run OK:'
  for arg in "${CMD[@]}"; do
    case "$arg" in
      *KEY=*|*TOKEN=*) printf ' %s' "${arg%%=*}=<REDACTED>" ;;
      *) printf ' %q' "$arg" ;;
    esac
  done
  printf '\n'
  exit 0
fi

export PYTHONPATH="$SCRIPT_DIR/adapters${PYTHONPATH:+:$PYTHONPATH}"
export NAKATA_TB_BINARY="$BINARY"

"${CMD[@]}"

if [ -x "$HARBOR_PYTHON" ] && [ -f "$SCRIPT_DIR/validators/validate_atif_official.py" ]; then
  echo "=== Validating ATIF-v1.8 trajectories ==="
  validated=0
  while IFS= read -r -d '' traj; do
    "$HARBOR_PYTHON" "$SCRIPT_DIR/validators/validate_atif_official.py" "$traj"
    validated=$((validated + 1))
  done < <(find "$OUT_DIR" -name trajectory.json -print0)
  echo "ATIF-v1.8 trajectories validated: $validated"
fi
