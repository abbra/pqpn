#!/usr/bin/env bash
# local-ci.sh — run the CI pipeline locally, mirroring .github/workflows/ci.yml
# and .github/workflows/docs.yml.
#
# Adapted from kuipa's contrib/ci/local-ci.sh.
#
# Usage:
#   ./contrib/ci/local-ci.sh all                 # run all CI jobs
#   ./contrib/ci/local-ci.sh build fmt clippy    # run specific jobs
#   ./contrib/ci/local-ci.sh --list              # print available job names
#   ./contrib/ci/local-ci.sh --no-color all      # disable ANSI colours
#   ./contrib/ci/local-ci.sh --offline all       # pass --offline to cargo
#   ./contrib/ci/local-ci.sh --valgrind test     # run tests under Valgrind
#   CARGO_TARGET_DIR=/tmp/pqpn-target ./contrib/ci/local-ci.sh all

# Require bash 4+
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
    echo "error: bash 4 or later is required (you have ${BASH_VERSION:-unknown})" >&2
    exit 1
fi

set -euo pipefail

# ── Colour helpers ──────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# NO_COLOR env var baseline (flags may override below).
if [[ "${NO_COLOR:-}" == "1" ]]; then
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

# ── Flag parsing ─────────────────────────────────────────────────────────────
VALGRIND=0
NO_DEPS=0
CARGO_EXTRA_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-color)
            RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
            shift ;;
        --valgrind)
            VALGRIND=1
            shift ;;
        --no-deps)
            NO_DEPS=1
            shift ;;
        --offline)
            CARGO_EXTRA_ARGS+=(--offline)
            shift ;;
        *) break ;;
    esac
done

# ── Locate repo root ────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ ! -f "$REPO_ROOT/Cargo.toml" ]]; then
    echo "error: must be run from the repository root (Cargo.toml not found)" >&2
    exit 1
fi

cd "$REPO_ROOT"

# ── Optional isolated target directory ──────────────────────────────────────
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    export CARGO_TARGET_DIR
    echo -e "${CYAN}Using CARGO_TARGET_DIR=${CARGO_TARGET_DIR}${NC}"
fi

export CARGO_TERM_COLOR=always

# The minimum supported Rust version, from the workspace manifest.
MSRV="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml | head -1)"

# ── Tool detection ───────────────────────────────────────────────────────────

has_cargo=0
has_rustfmt=0
has_clippy=0
has_valgrind=0
has_actionlint=0
has_yamllint=0
has_cmake=0
has_ninja=0
has_nm_deps=0
has_python3=0
has_scdoc=0
has_mdbook=0
has_mdbook_mermaid=0
has_msrv=0

detect_tools() {
    echo -e "${BOLD}${CYAN}Tool availability check:${NC}"

    if command -v cargo >/dev/null 2>&1; then
        has_cargo=1
        echo -e "  ${GREEN}✓${NC} cargo $(cargo --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} cargo (install from https://rustup.rs/ or your distribution)"
    fi

    if cargo fmt --version >/dev/null 2>&1; then
        has_rustfmt=1
        echo -e "  ${GREEN}✓${NC} rustfmt $(cargo fmt --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} rustfmt (install with: rustup component add rustfmt)"
    fi

    if cargo clippy --version >/dev/null 2>&1; then
        has_clippy=1
        echo -e "  ${GREEN}✓${NC} clippy $(cargo clippy --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} clippy (install with: rustup component add clippy)"
    fi

    if command -v valgrind >/dev/null 2>&1; then
        has_valgrind=1
        echo -e "  ${GREEN}✓${NC} valgrind $(valgrind --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} valgrind (optional, needed for --valgrind flag)"
    fi

    if command -v actionlint >/dev/null 2>&1; then
        has_actionlint=1
        echo -e "  ${GREEN}✓${NC} actionlint $(actionlint --version | head -1)"
    else
        echo -e "  ${YELLOW}○${NC} actionlint (optional, for workflow validation)"
    fi

    if command -v yamllint >/dev/null 2>&1; then
        has_yamllint=1
        echo -e "  ${GREEN}✓${NC} yamllint $(yamllint --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} yamllint (optional, for workflow validation)"
    fi

    if command -v cmake >/dev/null 2>&1; then
        has_cmake=1
    fi
    if command -v ninja >/dev/null 2>&1; then
        has_ninja=1
    fi
    if command -v pkg-config >/dev/null 2>&1 \
        && pkg-config --exists libnm gtk4 gtk+-3.0 2>/dev/null; then
        has_nm_deps=1
    fi
    if [[ $has_cmake -eq 1 && $has_ninja -eq 1 && $has_nm_deps -eq 1 ]]; then
        echo -e "  ${GREEN}✓${NC} cmake, ninja, libnm, gtk3, gtk4 (nm-plugin)"
    else
        echo -e "  ${YELLOW}○${NC} nm-plugin build deps (optional; install cmake ninja-build NetworkManager-libnm-devel gtk3-devel gtk4-devel)"
    fi

    if command -v python3 >/dev/null 2>&1; then
        has_python3=1
        echo -e "  ${GREEN}✓${NC} python3 $(python3 --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} python3 (optional, for nm-plugin and desktop-test)"
    fi

    if command -v scdoc >/dev/null 2>&1; then
        has_scdoc=1
        echo -e "  ${GREEN}✓${NC} scdoc $(scdoc --version 2>/dev/null | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} scdoc (optional, for man pages; install your distribution's scdoc package)"
    fi

    if command -v mdbook >/dev/null 2>&1; then
        has_mdbook=1
        echo -e "  ${GREEN}✓${NC} mdbook $(mdbook --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} mdbook (optional, for docs; cargo install mdbook)"
    fi

    if command -v mdbook-mermaid >/dev/null 2>&1; then
        has_mdbook_mermaid=1
        echo -e "  ${GREEN}✓${NC} mdbook-mermaid (found)"
    else
        echo -e "  ${YELLOW}○${NC} mdbook-mermaid (optional, for diagrams in docs; cargo install mdbook-mermaid)"
    fi

    if [[ -n "$MSRV" ]] && command -v rustup >/dev/null 2>&1 \
        && rustup run "$MSRV" cargo --version >/dev/null 2>&1; then
        has_msrv=1
        echo -e "  ${GREEN}✓${NC} Rust $MSRV toolchain (msrv)"
    else
        echo -e "  ${YELLOW}○${NC} Rust ${MSRV:-?} toolchain (optional, needed for msrv; rustup toolchain install $MSRV)"
    fi

    echo ""
}

# Run tool detection unless --list or --help
if [[ "${1:-}" != "--list" && "${1:-}" != "--help" && "${1:-}" != "-h" && $# -gt 0 ]]; then
    detect_tools
fi

# ── Valgrind setup ───────────────────────────────────────────────────────────
if [[ "$VALGRIND" == "1" ]]; then
    if [[ $has_valgrind -eq 0 ]]; then
        echo "error: --valgrind requested but valgrind is not installed" >&2
        exit 1
    fi
    _VALGRIND_OPTS="--error-exitcode=1 --leak-check=full --show-leak-kinds=all"
    _TARGET_TRIPLE=$(rustc --print host-tuple)
    _TARGET_RUNNER_VAR="CARGO_TARGET_$(printf '%s' "$_TARGET_TRIPLE" | tr '[:lower:]-' '[:upper:]_')_RUNNER"
    export "${_TARGET_RUNNER_VAR}=valgrind ${_VALGRIND_OPTS}"
    echo -e "${CYAN}Valgrind enabled (${_TARGET_TRIPLE}) — Rust test binaries will run under valgrind${NC}"
    unset _VALGRIND_OPTS _TARGET_TRIPLE _TARGET_RUNNER_VAR
fi

# ── Job tracking ────────────────────────────────────────────────────────────
declare -A JOB_STATUS=()
declare -A JOB_SECS=()
declare -A SKIP_NOTE=()
FAILED_JOBS=()
SKIP_RC=75
SKIP_REASON=""
skip_job() {
    SKIP_REASON="$1"
    warn "$1"
    return $SKIP_RC
}

# Mirrors .github/workflows/ci.yml plus .github/workflows/docs.yml.
ALL_JOBS=(build fmt lint-workflows deps clippy test desktop-test browser-test nm-plugin docs)
# Opt-in jobs: not part of 'all' (need extra toolchains or userns).
EXTRA_JOBS=(msrv bench cli-e2e fronting-e2e android)

# Job dependencies — mirrors the 'needs:' fields in .github/workflows/ci.yml.
declare -A JOB_DEPS=(
    [clippy]="build"
    [test]="build"
    [desktop-test]="build"
    [bench]="build"
    [cli-e2e]="build"
    [fronting-e2e]="build"
)

# ── Utilities ───────────────────────────────────────────────────────────────
step() { echo -e "\n${BOLD}${BLUE}▶ $*${NC}"; }
ok()   { echo -e "${GREEN}✔  $*${NC}"; }
fail() { echo -e "${RED}✘  $*${NC}"; }
warn() { echo -e "${YELLOW}!  $*${NC}"; }

run_job() {
    local name="$1"
    shift

    if [[ "$NO_DEPS" == "0" ]]; then
        local dep
        for dep in ${JOB_DEPS[$name]:-}; do
            if [[ -z "${JOB_STATUS[$dep]:-}" ]]; then
                dispatch_job "$dep"
            fi
            if [[ "${JOB_STATUS[$dep]}" != "PASS" ]]; then
                JOB_STATUS[$name]="SKIP"
                warn "[$name] skipped — '$dep' did not pass"
                return 0
            fi
        done
    fi

    local t0; t0=$(date +%s)
    step "[$name]"
    local _rc=0
    "$@" || _rc=$?
    local t1; t1=$(date +%s)
    JOB_SECS[$name]=$((t1 - t0))
    if [[ $_rc -eq 0 ]]; then
        JOB_STATUS[$name]="PASS"
        ok "[$name] passed (${JOB_SECS[$name]}s)"
    elif [[ $_rc -eq $SKIP_RC ]]; then
        JOB_STATUS[$name]="SKIP"
        SKIP_NOTE[$name]="${SKIP_REASON:-not runnable}"
    else
        JOB_STATUS[$name]="FAIL"
        FAILED_JOBS+=("$name")
        fail "[$name] FAILED (${JOB_SECS[$name]}s)"
    fi
    SKIP_REASON=""
}

# ── Individual job implementations ──────────────────────────────────────────

require_cargo() {
    if [[ $has_cargo -eq 0 ]]; then
        fail "cargo is required but not found"
        return 1
    fi
}

job_build() {
    require_cargo || return 1

    echo "Building workspace…"
    cargo build "${CARGO_EXTRA_ARGS[@]}" --workspace
}

job_fmt() {
    require_cargo || return 1
    if [[ $has_rustfmt -eq 0 ]]; then
        fail "rustfmt is required (install with: rustup component add rustfmt)"
        return 1
    fi

    echo "Checking formatting…"
    cargo fmt --all -- --check
}

job_lint_workflows() {
    echo "Validating GitHub Actions workflow files…"

    local workflows=()
    while IFS= read -r -d '' f; do
        workflows+=("$f")
    done < <(find .github/workflows -name '*.yml' -print0 2>/dev/null)

    if [[ ${#workflows[@]} -eq 0 ]]; then
        warn "No workflow files found in .github/workflows/"
        return 0
    fi

    echo "Found ${#workflows[@]} workflow file(s)"

    if [[ $has_actionlint -eq 1 ]]; then
        echo "Using actionlint…"
        actionlint "${workflows[@]}" || return 1
    fi

    if [[ $has_yamllint -eq 1 ]]; then
        echo "Using yamllint…"
        yamllint -d "{extends: relaxed, rules: {line-length: {max: 140}}}" .github/workflows \
            || return 1
        return 0
    fi

    if [[ $has_actionlint -eq 1 ]]; then
        return 0
    fi

    skip_job "neither actionlint nor yamllint is installed"
    return $SKIP_RC
}

# Mirrors the 'deps' job in .github/workflows/ci.yml: reject RustCrypto
# primitives and upstream crates.io ring (BoringSSL); all cryptography must
# come from system OpenSSL via native-ossl / shims/ring.
job_deps() {
    require_cargo || return 1

    echo "Checking active dependency graph for forbidden non-OpenSSL crypto crates…"
    local forbidden='^(aws-lc-rs|aead|aes|aes-gcm|aes-gcm-siv|chacha20|chacha20poly1305'
    forbidden+='|ml-kem|ml-dsa|slh-dsa|sha2|sha3|hkdf|hmac|digest'
    forbidden+='|p256|p384|p521|ed25519-dalek|x25519-dalek|curve25519-dalek|rsa) '
    if cargo tree "${CARGO_EXTRA_ARGS[@]}" --workspace --locked --prefix none --format '{p}' \
        | grep -E "$forbidden"; then
        fail "Forbidden non-OpenSSL crypto crate found in active dependency graph"
        return 1
    fi

    if awk '/^\[\[package\]\]/{p=""} /^name = "(ring|sha1|md-5)"$/{p=$3} /^source = / && p!=""{print p, $0; exit 1}' Cargo.lock; then
        echo "OK: all cryptography comes from OpenSSL (native-ossl / shims/{ring,md-5,sha1})"
    else
        fail "Upstream crates.io ring/sha1/md-5 found in Cargo.lock; use OpenSSL shims"
        return 1
    fi
}

job_clippy() {
    require_cargo || return 1
    if [[ $has_clippy -eq 0 ]]; then
        fail "clippy is required (install with: rustup component add clippy)"
        return 1
    fi

    echo "Running Clippy…"
    cargo clippy "${CARGO_EXTRA_ARGS[@]}" --workspace --lib --bins -- -D warnings || return 1

    echo "Checking for zero clippy suppressions in crates/…"
    if grep -rn 'allow(clippy::' crates/; then
        fail "clippy:: suppression found in crates/"
        return 1
    fi
}

job_test() {
    require_cargo || return 1

    echo "Running workspace unit and integration tests…"
    cargo test "${CARGO_EXTRA_ARGS[@]}" --workspace --lib --bins
}

job_nm_plugin() {
    if [[ $has_cmake -eq 0 || $has_ninja -eq 0 || $has_nm_deps -eq 0 ]]; then
        skip_job "nm-plugin requires cmake, ninja, libnm, gtk3, and gtk4 development packages"
        return $SKIP_RC
    fi

    echo "Building GTK3 and GTK4 libnm plugins…"
    cmake -S nm-plugin -B nm-plugin/build -G Ninja -DCMAKE_INSTALL_PREFIX=/usr || return 1
    cmake --build nm-plugin/build || return 1

    if [[ $has_python3 -eq 1 ]] && python3 -c "import gi; gi.require_version('NM', '1.0')" 2>/dev/null; then
        echo "Running nm-plugin verification tests…"
        python3 nm-plugin/test_plugin.py -v || return 1
    else
        warn "python3 PyGObject/NM typelib not available — skipping nm-plugin/test_plugin.py"
    fi
}

job_docs() {
    if [[ $has_scdoc -eq 0 && $has_mdbook -eq 0 ]]; then
        skip_job "neither scdoc nor mdbook found (install scdoc and/or cargo install mdbook mdbook-mermaid)"
        return $SKIP_RC
    fi

    if [[ $has_scdoc -eq 1 ]]; then
        echo "Compiling the man pages…"
        local out
        out=$(mktemp -d)
        local page
        for page in docs/man/*.scd; do
            scdoc < "$page" > "$out/$(basename "${page%.scd}")" || { rm -rf "$out"; return 1; }
        done
        if command -v man >/dev/null 2>&1; then
            for page in "$out"/*; do
                MANWIDTH=80 man -l "$page" > /dev/null || { rm -rf "$out"; return 1; }
            done
        else
            warn "man not found — rendering the compiled pages is skipped"
        fi
        rm -rf "$out"
    else
        warn "scdoc not found — skipping the man pages (install your distribution's scdoc package)"
    fi

    if [[ $has_mdbook -eq 0 ]]; then
        warn "mdbook not found — skipping the book (install with: cargo install mdbook)"
        return 0
    fi
    if [[ $has_mdbook_mermaid -eq 0 ]]; then
        warn "mdbook-mermaid not found — diagrams may not render (install with: cargo install mdbook-mermaid)"
    fi

    echo "Building the documentation book…"
    mdbook build docs
}

job_msrv() {
    if [[ $has_msrv -eq 0 ]]; then
        fail "msrv requires the Rust ${MSRV:-?} toolchain (rustup toolchain install ${MSRV:-})"
        return 1
    fi

    echo "Building with Rust ${MSRV}…"
    rustup run "$MSRV" cargo build "${CARGO_EXTRA_ARGS[@]}" --workspace --lib --bins
}

job_bench() {
    require_cargo || return 1

    echo "Compiling criterion benchmarks…"
    cargo test "${CARGO_EXTRA_ARGS[@]}" --workspace --benches --no-run
}

job_desktop_test() {
    if [[ $has_python3 -eq 0 ]]; then
        skip_job "python3 is required for desktop-test"
        return $SKIP_RC
    fi

    echo "Running desktop editor tests…"
    python3 -m unittest discover -s desktop/tests -v
}

job_browser_test() {
    if ! command -v node >/dev/null 2>&1; then
        skip_job "node is required for browser-test"
        return $SKIP_RC
    fi

    echo "Running browser extension tests…"
    node --test browser/tests/*.test.mjs browser/background.test.cjs
}

job_cli_e2e() {
    require_cargo || return 1
    local bin="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/pqpn"
    if [[ ! -x "$bin" ]]; then
        fail "pqpn binary not found at $bin (run 'build' first)"
        return 1
    fi

    echo "Running CLI setup_flow end-to-end test…"
    BIN="$bin" sh crates/pqpn-cli/tests/setup_flow.sh
}

job_fronting_e2e() {
    if ! command -v podman >/dev/null 2>&1; then
        skip_job "fronting-e2e requires podman"
        return $SKIP_RC
    fi
    local bin="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/pqpn"
    if [[ ! -x "$bin" ]]; then
        fail "release pqpn not found at $bin (run 'cargo build --release -p pqpn-cli')"
        return 1
    fi

    echo "Running the fronting-proxy examples in podman…"
    BIN="$bin" IDLE_SECS="${IDLE_SECS:-70}" sh crates/pqpn-cli/tests/fronting_proxy_e2e.sh
}

job_android() {
    if ! command -v podman >/dev/null 2>&1; then
        skip_job "android requires podman"
        return $SKIP_RC
    fi

    echo "Building the release APK in a container…"
    ./contrib/ci/android-build.sh release
}

dispatch_job() {
    case "$1" in
        build)          run_job build          job_build ;;
        fmt)            run_job fmt            job_fmt ;;
        lint-workflows) run_job lint-workflows job_lint_workflows ;;
        deps)           run_job deps           job_deps ;;
        clippy)         run_job clippy         job_clippy ;;
        test)           run_job test           job_test ;;
        nm-plugin)      run_job nm-plugin      job_nm_plugin ;;
        docs)           run_job docs           job_docs ;;
        msrv)           run_job msrv           job_msrv ;;
        bench)          run_job bench          job_bench ;;
        desktop-test)   run_job desktop-test   job_desktop_test ;;
        browser-test)   run_job browser-test   job_browser_test ;;
        cli-e2e)        run_job cli-e2e        job_cli_e2e ;;
        fronting-e2e)   run_job fronting-e2e   job_fronting_e2e ;;
        android)        run_job android        job_android ;;
        *)
            echo "Unknown job: $1" >&2
            echo "Run '$0 --list' for available jobs." >&2
            exit 1
            ;;
    esac
}

# ── Summary ──────────────────────────────────────────────────────────────────
print_summary() {
    local total_start="$1"
    local total_end; total_end=$(date +%s)

    echo
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}CI Summary${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    local display_jobs=("${ALL_JOBS[@]}")
    local all_jobs_str=" ${ALL_JOBS[*]} "
    local job
    for job in "${REQUESTED_JOBS[@]}"; do
        [[ "$all_jobs_str" == *" $job "* ]] || display_jobs+=("$job")
    done

    for job in "${display_jobs[@]}"; do
        local status="${JOB_STATUS[$job]:-}"
        [[ -z "$status" ]] && continue
        local secs="${JOB_SECS[$job]:-0}"
        if [[ "$status" == "PASS" ]]; then
            printf "  ${GREEN}%-20s PASS${NC}  (%ds)\n" "$job" "$secs"
        elif [[ "$status" == "FAIL" ]]; then
            printf "  ${RED}%-20s FAIL${NC}  (%ds)\n" "$job" "$secs"
        elif [[ -n "${SKIP_NOTE[$job]:-}" ]]; then
            printf "  ${YELLOW}%-20s SKIP${NC}  (%s)\n" "$job" "${SKIP_NOTE[$job]}"
        else
            printf "  ${YELLOW}%-20s SKIP${NC}  (dep failed)\n" "$job"
        fi
    done

    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "Total time: $((total_end - total_start))s"

    if [[ ${#FAILED_JOBS[@]} -gt 0 ]]; then
        echo -e "${RED}${BOLD}FAILED: ${FAILED_JOBS[*]}${NC}"
        return 1
    else
        echo -e "${GREEN}${BOLD}All jobs passed.${NC}"
        return 0
    fi
}

# ── Help ─────────────────────────────────────────────────────────────────────
print_help() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <job> [job ...]

Run CI jobs locally, mirroring .github/workflows/ci.yml and docs.yml.

Special targets:
  all          Run every default CI job in order

Available jobs:
$(printf '  %s\n' "${ALL_JOBS[@]}")

Opt-in jobs (not run by 'all'):
  msrv         Build the workspace with the minimum supported Rust
               (${MSRV:-see Cargo.toml}); needs that toolchain via rustup
  bench        Compile criterion benchmark targets
  cli-e2e      Run crates/pqpn-cli/tests/setup_flow.sh against the debug binary
  fronting-e2e Run the fronting-proxy examples in podman (needs podman and a release build)
  android      Build the Android release APK (both ABIs) in a podman
               container (contrib/android/Containerfile)

Options:
  --list         Print available job names and exit
  --no-color     Disable ANSI colour output (also: NO_COLOR=1)
  --no-deps      Skip prerequisite checks and auto-runs (useful in CI)
  --offline      Pass --offline to Cargo commands
  --valgrind     Run Rust test binaries under Valgrind (test job)

Environment:
  CARGO_TARGET_DIR    Redirect Cargo build output to an isolated directory.
  NO_COLOR            Set to 1 to disable ANSI colour output.

Examples:
  $(basename "$0") all
  $(basename "$0") build fmt clippy test
  $(basename "$0") --no-color --offline all
  $(basename "$0") desktop-test nm-plugin
  CARGO_TARGET_DIR=/tmp/pqpn-target $(basename "$0") all
EOF
}

# ── Entry point ──────────────────────────────────────────────────────────────
if [[ $# -eq 0 ]]; then
    print_help
    exit 0
fi

if [[ "${1:-}" == "--list" ]]; then
    printf '%s\n' all "${ALL_JOBS[@]}" "${EXTRA_JOBS[@]}"
    exit 0
fi

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    print_help
    exit 0
fi

# Determine which jobs to run; 'all' expands to every default job in order.
REQUESTED_JOBS=()
for arg in "$@"; do
    if [[ "$arg" == "all" ]]; then
        REQUESTED_JOBS+=("${ALL_JOBS[@]}")
    else
        REQUESTED_JOBS+=("$arg")
    fi
done

T0=$(date +%s)

for job in "${REQUESTED_JOBS[@]}"; do
    dispatch_job "$job"
done

print_summary "$T0"
