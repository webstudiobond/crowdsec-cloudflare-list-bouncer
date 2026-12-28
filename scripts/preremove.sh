#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

SERVICE_NAME="crowdsec-cloudflare-list-bouncer.service"
SYSTEMD_RUN_DIR="${SYSTEMD_RUN_DIR:-/run/systemd/system}"

die() {
  local message
  message="${1:-Unexpected failure}"
  printf "Error: %s\n" "${message}" >&2
  exit 1
}

warn() {
  printf "Warning: %s\n" "$1" >&2
}

usage() {
  printf "Usage: %s [OPTIONS] [ACTION] [NEW_VERSION]\n" "$0"
  printf "Pre-removal service de-registration for crowdsec-cloudflare-list-bouncer.\n"
  printf "Options:\n"
  printf "  -h, --help      Display usage instructions\n"
  printf "Actions:\n"
  printf "  remove          Stop and disable the service\n"
  printf "  upgrade         Keep the service running until the new version is configured\n"
  printf "  failed-upgrade  Keep the service running while the old version is restored\n"
}

cleanup() {
  trap - EXIT INT TERM
}

check_systemd_active() {
  local active
  active="no"
  test -d "${SYSTEMD_RUN_DIR}" && command -v systemctl >/dev/null 2>&1 && active="yes"
  printf "%s" "${active}"
}

stop_unit() {
  local unit
  local state
  unit="$1"
  state="$(systemctl is-active "${unit}" 2>/dev/null || true)"
  case "${state}" in
  active | activating | reloading | deactivating)
    systemctl stop "${unit}" >/dev/null 2>&1 || warn "${unit} could not be stopped"
    ;;
  *)
    ;;
  esac
}

disable_unit() {
  local unit
  unit="$1"
  if systemctl is-enabled --quiet "${unit}" 2>/dev/null; then
    systemctl disable "${unit}" >/dev/null 2>&1 || warn "${unit} could not be disabled"
  fi
}

stop_and_disable_service() {
  local systemd_state
  systemd_state="$(check_systemd_active)"
  case "${systemd_state}" in
  yes)
    stop_unit "${SERVICE_NAME}"
    disable_unit "${SERVICE_NAME}"
    ;;
  *)
    ;;
  esac
}

main() {
  case "${TRACE:-0}" in
  1)
    set -x
    ;;
  *)
    ;;
  esac

  local first_arg
  first_arg="${1:-}"

  case "${first_arg}" in
  -h | --help)
    usage
    cleanup
    return 0
    ;;
  upgrade | failed-upgrade | [1-9]*)
    ;;
  0 | "" | remove | deconfigure)
    stop_and_disable_service
    ;;
  *)
    die "Invalid argument: ${first_arg}"
    ;;
  esac

  cleanup
  return 0
}

case "${BASH_SOURCE[0]}" in
"${0}" | "${BASH_SOURCE_OVERRIDE:-}")
  trap cleanup EXIT INT TERM
  main "$@"
  ;;
*)
  ;;
esac
