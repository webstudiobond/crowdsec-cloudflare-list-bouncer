#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

set_up() {
  source ./scripts/generate-repo.sh
}

test_generate_repo_help_short() {
  local output
  output="$(main -h)"
  assert_contains "Usage:" "${output}"
}

test_generate_repo_help_long() {
  local output
  output="$(main --help)"
  assert_contains "Usage:" "${output}"
}

test_generate_repo_missing_all_args() {
  local exit_code
  set +e
  (main) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_missing_output_dir() {
  local exit_code
  set +e
  (main "/dev/null") >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_nonexistent_new_packages_dir() {
  local exit_code
  set +e
  (main "/nonexistent/path/xyz" "/tmp/output") >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_die_default() {
  local exit_code
  set +e
  (die) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_has_command_true() {
  local result
  result="$(has_command bash)"
  assert_equals "yes" "${result}"
}

test_generate_repo_has_command_false() {
  local result
  result="$(has_command nonexistent_binary_xyz)"
  assert_equals "no" "${result}"
}

test_generate_repo_check_dependencies_success() {
  (
    has_command() {
      printf "yes"
    }
    check_dependencies
    has_command "" >/dev/null
  )
  assert_successful_code
}

test_generate_repo_check_dependencies_missing() {
  local exit_code
  set +e
  (
    has_command() {
      case "$1" in
      createrepo_c)
        printf "no"
        ;;
      *)
        printf "yes"
        ;;
      esac
    }
    check_dependencies
    has_command createrepo_c >/dev/null
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_setup_and_cleanup_gpg_home() {
  (
    has_command() {
      case "$1" in
      gpgconf)
        printf "yes"
        ;;
      *)
        printf "no"
        ;;
      esac
    }
    gpgconf() {
      return 0
    }
    setup_gpg_home
    assert_directory_exists "${REPO_GNUPGHOME}"
    assert_equals "${REPO_GNUPGHOME}" "${GNUPGHOME}"
    local created_dir
    created_dir="${REPO_GNUPGHOME}"
    cleanup
    assert_directory_not_exists "${created_dir}"
    has_command gpgconf >/dev/null
    gpgconf >/dev/null
  )
  assert_successful_code
}

test_generate_repo_cleanup_without_gpgconf() {
  (
    has_command() {
      printf "no"
    }
    setup_gpg_home
    local created_dir
    created_dir="${REPO_GNUPGHOME}"
    cleanup
    assert_directory_not_exists "${created_dir}"
    has_command gpgconf >/dev/null
  )
  assert_successful_code
}

test_generate_repo_cleanup_removes_apt_conf() {
  local tracked_conf
  tracked_conf="$(mktemp)"
  assert_file_exists "${tracked_conf}"

  (
    REPO_APT_CONF="${tracked_conf}"
    cleanup
    assert_equals "" "${REPO_APT_CONF}"
  )
  assert_successful_code
  assert_file_not_exists "${tracked_conf}"
}

test_generate_repo_import_key_missing_env() {
  local exit_code
  set +e
  (
    GPG_PRIVATE_KEY="" import_gpg_key
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_import_key_success() {
  (
    gpg() {
      return 0
    }
    GPG_PRIVATE_KEY="dummy-key" import_gpg_key
    gpg >/dev/null
  )
  assert_successful_code
}

test_generate_repo_import_key_failure() {
  local exit_code
  set +e
  (
    gpg() {
      return 1
    }
    GPG_PRIVATE_KEY="dummy-key" import_gpg_key
    gpg >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_generate_repo_import_gpg_key_trace_hides_secret() {
  local GPG_PRIVATE_KEY
  GPG_PRIVATE_KEY="placeholder-test-material-hidden"
  local stderr_capture
  stderr_capture="$(
    {
      gpg() {
        cat >/dev/null
        return 0
      }
      set -x
      import_gpg_key
      set +x
      gpg </dev/null >/dev/null
    } 2>&1
  )"
  assert_not_contains "placeholder-test-material-hidden" "${stderr_capture}"
}

test_generate_repo_sign_detached_success() {
  local tmp_file
  tmp_file="$(mktemp)"
  (
    gpg() {
      touch "$7"
      return 0
    }
    sign_detached "${tmp_file}" "${tmp_file}.sig"
    gpg >/dev/null
  )
  assert_successful_code
  rm -f "${tmp_file}" "${tmp_file}.sig"
}

test_generate_repo_sign_detached_failure() {
  local tmp_file
  tmp_file="$(mktemp)"
  local exit_code
  set +e
  (
    gpg() {
      return 1
    }
    sign_detached "${tmp_file}" "${tmp_file}.sig"
    gpg >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
  rm -f "${tmp_file}"
}

test_generate_repo_sign_clearsign_success() {
  local tmp_file
  tmp_file="$(mktemp)"
  (
    gpg() {
      touch "$6"
      return 0
    }
    sign_clearsign "${tmp_file}" "${tmp_file}.sig"
    gpg >/dev/null
  )
  assert_successful_code
  rm -f "${tmp_file}" "${tmp_file}.sig"
}

test_generate_repo_sign_clearsign_failure() {
  local tmp_file
  tmp_file="$(mktemp)"
  local exit_code
  set +e
  (
    gpg() {
      return 1
    }
    sign_clearsign "${tmp_file}" "${tmp_file}.sig"
    gpg >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
  rm -f "${tmp_file}"
}

test_generate_repo_rotate_packages_under_limit() {
  local test_dir
  test_dir="$(mktemp -d)"
  touch "${test_dir}/pkg1.deb"
  touch "${test_dir}/pkg2.deb"

  rotate_packages "${test_dir}" "*.deb"
  assert_file_exists "${test_dir}/pkg1.deb"
  assert_file_exists "${test_dir}/pkg2.deb"

  rm -rf "${test_dir}"
}

test_generate_repo_rotate_packages_over_limit() {
  local test_dir
  test_dir="$(mktemp -d)"
  local i
  i=1
  while test "${i}" -le 52; do
    touch "${test_dir}/package_v${i}_amd64.deb"
    i=$((i + 1))
  done

  rotate_packages "${test_dir}" "*_amd64.deb"
  assert_file_not_exists "${test_dir}/package_v1_amd64.deb"
  assert_file_not_exists "${test_dir}/package_v2_amd64.deb"
  assert_file_exists "${test_dir}/package_v52_amd64.deb"

  rm -rf "${test_dir}"
}

test_generate_repo_rotate_packages_empty() {
  local test_dir
  test_dir="$(mktemp -d)"

  rotate_packages "${test_dir}" "*_amd64.deb"

  local remaining_count
  remaining_count="$(find "${test_dir}" -maxdepth 1 -type f -name "*_amd64.deb" | wc -l | tr -d ' ')"
  assert_equals "0" "${remaining_count}"

  rm -rf "${test_dir}"
}

test_generate_repo_abspath_relative() {
  local result
  result="$(abspath "relative/file.conf")"
  assert_equals "${PWD}/relative/file.conf" "${result}"
}

test_generate_repo_deb_repo_success() {
  local test_dir
  test_dir="$(mktemp -d)"
  local new_pkg_dir
  local output_dir
  local existing_dir
  new_pkg_dir="${test_dir}/new"
  output_dir="${test_dir}/output"
  existing_dir="${test_dir}/existing"
  mkdir -p "${new_pkg_dir}" "${existing_dir}/deb/pool/main"

  touch "${new_pkg_dir}/new_1.0_amd64.deb"
  touch "${existing_dir}/deb/pool/main/old_0.9_amd64.deb"

  (
    dpkg-scanpackages() {
      if test $# -gt 0; then
        test "$1" = "-m" || return 1
      fi
      printf "Package: test\n"
      return 0
    }
    apt-ftparchive() {
      printf "Origin: test\n"
    }
    sign_detached() {
      test -z "${2:-}" || touch "${2}"
    }
    sign_clearsign() {
      test -z "${2:-}" || touch "${2}"
    }
    generate_deb_repo "${new_pkg_dir}" "${output_dir}" "${existing_dir}"
    dpkg-scanpackages >/dev/null
    apt-ftparchive >/dev/null
    sign_detached "" "" >/dev/null
    sign_clearsign "" "" >/dev/null
  )
  assert_successful_code
  assert_file_exists "${output_dir}/deb/pool/main/new_1.0_amd64.deb"
  assert_file_exists "${output_dir}/deb/pool/main/old_0.9_amd64.deb"
  assert_file_exists "${output_dir}/deb/dists/stable/Release"

  rm -rf "${test_dir}"
}

test_generate_repo_deb_repo_scanpackages_failure() {
  local test_dir
  test_dir="$(mktemp -d)"
  touch "${test_dir}/pkg_1.0_amd64.deb"
  local exit_code
  set +e
  (
    dpkg-scanpackages() {
      return 1
    }
    generate_deb_repo "${test_dir}" "${test_dir}/output"
    dpkg-scanpackages >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
  rm -rf "${test_dir}"
}

test_generate_repo_deb_repo_gzip_failure() {
  local test_dir
  test_dir="$(mktemp -d)"
  touch "${test_dir}/pkg_1.0_amd64.deb"
  local exit_code
  set +e
  (
    dpkg-scanpackages() {
      return 0
    }
    gzip() {
      return 1
    }
    generate_deb_repo "${test_dir}" "${test_dir}/output"
    dpkg-scanpackages >/dev/null
    gzip >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
  rm -rf "${test_dir}"
}

test_generate_repo_deb_repo_apt_ftparchive_failure() {
  local test_dir
  test_dir="$(mktemp -d)"
  touch "${test_dir}/pkg_1.0_amd64.deb"
  local exit_code
  set +e
  (
    dpkg-scanpackages() {
      printf "Package: test\n"
    }
    apt-ftparchive() {
      return 1
    }
    generate_deb_repo "${test_dir}" "${test_dir}/output"
    dpkg-scanpackages >/dev/null
    apt-ftparchive >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
  assert_file_not_exists "${test_dir}/output/deb/dists/stable/apt-ftparchive.conf"
  rm -rf "${test_dir}"
}

test_generate_repo_empty_new_deb_packages_dir_rejects_symlink() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  local pkg_dir="${tmp_dir}/pkgs"
  local out_dir="${tmp_dir}/out"
  local external_file="${tmp_dir}/outside.deb"
  mkdir -p "${pkg_dir}" "${out_dir}"
  touch "${external_file}"
  ln -s "${external_file}" "${pkg_dir}/bouncer_1.0.0_amd64.deb"

  local exit_code
  set +e
  (
    generate_deb_repo "${pkg_dir}" "${out_dir}"
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"

  rm -rf "${tmp_dir}"
}

test_generate_repo_empty_new_rpm_packages_dir_rejects_symlink() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  local pkg_dir="${tmp_dir}/pkgs"
  local out_dir="${tmp_dir}/out"
  local external_file="${tmp_dir}/outside.rpm"
  mkdir -p "${pkg_dir}" "${out_dir}"
  touch "${external_file}"
  ln -s "${external_file}" "${pkg_dir}/bouncer-1.0.0.x86_64.rpm"

  local exit_code
  set +e
  (
    generate_rpm_repo "${pkg_dir}" "${out_dir}"
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"

  rm -rf "${tmp_dir}"
}

test_generate_repo_copy_packages_failure() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  local pkg_dir="${tmp_dir}/pkgs"
  local out_dir="${tmp_dir}/out"
  mkdir -p "${pkg_dir}" "${out_dir}"
  touch "${pkg_dir}/bouncer_1.0.0_amd64.deb"

  local exit_code
  set +e
  (
    cp() {
      return 1
    }
    copy_packages "${pkg_dir}" "${out_dir}" "deb" "yes"
    cp >/dev/null
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"

  rm -rf "${tmp_dir}"
}

test_generate_repo_relative_paths() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"

  mkdir -p "${tmp_dir}/pkgs" "${tmp_dir}/existing/deb/pool/main" "${tmp_dir}/existing/rpm"
  touch "${tmp_dir}/pkgs/bouncer_1.0.0_amd64.deb" "${tmp_dir}/pkgs/bouncer_1.0.0_arm64.deb"
  touch "${tmp_dir}/pkgs/bouncer-1.0.0.x86_64.rpm" "${tmp_dir}/pkgs/bouncer-1.0.0.aarch64.rpm"
  touch "${tmp_dir}/existing/deb/pool/main/bouncer_0.9.0_amd64.deb"
  touch "${tmp_dir}/existing/rpm/bouncer-0.9.0.x86_64.rpm"

  (
    cd "${tmp_dir}"
    check_dependencies() {
      return 0
    }
    import_gpg_key() {
      return 0
    }
    dpkg-scanpackages() {
      if test $# -gt 0; then
        test "$1" = "-m" || return 1
      fi
      printf "Package: crowdsec-cloudflare-list-bouncer\n"
      return 0
    }
    apt-ftparchive() {
      printf "Origin: webstudiobond\n"
      return 0
    }
    createrepo_c() {
      local dir
      dir="${2:-${1:-}}"
      test -n "${dir}" || return 0
      mkdir -p "${dir}/repodata"
      touch "${dir}/repodata/repomd.xml"
    }
    sign_detached() {
      printf "sig\n" >"${2}"
      return 0
    }
    sign_clearsign() {
      printf "clearsig\n" >"${2}"
      return 0
    }
    main ./pkgs ./out ./existing
    check_dependencies >/dev/null
    import_gpg_key >/dev/null
    dpkg-scanpackages >/dev/null
    apt-ftparchive >/dev/null
    createrepo_c "" >/dev/null
    sign_detached "" "${tmp_dir}/dummy_sig" >/dev/null
    sign_clearsign "" "${tmp_dir}/dummy_clearsig" >/dev/null
  )
  assert_successful_code

  assert_file_exists "${tmp_dir}/out/deb/dists/stable/main/binary-amd64/Packages"
  assert_file_exists "${tmp_dir}/out/deb/dists/stable/main/binary-amd64/Packages.gz"
  assert_file_exists "${tmp_dir}/out/deb/dists/stable/main/binary-arm64/Packages"
  assert_file_exists "${tmp_dir}/out/deb/dists/stable/main/binary-arm64/Packages.gz"
  assert_file_exists "${tmp_dir}/out/deb/dists/stable/Release"
  assert_file_exists "${tmp_dir}/out/deb/dists/stable/Release.gpg"
  assert_file_exists "${tmp_dir}/out/deb/dists/stable/InRelease"
  assert_file_exists "${tmp_dir}/out/rpm/repodata/repomd.xml"
  assert_file_exists "${tmp_dir}/out/rpm/repodata/repomd.xml.asc"

  rm -rf "${tmp_dir}"
}

test_generate_repo_rpm_repo_success() {
  local test_dir
  test_dir="$(mktemp -d)"
  local new_pkg_dir
  local output_dir
  local existing_dir
  new_pkg_dir="${test_dir}/new"
  output_dir="${test_dir}/output"
  existing_dir="${test_dir}/existing"
  mkdir -p "${new_pkg_dir}" "${existing_dir}/rpm"

  touch "${new_pkg_dir}/new-1.0.x86_64.rpm"
  touch "${existing_dir}/rpm/old-0.9.x86_64.rpm"

  (
    createrepo_c() {
      local dir
      dir="${2:-${1:-}}"
      test -n "${dir}" || return 0
      mkdir -p "${dir}/repodata"
      touch "${dir}/repodata/repomd.xml"
    }
    sign_detached() {
      test -z "${2:-}" || touch "${2}"
    }
    generate_rpm_repo "${new_pkg_dir}" "${output_dir}" "${existing_dir}"
    createrepo_c "" >/dev/null
    sign_detached "" "" >/dev/null
  )
  assert_successful_code
  assert_file_exists "${output_dir}/rpm/new-1.0.x86_64.rpm"
  assert_file_exists "${output_dir}/rpm/old-0.9.x86_64.rpm"
  assert_file_exists "${output_dir}/rpm/repodata/repomd.xml"

  rm -rf "${test_dir}"
}

test_generate_repo_rpm_repo_failure() {
  local test_dir
  test_dir="$(mktemp -d)"
  touch "${test_dir}/pkg-1.0.x86_64.rpm"
  local exit_code
  set +e
  (
    createrepo_c() {
      return 1
    }
    generate_rpm_repo "${test_dir}" "${test_dir}/output"
    createrepo_c "" >/dev/null 2>&1
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
  rm -rf "${test_dir}"
}

test_generate_repo_main_success() {
  local test_dir
  test_dir="$(mktemp -d)"
  local new_pkg_dir
  local output_dir
  new_pkg_dir="${test_dir}/new"
  output_dir="${test_dir}/output"
  mkdir -p "${new_pkg_dir}"

  (
    check_dependencies() {
      return 0
    }
    import_gpg_key() {
      return 0
    }
    generate_deb_repo() {
      return 0
    }
    generate_rpm_repo() {
      return 0
    }
    main "${new_pkg_dir}" "${output_dir}"
    check_dependencies >/dev/null
    import_gpg_key >/dev/null
    generate_deb_repo "" "" "" >/dev/null
    generate_rpm_repo "" "" "" >/dev/null
  )
  assert_successful_code
  rm -rf "${test_dir}"
}

test_generate_repo_main_trace_enabled() {
  local test_dir
  test_dir="$(mktemp -d)"
  local new_pkg_dir
  local output_dir
  new_pkg_dir="${test_dir}/new"
  output_dir="${test_dir}/output"
  mkdir -p "${new_pkg_dir}"

  local TRACE=1
  (
    check_dependencies() {
      return 0
    }
    import_gpg_key() {
      return 0
    }
    generate_deb_repo() {
      return 0
    }
    generate_rpm_repo() {
      return 0
    }
    main "${new_pkg_dir}" "${output_dir}"
    check_dependencies >/dev/null
    import_gpg_key >/dev/null
    generate_deb_repo "" "" "" >/dev/null
    generate_rpm_repo "" "" "" >/dev/null
  )
  assert_successful_code
  rm -rf "${test_dir}"
}

test_generate_repo_direct_invocation_block() {
  local output
  output="$(
    export BASH_SOURCE_OVERRIDE="./scripts/generate-repo.sh"
    source ./scripts/generate-repo.sh -h
  )"
  assert_contains "Usage:" "${output}"
}
