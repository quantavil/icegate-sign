"""rsign end to end with a fake ssh and a fake signer: no network, token or PIN."""
import os
import subprocess
from pathlib import Path

import pytest

RSIGN = Path(__file__).parent.parent / "remote" / "rsign"

FAKE_SSH = """#!/usr/bin/env bash
while [[ $1 == -* ]]; do
  case $1 in -t) shift ;; -O) exit 0 ;; *) shift 2 ;; esac
done
shift
echo "$*" >> "$HOME/requests"
unset RSIGN_SIGNER  # real SSH does not forward it
[[ -z ${FAIL_FETCH:-} || $* != *" fetch "* ]] || exit 255
cd "$HOME" && exec bash -c "$*"
"""

FAKE_SIGNER = """#!/usr/bin/env bash
[[ $1 == sign ]] || exit 2
shift; out=
while [[ $1 == -* ]]; do
  case $1 in -o) out=$2; shift 2 ;; --pin-stdin) read -r pin; echo "$pin" > "$HOME/pin"; shift ;; --) shift; break ;; *) shift 2 ;; esac
done
for f in "$@"; do
  n=${f##*/}; s=${n%.*}
  { cat -- "$f"; echo SIGNED; } > "${out:-$(dirname -- "$f")}/${s// /_}_Signed.${n##*.}"
done
"""


@pytest.fixture
def rsign(tmp_path):
    home = tmp_path / "host"
    bin_ = home / ".local/bin"
    bin_.mkdir(parents=True)
    (bin_ / "rsign").symlink_to(RSIGN)
    for path, body in ((bin_ / "icegate-sign", FAKE_SIGNER), (tmp_path / "ssh", FAKE_SSH)):
        path.write_text(body)
        path.chmod(0o755)
    work, usb = tmp_path / "client", tmp_path / "usb"
    work.mkdir()
    usb.mkdir()
    env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
           "RSIGN_SSH": str(tmp_path / "ssh"), "RSIGN_HOST": "u@h", "RSIGN_SYSFS": str(usb)}

    def run(*args, stdin="", **extra):
        return subprocess.run([RSIGN, *args], cwd=work, env={**env, **extra}, input=stdin, capture_output=True, text=True)

    def plug_in():
        (usb / "1-1").mkdir()
        (usb / "1-1/idVendor").write_text("2ccf\n")

    run.work, run.jobs, run.plug_in, run.host = work, home / ".cache/rsign", plug_in, home
    return run


def leftover_jobs(run):
    return list(run.jobs.glob("job.*"))


def test_round_trip_with_awkward_names(rsign):
    names = ["a b [x].pdf", "-dash.sb", "plain.be"]
    for n in names:
        (rsign.work / n).write_text("data\n")
    r = rsign("--", *names)
    assert r.returncode == 0 and "signing on u@h" in r.stderr, r.stderr
    for n in ["a_b_[x]_Signed.pdf", "-dash_Signed.sb", "plain_Signed.be"]:
        assert (rsign.work / n).read_text() == "data\nSIGNED\n"
    assert not leftover_jobs(rsign)
    assert not list(rsign.work.glob(".rsign.*"))


def test_signs_locally_when_the_token_is_plugged_in(rsign):
    rsign.plug_in()
    (rsign.work / "a.pdf").write_text("data\n")
    r = rsign("a.pdf", "--pages", "L")  # options may follow files
    assert r.returncode == 0 and "signing on" not in r.stderr, r.stderr
    assert (rsign.work / "a_Signed.pdf").exists()
    assert not leftover_jobs(rsign)


def test_existing_output_is_kept(rsign):
    (rsign.work / "a.pdf").write_text("data\n")
    (rsign.work / "a_Signed.pdf").write_text("old")
    r = rsign("a.pdf")
    assert r.returncode == 1 and "skipped" in r.stderr
    assert (rsign.work / "a_Signed.pdf").read_text() == "old"


def test_bad_inputs_never_reach_the_host(rsign):
    (rsign.work / "a.pdf").write_text("x")
    (rsign.work / "link.pdf").symlink_to("a.pdf")
    (rsign.work / "sub").mkdir()
    (rsign.work / "sub/b c.pdf").write_text("x")
    (rsign.work / "b_c.pdf").write_text("x")
    for args in (["link.pdf"], ["missing.pdf"], ["--pages", "1;id", "a.pdf"], ["sub/b c.pdf", "b_c.pdf"]):
        assert rsign(*args).returncode == 1
    assert not rsign.jobs.exists()


def test_results_stay_on_the_host_if_fetching_fails(rsign):
    (rsign.work / "a.pdf").write_text("data\n")
    r = rsign("a.pdf", FAIL_FETCH="1")
    assert r.returncode == 1 and "stay on the host" in r.stderr
    [job] = leftover_jobs(rsign)
    assert (job / "out/a_Signed.pdf").exists()


@pytest.mark.parametrize("local", [False, True])
def test_pin_from_stdin_reaches_the_signer_but_no_command_line(rsign, local):
    if local:
        rsign.plug_in()
    (rsign.work / "a.pdf").write_text("data\n")
    r = rsign("--pin-stdin", "--pages", "L", "a.pdf", stdin="s3cret-pin\n")
    assert r.returncode == 0, r.stderr
    assert (rsign.work / "a_Signed.pdf").exists()
    assert (rsign.host / "pin").read_text() == "s3cret-pin\n"
    assert "s3cret-pin" not in r.stdout + r.stderr
    if not local:
        assert "s3cret-pin" not in (rsign.host / "requests").read_text()


def test_token_query_looks_here_then_on_the_host(rsign):
    assert rsign("--token").returncode == 1  # the host (same fake sysfs) has none either
    assert "serve token" in (rsign.host / "requests").read_text()
    rsign.plug_in()
    assert rsign("--token").returncode == 0
    assert rsign("--token", "-H", "u@h").returncode == 0  # asked the host
    assert rsign("--token", RSIGN_SSH="false", RSIGN_SYSFS="/nonexistent").returncode == 1
