#! /usr/bin/env python3
#
# Copyright (C) 2017-2022 Open Information Security Foundation
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

from __future__ import print_function

import sys

import os
import os.path
import subprocess
import threading
import shutil
import string
import argparse
import yaml
import glob
import re
import unittest
import unittest.mock
from concurrent.futures import ThreadPoolExecutor
from collections import namedtuple
import threading
import subprocess
import yaml
import traceback
import signal

from lib.common import (
    FileCompareCheck,
    FilterCheck,
    ImpossibleRequirementError,
    ShellCheck,
    StatsCheck,
    UnsatisfiedRequirementError,
    check_requires as check_common_requires,
    check_skip as check_common_skip,
    compare_values,
)

VALIDATE_EVE = False
WIN32 = sys.platform == "win32"
suricata_yaml = "suricata.yaml" if WIN32 else "./suricata.yaml"

# Determine the Suricata binary
if os.path.exists("src\\suricata.exe"):
    suricata_bin = "src\\suricata.exe"
else:
    suricata_bin = "./src/suricata"

PROC_TIMEOUT=300

lock = threading.Lock()
failedLogs = []
count_dict = {}
check_args = {}

count_dict['passed'] = 0
count_dict['failed'] = 0
count_dict['skipped'] = 0
check_args['fail'] = 0

# Global flag for shutdown signal
shutdown_requested = False
executor_instance = None

class SelfTest(unittest.TestCase):

    def test_parse_suricata_version(self):
        version = parse_suricata_version("4.0.0")
        self.assertEqual(
            (4, 0, 0), (version.major, version.minor, version.patch))

        version = parse_suricata_version("444.444.444")
        self.assertEqual(
            (444, 444, 444), (version.major, version.minor, version.patch))

        version = parse_suricata_version("4.1.0-dev")
        self.assertEqual(
            (4, 1, 0), (version.major, version.minor, version.patch))

        version = parse_suricata_version("4")
        self.assertEqual(
            (4, 0, 0), (version.major, version.minor, version.patch))

        version = parse_suricata_version("4.0.3")
        self.assertEqual(
            (4, 0, 3), (version.major, version.minor, version.patch))

    def test_version_equal(self):
        self.assertTrue(Version().is_equal(SuricataVersion(5, 0, 0), SuricataVersion(5, 0, 0)))
        self.assertTrue(Version().is_equal(SuricataVersion(5, 1, 0), SuricataVersion(5, None, None)))
        self.assertFalse(Version().is_equal(SuricataVersion(4, 1, 0), SuricataVersion(5, None, None)))

    def test_version_gt(self):
        comp = Version()
        self.assertTrue(comp.is_gt(SuricataVersion(6, None, None), SuricataVersion(5, None, None)))
        self.assertTrue(comp.is_gt(SuricataVersion(6, None, None), SuricataVersion(5, 0, 3)))
        self.assertTrue(comp.is_gt(SuricataVersion(6, 0, 1), SuricataVersion(6, 0, 0)))
        self.assertFalse(comp.is_gt(SuricataVersion(6, 0, 1), SuricataVersion(6, 0, 1)))
        self.assertTrue(comp.is_gt(SuricataVersion(6, 1, 0), SuricataVersion(6, 0, 1)))

    def test_version_gte(self):
        comp = Version()
        self.assertTrue(comp.is_gte(SuricataVersion(6, None, None), SuricataVersion(5, None, None)))
        self.assertTrue(comp.is_gte(SuricataVersion(6, 0, 1), SuricataVersion(6, 0, 0)))
        self.assertTrue(comp.is_gte(SuricataVersion(6, 0, 1), SuricataVersion(6, 0, 1)))
        self.assertTrue(comp.is_gte(SuricataVersion(6, 1, 0), SuricataVersion(6, 0, 1)))

    def test_version_lt(self):
        comp = Version()
        self.assertTrue(comp.is_lt(SuricataVersion(5, 0, 3), SuricataVersion(6, None, None)))
        self.assertTrue(comp.is_lt(SuricataVersion(6, 0, 0), SuricataVersion(6, 0, 1)))
        self.assertTrue(comp.is_lt(SuricataVersion(6, 0, 0), SuricataVersion(6, 1, 1)))
        self.assertFalse(comp.is_lt(SuricataVersion(6, 1, 2), SuricataVersion(6, 1, 1)))
        self.assertTrue(comp.is_lt(SuricataVersion(6, 0, 0), SuricataVersion(7, 0, 0)))

    def test_numeric_comparison_operators(self):
        self.assertTrue(compare_values(2, 1, "__gt"))
        self.assertTrue(compare_values(2, 2, "__gte"))
        self.assertTrue(compare_values(1, 2, "__lt"))
        self.assertTrue(compare_values(2, 2, "__lte"))
        self.assertFalse(compare_values(True, 0, "__gt"))
        self.assertFalse(compare_values("2", 1, "__gt"))

    def test_filter_numeric_comparison(self):
        check = FilterCheck(
            {
                "match": {
                    "flow.age.__gte": 2,
                    "flow.bytes.__lt": 100,
                }
            },
            ".",
        )
        self.assertTrue(check.match({"flow": {"age": 2, "bytes": 99}}))
        self.assertFalse(check.match({"flow": {"age": 1, "bytes": 99}}))

    def test_build_env_replay_interfaces(self):
        runner = TestRunner.__new__(TestRunner)
        runner.cwd = "/suricata"
        runner.directory = "/sv/replay/test"
        runner.output = "/sv/replay/test/output"
        runner.config = {}
        runner.suricata_config = SuricataConfig.__new__(SuricataConfig)
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("INTERFACE", None)
            os.environ.pop("REPLAY_INTERFACE", None)
            runner.suricata_config.interface = None
            env = runner.build_env()
            self.assertNotIn("INTERFACE", env)
            self.assertNotIn("REPLAY_INTERFACE", env)
            runner.suricata_config.interface = "sv_1"
            env = runner.build_env()
            self.assertEqual(env["INTERFACE"], "sv_1_rx")
            self.assertEqual(env["REPLAY_INTERFACE"], "sv_1_tx")

    @unittest.skipIf(WIN32, "test \"setup\" not supported on Windows")
    def test_setup_script_failure(self):
        runner = TestRunner.__new__(TestRunner)
        runner.cwd = "/suricata"
        runner.directory = "/sv/tests/test"
        runner.suricata_config = SuricataConfig.__new__(SuricataConfig)
        runner.suricata_config.interface = None
        runner.output = "."
        runner.config = {"setup": [{"script": "true"}]}
        runner.setup()
        runner.config = {"setup": [{"script": "exit 3"}]}
        with self.assertRaisesRegex(TestError, "exit code 3"):
            runner.setup()

    def test_remove_pinned_maps(self):
        bpffs = "sv-selftest-bpffs-%d" % os.getpid()
        os.mkdir(bpffs)
        try:
            names = ["suricata-sv_1_rx-flow_table_v4", "suricata-sv_1_rx-cpu_map",
                     "suricata-sv_12_rx-flow_table_v4", "suricata-eth0-flow_table_v4"]
            for name in names:
                with open(os.path.join(bpffs, name), "w"):
                    pass
            remove_pinned_maps("sv_1", bpffs)
            self.assertEqual(sorted(os.listdir(bpffs)), sorted(names[2:]))
        finally:
            shutil.rmtree(bpffs)

class TestError(Exception):
    pass

class UnnecessaryRequirementError(Exception):
    pass

class TerminatePoolError(Exception):
    pass

SuricataVersion = namedtuple(
    "SuricataVersion", ["major", "minor", "patch"])

def parse_suricata_version(buf, expr=None):
    m = re.search(r"(?:Suricata version |^)(\d+)\.?(\d+)?\.?(\d+)?.*", str(buf).strip())
    default_v = 0
    if expr is not None and expr == "equal":
        default_v = None
    if m:
        major = int(m.group(1)) if m.group(1) else default_v
        minor = int(m.group(2)) if m.group(2) else default_v
        patch = int(m.group(3)) if m.group(3) else default_v

        return SuricataVersion(
            major=major, minor=minor, patch=patch)

    return None

def get_suricata_version():
    output = subprocess.check_output([suricata_bin, "-V"])
    return parse_suricata_version(output)


def pipe_reader(fileobj, output=None, verbose=False, utf8_errors=[]):
    for line in fileobj:
        if output:
            output.write(line)
            output.flush()
        if verbose:
            try:
                line = line.decode().strip()
            except:
                utf8_errors.append("Invalid line")
            print(line)


def handle_exceptions(func):
    def applicator(*args, **kwargs):
        result = False
        try:
            result = func(*args,**kwargs)
        except TestError as te:
            print("===> {}: Sub test #{}: FAIL : {}".format(kwargs["test_name"], kwargs["test_num"], te))
            check_args_fail()
            kwargs["count"]["failure"] += 1
        except UnsatisfiedRequirementError as ue:
            if args and not args[0].quiet:
                print("===> {}: Sub test #{}: SKIPPED : {}".format(kwargs["test_name"], kwargs["test_num"], ue))
            kwargs["count"]["skipped"] += 1
        except Exception as err:
            test_path = os.path.relpath(args[0].directory, args[0].cwd)
            raise TestError("Internal runtime error: \"{}\"  with test.yaml, check #{}. Full test path: {}.".format(err, kwargs["test_num"], test_path))
        else:
            if result:
              kwargs["count"]["success"] += 1
            else:
              print("\n===> {}: Sub test #{}: FAIL : {}".format(kwargs["test_name"], kwargs["test_num"], kwargs["check"]["args"]))
              kwargs["count"]["failure"] += 1
        return kwargs["count"]
    return applicator


class Version:
    """
    Class to compare Suricata versions.
    """
    def is_equal(self, a, b):
        """Check if version a and version b are equal in a semantic way.

        For example:
          - 4 would match 4, 4.x and 4.x.y.
          - 4.0 would match 4.0.x.
          - 4.0.3 would match only 4.0.3.
        """
        if not a.major == b.major:
            return False

        if a.minor is not None and b.minor is not None:
            if a.minor != b.minor:
                return False

        if a.patch is not None and b.patch is not None:
            if a.patch != b.patch:
                return False

        return True

    def is_gte(self, v1, v2):
        """Return True if v1 is greater than or equal to v2."""
        if v1.major < v2.major:
            return False
        elif v1.major > v2.major:
            return True

        if v1.minor < v2.minor:
            return False
        elif v1.minor > v2.minor:
            return True

        if v1.patch < v2.patch:
            return False

        return True

    def is_gt(self, v1, v2):
        """Return True if v1 is greater than v2."""
        if v1.major < v2.major:
            return False
        elif v1.major > v2.major:
            return True

        if v1.minor < v2.minor:
            return False
        elif v1.minor > v2.minor:
            return True

        if v1.patch < v2.patch:
            return False
        elif v1.patch == v2.patch:
            return False

        return True

    def is_lt(self, v1, v2):
        """Return True if v1 is less than v2."""
        if v1.major > v2.major:
            return False
        elif v1.major < v2.major:
            return True
        elif v1.minor < v2.minor:
            return True
        elif v1.patch < v2.patch:
            return True
        return False

class SuricataConfig:

    def __init__(self, version):
        self.version = version
        self.features = set()
        self.config = {}
        # a veth pair
        self.interface = None
        self.load_build_info()

    def load_build_info(self):
        output = subprocess.check_output([suricata_bin, "--build-info"])
        start_support = False
        for line in output.splitlines():
            if line.decode().startswith("Features:"):
                self.features = set(line.decode().split()[1:])
            if "Suricata Configuration" in line.decode():
                start_support = True
            if start_support and "support:" in line.decode():
                (fkey, val) = line.decode().split(" support:")
                fkey = fkey.strip()
                val = val.strip()
                if val.startswith("yes"):
                    self.features.add(fkey)

    def load_config(self, config_filename):
        output = subprocess.check_output([
            suricata_bin,
            "-c", config_filename,
            "--dump-config"])
        self.config = {}
        for line in output.decode("utf-8").split("\n"):
            parts = [p.strip() for p in line.split("=", 1)]
            if parts and parts[0]:
                if len(parts) > 1:
                    val = parts[1]
                else:
                    val = ""
                self.config[parts[0]] = val

    def has_feature(self, feature):
        return feature in self.features


def check_filter_test_version_compat(requires, test_version):
    for key in requires:
        # TODO more tests, including linter tests of redundant min-version
        if key == "lt-version":
            if "min" in test_version:
                if not is_version_compatible(version=requires["lt-version"], suri_version=parse_suricata_version(test_version["min"]), expr="lt"):
                    raise ImpossibleRequirementError(
                        "test requires min {} check requires lt-version {}".format(test_version["min"], requires["lt-version"]))
        elif key == "min-version":
            if "min" in test_version:
                if requires["min-version"] == test_version["min"]:
                    raise UnnecessaryRequirementError(
                        "test already requires min {} not needed for the check {}".format(test_version["min"], requires["min-version"]))

def check_requires(requires, suricata_config: SuricataConfig, suri_dir=None):
    check_common_requires(
        requires,
        suricata_config,
        is_version_compatible,
        suri_dir,
        version_is_lt=lambda left, right: Version().is_lt(
            parse_suricata_version(left), parse_suricata_version(right)
        ),
        eval_globals=globals(),
        unknown_error=Exception,
        unknown_message="unknown requires types: {key}",
        gt_message="for version great than {version}",
    )


def is_version_compatible(version, suri_version, expr):
    config_version = parse_suricata_version(version, expr)
    version_obj = Version()
    func = getattr(version_obj, "is_{}".format(expr))
    if not func(suri_version, config_version):
        return False
    return True

def rule_is_version_compatible(rulefile, suri_version):
    if rulefile.startswith("min"):
        # strip prefix min and suffix .rules
        return is_version_compatible(rulefile[3:-6], suri_version, "gte")
    # default is true
    return True

def check_result_or_raise(result):
    if result.failures:
        raise TestError("\n".join(result.failures))
    return True


def print_type_mismatch(val, expected):
    print("Different types but same string", type(val), val, type(expected), expected)

# wait for suricata to be ready, to send unix-socket commands
def grep_start_engine(p, lines):
    while True:
        line = p.stdout.readline()
        if not line:
            break
        lines += line
        if b"Engine started" in line.rstrip():
            return


class TestRunner:

    def __init__(self, cwd, directory, outdir, suricata_config, verbose=False,
                 force=False, quiet=False):
        self.cwd = cwd
        self.directory = directory
        self.suricata_config = suricata_config
        self.verbose = verbose
        self.utf8_errors = []
        self.force = force
        self.output = outdir
        self.quiet = quiet
        # version requirements for test, to check compatibility with checks requirements
        self.version = {}

        # The name is just the directory name.
        self.name = os.path.basename(self.directory)

        # List of thread readers.
        self.readers = []

        # Load the test configuration.
        self.config = None
        self.load_config()

        self.suricata_config.load_config(self.get_suricata_yaml_path())

    def load_config(self):
        if os.path.exists(os.path.join(self.directory, "test.yaml")):
            try:
                self.config = yaml.safe_load(
                    open(os.path.join(self.directory, "test.yaml"), "rb"))
            except yaml.scanner.ScannerError as e:
                print(str(e))
        if self.config is None:
            self.config = {}

    def setup(self):
        if "setup" in self.config:
            for setup in self.config["setup"]:
                for command in setup:
                    if command == "script":
                        try:
                            subprocess.check_call(
                                "%s" % setup[command],
                                shell=True,
                                cwd=self.output,
                                env=self.build_env())
                        except subprocess.CalledProcessError as err:
                            raise TestError(
                                "setup script failed with exit code %d" % err.returncode)

    def check_unix_socket(self):
        if "unix-commands" in self.config:
            if HAS_SURICATA_SC is None:
                raise UnsatisfiedRequirementError("skipping unix socket tests")
            elif not HAS_SURICATA_SC:
                raise UnsatisfiedRequirementError("missing suricatasc")
            if not self.suricata_config.has_feature("UNIX_SOCKET"):
                raise UnsatisfiedRequirementError("requires feature UNIX_SOCKET")
            # 104 on MacOS, 108 on Linux
            if len(os.path.join(self.output, "socket")) > 104:
                raise UnsatisfiedRequirementError("requires shorter path for unix socket")

    def check_skip(self):
        check_common_skip(self.config.get("skip", False), self.suricata_config, WIN32)

    def check_requires(self):
        requires = self.config.get("requires", {})
        check_requires(requires, self.suricata_config, self.cwd)
        for key in requires:
            if key == "min-version":
                self.version["min"] = requires["min-version"]
            elif key == "lt-version":
                self.version["lt"] = requires["lt-version"]
            elif key == "gt-version":
                self.version["gt"] = requires["gt-version"]
            elif key == "version":
                self.version["eq"] = requires["version"]

        # Check if a pcap is required or not. By default a pcap is
        # required unless a "command" has been provided.
        if not "command" in self.config:
            if "pcap" in requires:
                pcap_required = requires["pcap"]
            else:
                pcap_required = True

            # As a pcap filename can be specified outside of the requires block, let
            # setting this to false disable the requirement of a pcap as well.
            if "pcap" in self.config and not self.config["pcap"]:
                pcap_required = False
                del(self.config["pcap"])

            if pcap_required and not "pcap" in self.config:
                if not glob.glob(os.path.join(self.directory, "*.pcap")) + \
                   glob.glob(os.path.join(self.directory, "*.pcapng")):
                    raise UnsatisfiedRequirementError("No pcap file found")

    def build_env(self):
        env = os.environ.copy()
        env["SRCDIR"] = self.cwd
        env["TZ"] = "UTC"
        env["TEST_DIR"] = self.directory
        env["OUTPUT_DIR"] = self.output
        if self.suricata_config.interface != None:
            env["INTERFACE"] = self.suricata_config.interface + "_rx"
            env["REPLAY_INTERFACE"] = self.suricata_config.interface + "_tx"
        if not "ASAN_OPTIONS" in env:
            env["ASAN_OPTIONS"] = "detect_leaks=1"
        if self.config.get("env"):
            for key in self.config["env"]:
                env[key] = str(self.config["env"][key])
        return env

    def wait_suricata_start(self, p, timeout):
        lines = bytearray(b"")
        t = threading.Thread(target=grep_start_engine, args=(p, lines))
        t.start()
        t.join(timeout)
        if t.is_alive():
            return None
        return lines

    def terminate_process(self, p, delay):
        p.terminate()

    def run(self, outdir):
        if not self.force:
            self.check_requires()
            self.check_skip()
            self.check_unix_socket()
        if WIN32 and "setup" in self.config:
            raise UnsatisfiedRequirementError("test \"setup\" not supported on Windows")

        shell = False

        if "command" in self.config:
            # on Windows skip 'command' tests
            if WIN32:
                raise UnsatisfiedRequirementError("\"command\" tests are not supported on Windows")

            args = self.config["command"]
            shell = True
        else:
            args = self.default_args()
            if "unix-commands" in self.config:
                args.append("--unix-socket=%s" % os.path.join(self.output, "socket"))

        env = self.build_env()

        safe_env = {}
        for key in env:
            safe_env[key] = str(env[key])

        if "count" in self.config:
            count = self.config["count"]
        else:
            count = 1

        if "exit-code" in self.config:
            expected_exit_code = self.config["exit-code"]
        else:
            expected_exit_code = 0

        retries = self.config.get("retry", 1)

        while True:
            retries -= 1
            for _ in range(count):

                # Cleanup the output directory.
                if os.path.exists(self.output):
                    shutil.rmtree(self.output)
                os.makedirs(self.output)
                self.setup()

                stdout = open(os.path.join(self.output, "stdout"), "wb")
                stderr = open(os.path.join(self.output, "stderr"), "wb")

                if shell:
                    template = string.Template(args)
                    cmdline = template.substitute(safe_env)
                else:
                    for a in range(len(args)):
                        args[a] = string.Template(args[a]).substitute(safe_env)
                    cmdline = " ".join(args) + "\n"

                open(os.path.join(self.output, "cmdline"), "w").write(cmdline)

                if self.verbose:
                    print("Executing: {}".format(cmdline.strip()))

                p = subprocess.Popen(
                    args, shell=shell, cwd=self.directory, env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=self.suricata_config.interface != None)

                if self.suricata_config.interface != None:
                    argsl = ["tcpreplay"]
                    if "tcpreplay_args" in self.config:
                        for arg in self.config["tcpreplay_args"]:
                            argsl += re.split(r"\s", arg)
                    argsl += ["-i", self.suricata_config.interface+"_tx"]
                    pcap = self.pcap_name()
                    if pcap == None:
                        p.terminate()
                        raise TestError("replay test needs a pcap")
                    argsl.append(pcap)

                    start_res = self.wait_suricata_start(p, 2)
                    if start_res is None:
                        p.terminate()
                        raise TestError("Suricata did not start engine before timeout")
                    else:
                        stdout.write(start_res)
                    subprocess.check_call(
                        argsl, shell=shell, cwd=self.directory, env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                if "timeout" in self.config:
                    delay = self.config["timeout"]
                    timer = threading.Timer(delay, self.terminate_process, (p, delay))
                    timer.start()
                elif self.suricata_config.interface != None:
                    p.terminate()
                    raise TestError("replay test needs a timeout")

                if "unix-commands" in self.config:
                    timeout = 2
                    if "startup-timeout" in self.config:
                        timeout = self.config["startup-timeout"]
                    start = self.wait_suricata_start(p, timeout)
                    if start is None:
                        p.terminate()
                        raise TestError("Suricata did not start engine before timeout")
                    else:
                        stdout.write(start)
                    f = open(os.path.join(self.output, "sc.json"), "w")
                    for cmd in self.config["unix-commands"]:
                        argsl = [os.path.join(self.cwd, suricatasc_bin), os.path.join(self.output, "socket"), "-c", cmd]
                        try:
                            subprocess.check_call(
                                argsl, shell=shell, cwd=self.directory, env=env,
                                stdout=f, stderr=subprocess.PIPE, timeout=timeout)
                        except:
                            raise TestError("got non zero exit code for unix-socket command %s" % cmd);
                    f.close()
                    argsl = [os.path.join(self.cwd, suricatasc_bin), os.path.join(self.output, "socket"), "-c", "shutdown"]
                    subprocess.check_call(
                                argsl, shell=shell, cwd=self.directory, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


                # used to get a return value from the threads
                self.utf8_errors=[]
                self.start_reader(p.stdout, stdout)
                self.start_reader(p.stderr, stderr)
                for r in self.readers:
                    try:
                        r.join(timeout=PROC_TIMEOUT)
                    except:
                        print("stdout/stderr reader timed out, terminating")
                        r.terminate()

                try:
                    # Check for shutdown request periodically during wait
                    while p.poll() is None:
                        if shutdown_requested:
                            print("\\nTerminating test process due to shutdown request")
                            p.terminate()
                            p.wait(timeout=5)  # Give it 5 seconds to terminate gracefully
                            raise TestError("interrupted by user")
                        # Wait a short time before checking again
                        try:
                            r = p.wait(timeout=1)
                            break
                        except subprocess.TimeoutExpired:
                            continue
                    else:
                        r = p.returncode
                except subprocess.TimeoutExpired:
                    print("Suricata timed out, terminating")
                    p.terminate()
                    raise TestError("timed out when expected exit code %d" % (
                        expected_exit_code));

                if len(self.utf8_errors) > 0:
                     raise TestError("got utf8 decode errors %s" % self.utf8_errors);

                if r != expected_exit_code:
                    raise TestError("got exit code %d, expected %d" % (
                        r, expected_exit_code));

                check_value = self.check()

            if check_value["failure"] and retries > 0:
                print("===> {}: Retrying".format(os.path.basename(self.directory)))
                continue

            if VALIDATE_EVE:
                check_output = subprocess.call([os.path.join(TOPDIR, "check-eve.py"), outdir, "-q", "-s", os.path.join(self.cwd, "etc", "schema.json")])
                if check_output != 0:
                    raise TestError("Invalid JSON schema")

            if not check_value["failure"] and not check_value["skipped"]:
                if not self.quiet:
                    if os.path.basename(os.path.dirname(self.directory)) != "tests":
                        path_name = os.path.join(os.path.basename(os.path.dirname(self.directory)), self.name)
                    else:
                        path_name = (os.path.basename(self.directory))
                    print("===> %s: OK%s" % (path_name, " (%dx)" % count if count > 1 else ""))
            elif not check_value["failure"]:
                if not self.quiet:
                    print("===> {}: OK (checks: {}, skipped: {})".format(os.path.basename(self.directory), sum(check_value.values()), check_value["skipped"]))
            return check_value

    def pre_check(self):
        if "pre-check" in self.config:
            subprocess.call(
                self.config["pre-check"], shell=True, cwd=self.output, env=self.build_env())

    @handle_exceptions
    def perform_filter_checks(self, check, count, test_num, test_name):
        result = FilterCheck(
            check,
            self.output,
            suricata_config=self.suricata_config,
            test_dir=self.directory,
            require_checker=check_requires,
            test_version=self.version,
            version_compat_checker=check_filter_test_version_compat,
            type_mismatch_callback=print_type_mismatch,
        ).run()
        return check_result_or_raise(result)

    @handle_exceptions
    def perform_shell_checks(self, check, count, test_num, test_name):
        result = ShellCheck(
            check,
            self.build_env(),
            self.output,
            suricata_config=self.suricata_config,
            test_dir=self.directory,
            require_checker=check_requires,
            windows=WIN32,
        ).run()
        return check_result_or_raise(result)

    @handle_exceptions
    def perform_stats_checks(self, check, count, test_num, test_name):
        result = StatsCheck(check, self.output).run()
        return check_result_or_raise(result)

    @handle_exceptions
    def perform_file_compare_checks(self, check, count, test_num, test_name):
        result = FileCompareCheck(
            check,
            self.directory,
            self.output,
            windows=WIN32,
        ).run()
        return check_result_or_raise(result)

    def reset_count(self, dictionary):
        for k in dictionary.keys():
            dictionary[k] = 0

    def check(self):
        count = {
            "success": 0,
            "failure": 0,
            "skipped": 0,
                }
        self.pre_check()
        if "checks" in self.config:
            self.reset_count(count)
            for check_count, check in enumerate(self.config["checks"]):
                for key in check:
                    if key in ["filter", "shell", "stats", "file-compare"]:
                        func = getattr(self, "perform_{}_checks".format(key.replace("-","_")))
                        count = func(check=check[key], count=count,
                                test_num=check_count + 1, test_name=os.path.basename(self.directory))
                    else:
                        print("FAIL: Unknown check type: {}".format(key))

        if count["failure"] or count["skipped"]:
            return count

        success_c = count["success"]
        count["success"] = 1 if not success_c else success_c

        return count

    def pcap_name(self):
        if "pcap" in self.config:
            pcap_path = os.path.join(self.directory, self.config["pcap"])
            if not os.path.exists(pcap_path):
                raise TestError("PCAP filename does not exist: {}".format(self.config["pcap"]))
            return pcap_path
        # else
        pcaps = glob.glob(os.path.join(self.directory, "*.pcap"))
        if len(pcaps) > 1:
            raise TestError("More than 1 pcap file found")
        if pcaps:
           return pcaps[0]
        return None

    def default_args(self):
        args = []
        if self.suricata_config.valgrind:
            suppression_opt = "--suppressions=%s" % os.path.join(self.cwd, "qa/valgrind.suppress")
            args += [ "valgrind", "-v", "--error-exitcode=255", suppression_opt ]

        args += [
            os.path.join(self.cwd, suricata_bin),
        ]

        # Load args from config file.
        if "args" in self.config:
            assert(type(self.config["args"]) == type([]))
            for arg in self.config["args"]:
                args += re.split(r"\s", arg)

        # In Suricata 5.0 the classification.config and
        # reference.config were moved into the etc/ directory. For now
        # check there and the top level directory to still support
        # 4.1.
        classification_configs = [
            os.path.join(self.cwd, "etc", "classification.config"),
            os.path.join(self.cwd, "classification.config"),
        ]

        for config in classification_configs:
            if os.path.exists(config):
                args += ["--set", "classification-file=%s" % config]
                break

        reference_configs = [
            os.path.join(self.cwd, "etc", "reference.config"),
            os.path.join(self.cwd, "reference.config"),
        ]

        for config in reference_configs:
            if os.path.exists(config):
                args += ["--set", "reference-config-file=%s" % config]
                break

        # Add other fixed arguments.
        args += [
            "--init-errors-fatal",
            "-l", self.output,
        ]

        if "ips" in self.name:
            args.append("--simulate-ips")

        args += ["-c", self.get_suricata_yaml_path()]

        # Find pcaps.
        if self.suricata_config.interface != None:
            args += ["-i", self.suricata_config.interface+"_rx"]
        else:
            pcap = self.pcap_name()
            if pcap != None:
                args += ["-r", pcap]

        # Find rules.
        if "rules" in self.config:
            if not self.config["rules"]:
                rules = []
            else:
                rule_path = os.path.join(self.directory, self.config["rules"])
                if not os.path.exists(rule_path):
                    raise TestError("Rules filename does not exist: {}".format(self.config["rules"]))
                rules = [os.path.realpath(rule_path)]
        else:
            rules = sorted(glob.glob(os.path.join(self.directory, "*.rules")))
        if not rules:
            args.append("--disable-detection")
        elif len(rules) == 1:
            rulefile = rules[0]
            # switch to firewall mode if file is named firewall.rules
            if rulefile.endswith("firewall.rules"):
                args += ["--firewall-rules-exclusive", rulefile]
            elif rule_is_version_compatible(os.path.basename(rulefile), self.suricata_config.version):
                args += ["-S", rulefile]
            else:
                args.append("--disable-detection")
        elif len(rules) == 2:
            rulefile = rules[0]
            # switch to firewall mode if file is named firewall.rules
            if rulefile.endswith("firewall.rules"):
                args += ["--firewall-rules-exclusive", rulefile]
            else:
                raise TestError("multi rule file should have firewall.rules and td.rules. Got {} {}".format(rules[0],rules[1]))

            rulefile = rules[1]
            if rulefile.endswith("td.rules"):
                args += ["-S", rulefile]
            else:
                raise TestError("multi rule file should have firewall.rules and td.rules")
        else:
            raise TestError("More than 1 rule file found")

        return args

    def get_suricata_yaml_path(self):
        """Return the path to the suricata.yaml that will be used for this
        test."""
        if os.path.exists(os.path.join(self.directory, "suricata.yaml")):
            return os.path.join(self.directory, "suricata.yaml")
        return os.path.join(self.cwd, "suricata.yaml")

    def start_reader(self, input, output):
        t = threading.Thread(
            target=pipe_reader, args=(input, output, self.verbose, self.utf8_errors))
        t.start()
        self.readers.append(t)


def check_args_fail():
    if args.fail:
        with lock:
            check_args['fail'] = 1


def check_deps():
    try:
        cmd = "echo suricata | xargs > nil" if WIN32 else "echo | xargs > /dev/null 2>&1"
        subprocess.check_call(cmd, shell=True)
    except Exception:
        print("error: xargs is required")
        return False

    return True


def run_test(dirpath, args, cwd, suricata_config):
    with lock:
        if check_args['fail'] == 1 or shutdown_requested:
            raise TerminatePoolError()

    name = os.path.basename(dirpath)

    outdir = os.path.join(dirpath, "output")
    if args.outdir:
        outdir = os.path.join(os.path.realpath(args.outdir), name, "output")

    test_runner = TestRunner(
        cwd, dirpath, outdir, suricata_config, args.verbose, args.force,
        args.quiet)
    try:
        results = test_runner.run(outdir)
        if results["failure"] > 0:
            with lock:
                count_dict["failed"] += 1
                failedLogs.append(dirpath)
        elif results["skipped"] > 0 and results["success"] == 0:
            with lock:
                count_dict["skipped"] += 1
        elif results["success"] > 0:
            with lock:
                count_dict["passed"] += 1
                if args.aggressivecleanup:
                    try:
                        shutil.rmtree(outdir)
                    except Exception as err:
                        print("ERR: Couldn't delete output dir in aggressive cleanup mode")
                        traceback.print_exc()
    except UnsatisfiedRequirementError as ue:
        if not args.quiet:
            print("===> {}: SKIPPED: {}".format(os.path.basename(dirpath), ue))
        with lock:
            count_dict["skipped"] += 1
    except TestError as te:
        print("===> {}: FAILED: {}".format(os.path.basename(dirpath), te))
        check_args_fail()
        with lock:
            count_dict["failed"] += 1
            failedLogs.append(dirpath)
    except Exception as err:
        print("===> {}: FAILED: Unexpected exception: {}".format(os.path.basename(dirpath), err))
        traceback.print_exc()

        # Always terminate the runner on this type of error, as its an error in the framework.
        with lock:
            check_args['fail'] = 1
            count_dict["failed"] += 1
            failedLogs.append(dirpath)
            raise TerminatePoolError()

def remove_pinned_maps(interface, bpffs="/sys/fs/bpf"):
    """Remove the eBPF maps that Suricata pinned for a replay interface."""
    for path in glob.glob(os.path.join(bpffs, "suricata-%s_rx-*" % interface)):
        try:
            os.unlink(path)
        except OSError:
            pass

def delete_replay_interface(interface):
    try:
        subprocess.check_call(["ip", "link", "delete", interface+"_tx"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finally:
        # Pinned maps outlive the interface. A test only removes its own when
        # it gets to its checks.
        remove_pinned_maps(interface)

def signal_handler(signum, frame):
    global shutdown_requested, executor_instance
    print("\nReceived interrupt signal, shutting down gracefully...")
    shutdown_requested = True
    if executor_instance:
        executor_instance.shutdown(wait=False)
    sys.exit(1)

def run_parallel(jobs, tests, args, cwd, suricata_config):
    global executor_instance
    print("Number of concurrent jobs: %d" % jobs)
    
    # Set up signal handler
    signal.signal(signal.SIGINT, signal_handler)
    
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        executor_instance = executor
        try:
            futures = []
            for dirpath in tests:
                if shutdown_requested:
                    break
                future = executor.submit(run_test, dirpath, args, cwd, suricata_config)
                futures.append(future)
            
            # Wait for all futures to complete and re-raise any exceptions
            for future in futures:
                if shutdown_requested:
                    break
                future.result()
        except (TerminatePoolError, KeyboardInterrupt):
            executor.shutdown(wait=False)
            # Don't exit immediately - let the function return so summary can be printed
            return
        finally:
            executor_instance = None

def build_eve_validator():
    env = os.environ.copy()
    if "CARGO_BUILD_TARGET" in env:
        del env["CARGO_BUILD_TARGET"]
    cargo = env.get("CARGO", "cargo")
    subprocess.check_call(
            "{} build --release".format(cargo), cwd=os.path.join(TOPDIR, "eve-validator"),
            shell=True, env=env)

def main():
    global TOPDIR
    global args

    if not check_deps():
        return 1

    parser = argparse.ArgumentParser(description="Verification test runner.")
    parser.add_argument("-v", dest="verbose", action="store_true")
    parser.add_argument("--force", dest="force", action="store_true",
                        help="Force running of skipped tests")
    parser.add_argument("--fail", action="store_true",
                        help="Exit on test failure")
    parser.add_argument("--testdir", action="store",
                        help="Runs tests from custom directory")
    parser.add_argument("--exact", dest="exact", action="store_true",
                        help="Use supplied name to make an exact match")
    parser.add_argument("--skip-tests", nargs="?", default=None,
                        help="Skip tests with a given pattern")
    parser.add_argument("--skip-unix-socket", dest="skipunixsocket", action="store_true",
                        help="Skips unix socket tests")
    parser.add_argument("--outdir", action="store",
                        help="Outputs to custom directory")
    parser.add_argument("--valgrind", dest="valgrind", action="store_true",
                        help="Run tests in with valgrind")
    parser.add_argument("--self-test", action="store_true",
                        help="Run self tests")
    parser.add_argument("--debug-failed", dest="debugfailed", action="store_true",
                        help="Prints debug output for failed tests")
    parser.add_argument("-q", "--quiet", dest="quiet", action="store_true",
                        help="Only show failures and end summary")
    parser.add_argument("--aggressive-cleanup", dest="aggressivecleanup", action="store_true",
                        help="Clean up output directories of passing tests")
    parser.add_argument("--no-validation", action="store_true", help="Disable EVE validation")
    parser.add_argument("--replay", action="store_true", help="run tcpreplay tests")
    parser.add_argument("patterns", nargs="*", default=[])
    parser.add_argument("-j", type=int, default=min(8, os.cpu_count()),
                        help="Number of jobs to run (threads)")
    args = parser.parse_args()

    if args.self_test:
        return unittest.main(argv=[sys.argv[0]])

    TOPDIR = os.path.abspath(os.path.dirname(sys.argv[0]))

    # Get the current working directory, which should be the top
    # suricata source directory.
    cwd = os.getcwd()
    if not (os.path.exists(suricata_yaml) and
            os.path.exists(suricata_bin)):
        print("error: this is not a suricata source directory or " +
              "suricata is not built")
        return 1

    global VALIDATE_EVE
    if not WIN32 and not args.no_validation:
        if not os.path.exists(os.path.join(cwd, "etc", "schema.json")):
            print("Warning: No schema.json to validate eve.")
            VALIDATE_EVE = False
        else:
            try:
                build_eve_validator()
                VALIDATE_EVE = True
            except:
                print("error: Failed to build EVE validator, validation will be disabled")
    else:
        VALIDATE_EVE = False

    skipped = 0
    passed = 0
    failed = 0

    # Create a SuricataConfig object that is passed to all tests.
    suricata_config = SuricataConfig(get_suricata_version())

    global HAS_SURICATA_SC
    HAS_SURICATA_SC = None
    global suricatasc_bin
    if not args.skipunixsocket:
        suricatasc_bin = os.environ.get("SURICATASC")
        if suricatasc_bin is None:
            sc_path = [".", "rust", "target", "release", "suricatasc"]
            if "DEBUG" in suricata_config.features:
                sc_path[3] = "debug"
            cargo_build_target = os.environ.get("CARGO_BUILD_TARGET")
            if cargo_build_target != None :
                sc_path.insert(3, cargo_build_target)
            suricatasc_bin = os.path.join(*sc_path)
        if os.path.exists(suricatasc_bin):
            HAS_SURICATA_SC = True
        else:
            HAS_SURICATA_SC = False
            print("error: suricatasc binary is missing")

    suricata_config.valgrind = args.valgrind
    tdir = os.path.join(TOPDIR, "tests")
    if args.replay:
        # We use one interface, so we cannot have parallel jobs
        if "-j" in sys.argv[1:]:
            print("warning: replay tests cannot run in parallel, do not use -j")
        args.j = 1
        tdir = os.path.join(TOPDIR, "replay")
        try:
            subprocess.check_call(["tcpreplay --version"], shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as tcpr:
            print("Replay tests require tcpreplay")
            return 1
        try:
            subprocess.check_call(["ip a"], shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as ipl:
            print("Cannot run ip a for replay tests")
            return 1
        suricata_config.interface = "sv_"+str(os.getpid())
        try:
            subprocess.check_call(["ip", "link", "add", suricata_config.interface+"_tx", "type", "veth", "peer", "name", suricata_config.interface+"_rx"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as ipl:
            print("Cannot create dummy interface, you can retry as root or with sudo")
            return 1
        try:
            subprocess.check_call(["ip", "link", "set", suricata_config.interface+"_rx", "up"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as ipl:
            print("Rx Interface cannot be set to up")
            return 1
        try:
            subprocess.check_call(["ip", "link", "set", suricata_config.interface+"_tx", "up"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as ipl:
            print("Interface cannot be set to up")
            return 1

    if args.testdir:
        tdir = os.path.abspath(args.testdir)
    # First gather the tests so we can run them in alphabetic order.
    tests = []
    for dirpath, dirnames, filenames in os.walk(tdir, followlinks = True):
        # The top directory is not a test...
        if dirpath == os.path.join(TOPDIR, "tests"):
            continue
        if dirpath == tdir:
            continue
        basename = os.path.basename(dirpath)
        parent = dirpath.replace(tdir, "")
        if args.skip_tests:
            skip_tests_opt = False
            patterns = args.skip_tests.split(",")
            for pattern in patterns:
                if args.exact:
                    if pattern == parent or pattern == basename:
                        skip_tests_opt = True
                        break
                elif parent.find(pattern) > -1:
                    skip_tests_opt = True
                    break
            if skip_tests_opt:
                continue

        # Check if there are sub-test directories
        if "test.yaml" in filenames:
            # gets used by os.walk in this for loop
            dirnames[0:] = []
        else:
            continue

        if not args.patterns:
            tests.append(dirpath)
        else:
            # Add each test only once, even if several patterns match
            for pattern in args.patterns:
                if args.exact:
                    if pattern == parent or pattern == basename:
                        tests.append(dirpath)
                        break
                # also check the parent dir of the test for pattern
                elif parent.find(pattern) > -1:
                    tests.append(dirpath)
                    break

    # Sort alphabetically.
    tests.sort()

    try:
        run_parallel(args.j, tests, args, cwd, suricata_config)
    except KeyboardInterrupt:
        print("\nInterrupted by user")
        return 1
    finally:
        # also on the SystemExit of the signal handler
        if suricata_config.interface != None:
            delete_replay_interface(suricata_config.interface)

    passed = count_dict["passed"]
    failed = count_dict["failed"]
    skipped = count_dict["skipped"]

    print("")
    print("PASSED:  %d" % (passed))
    print("FAILED:  %d" % (failed))
    print("SKIPPED: %d" % (skipped))

    if args.debugfailed:
        if len(failedLogs) > 0:
            print("")
            print("Failed tests debug output:")
        for dirpath in failedLogs:
            print("- Test %s:" % os.path.basename(dirpath))
            for r, d, f in os.walk(dirpath+"/output"):
                for fname in f:
                    path = os.path.join(r, fname)
                    print("  - %s" % path)
                    try:
                        with open(path, "r") as fcontents:
                            try:
                                buf = fcontents.read()
                                print(buf)
                            except:
                                print("    - [Not dumping file that won't utf-8 decode]")
                    except Exception as err:
                        print("Failed to open %s: %s" % (path, str(err)))

    if failed > 0:
        return 1
    return 0

def check_duplicate_keys(loader: yaml.SafeLoader, node):
    ret =  loader.construct_mapping(node)
    keys = []
    for key_node, value_node in node.value:
        if key_node.value in keys:
            raise yaml.constructor.ConstructorError(
                f"Duplicate key '{key_node.value}' found",
                key_node.start_mark,
                "Each key must be unique in YAML mapping",
                key_node.start_mark
            )
        keys.append(key_node.value)
    return ret


yaml.SafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    check_duplicate_keys
)

if __name__ == "__main__":
    sys.exit(main())
