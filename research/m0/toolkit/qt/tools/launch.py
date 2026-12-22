#!/usr/bin/env python3
"""Exec a program with SPIKE_LAUNCH_NS set to CLOCK_MONOTONIC taken right before the exec, so
the program can report "launch to first frame" (SPEC test 4)."""

import os
import sys
import time

os.environ["SPIKE_LAUNCH_NS"] = str(time.clock_gettime_ns(time.CLOCK_MONOTONIC))
os.execv(sys.argv[1], sys.argv[1:])
