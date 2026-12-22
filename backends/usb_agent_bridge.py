#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""
SAN_I_Tools — Transport 3: Thin Bridge to SAN_UEFI USB Agent (`san_agent.py`).
Provides access to UEFI Shell auto-entry, WinPE RAM-disk fallback, and guarded boot_a flash.
"""
from __future__ import annotations

import subprocess
import sys

from core.board_bridge import ResolvedBoardBundle, SanToolsError


def invoke_san_agent(bundle: ResolvedBoardBundle, agent_args: list[str]) -> int:
    agent_py = bundle.san_uefi_dir / "agent" / "san_agent.py"
    if not agent_py.is_file():
        raise SanToolsError(f"SAN_UEFI USB Agent not found: {agent_py}")
    cmd = [sys.executable, str(agent_py), "--board", str(bundle.board_cfg_path), *agent_args]
    proc = subprocess.run(cmd, check=False)
    return int(proc.returncode)
