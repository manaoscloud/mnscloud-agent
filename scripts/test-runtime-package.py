#!/usr/bin/env python3
"""Type-check the runtime files each installer actually declares for copying."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
plans = [
    ("Linux", "install-agent.sh", r"cp '\$\{AGENT_SOURCE_DIR\}/([^']+\.(?:ts|jsonc))'"),
    ("macOS", "install-agent-macos.sh", r"cp '\$\{AGENT_SOURCE_DIR\}/([^']+\.(?:ts|jsonc))'"),
]
for platform, installer, pattern in plans:
    names = re.findall(pattern, (root / "scripts" / installer).read_text())
    assert "main.ts" in names, f"{platform}: runtime copy instructions not found"
    assert "journal-ship.ts" in names, f"{platform}: journal shipper is not packaged"
    with tempfile.TemporaryDirectory() as temporary:
        for name in names:
            shutil.copyfile(root / name, Path(temporary) / name)
        subprocess.run(["deno", "check", str(Path(temporary) / "main.ts")], check=True)
    print(f"{platform}: installed runtime dependency closure verified")

# Windows ships a `deno compile` binary inside the MSI: the compiler follows main.ts imports, and
# the privileged PowerShell scripts must be embedded with --include.
build = (root / "scripts/build-windows.ps1").read_text()
assert "deno compile" in build and "--include windows/ps" in build and "main.ts" in build
assert "      --allow-read `" in build
assert '--allow-run="powershell.exe,msiexec.exe,C:\\Program Files\\MNSCloud\\Agent\\mnscloud-agent-svc.exe"' in build
subprocess.run(["deno", "check", str(root / "main.ts")], check=True)
assert (root / "windows/ps/manifest.json").exists()
assert list((root / "windows/ps").glob("*.ps1")), "Windows privileged scripts not found"
print("Windows: privileged runtime module and PowerShell package are included")

linux = (root / "scripts/install-agent.sh").read_text()
assert "install -m 0755 '${AGENT_SOURCE_DIR}/filesystem-transfer.py' '${install_dir}/filesystem-transfer.py'" in linux
compile((root / "filesystem-transfer.py").read_text(), "filesystem-transfer.py", "exec")
print("Linux: bounded Filesystem helper is included")

# Capability detection and execution must select the installed helper, not a checkout file.
main = (root / "main.ts").read_text()
assert main.count('"/opt/mnscloud/agent/filesystem-transfer.py"') == 2
assert "/opt/mnscloud/mnscloud-agent/filesystem-transfer.py" not in main
assert 'local install_dir="/opt/mnscloud/agent"' in linux
print("Linux: capability detection and job execution use the installed helper")
