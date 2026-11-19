"""Build the license server with its Linux packages included and upload it to Azure App Service.

    python deploy.py                       # app and group from the defaults below
    python deploy.py --app NAME --group RG

The packages are installed here (for Linux, Python 3.12) instead of on Azure: the free plan's
own build step is slow enough to use up its daily CPU allowance.
Needs the Azure CLI (`az login` once).
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_APP = "jarvis-license-krbe22"
DEFAULT_GROUP = "jarvis-license-rg"
FILES = ["app.py", "manage.py", "requirements.txt"]


def build(out_zip: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--target", str(root / "pkgs"),
                        "--platform", "manylinux2014_x86_64", "--implementation", "cp", "--python-version", "3.12",
                        "--only-binary=:all:", "-r", str(HERE / "requirements.txt")], check=True)
        for name in FILES:
            shutil.copy2(HERE / name, root / name)
        with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
            for path in root.rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts:
                    z.write(path, path.relative_to(root).as_posix())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--app", default=DEFAULT_APP)
    parser.add_argument("--group", default=DEFAULT_GROUP)
    args = parser.parse_args()
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        print("The Azure CLI (az) isn't installed: https://aka.ms/installazurecliwindows")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        package = Path(tmp) / "license_server.zip"
        print("Building (Linux packages)...")
        build(package)
        print(f"Uploading {package.stat().st_size // 1024} KB to {args.app}...")
        result = subprocess.run([az, "webapp", "deploy", "-g", args.group, "-n", args.app, "--src-path", str(package),
                                 "--type", "zip", "-o", "none"])
    if result.returncode == 0:
        print(f"Deployed: https://{args.app}.azurewebsites.net/admin")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
