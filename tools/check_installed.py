"""Smoke-test the installed wheel; invoke with python -I to exclude the checkout."""
import importlib
import importlib.metadata
import os
from pathlib import Path
import subprocess
import sysconfig
import tempfile


def main():
    site_packages = Path(sysconfig.get_path("purelib")).resolve()
    modules = ("proxy_harvest", "configgen", "mock_mihomo", "compat_matrix", "dns_probe")
    for name in modules:
        module = importlib.import_module(name)
        path = Path(module.__file__).resolve()
        if not path.is_relative_to(site_packages):
            raise RuntimeError(f"{name} was imported outside the installed environment")
    version = importlib.metadata.version("proxy-harvest")
    if importlib.import_module("proxy_harvest").__version__ != version:
        raise RuntimeError("installed metadata and module versions differ")
    with tempfile.TemporaryDirectory(prefix="ph-install-check-") as tmp:
        env = dict(os.environ, PH_BASE_DIR=tmp)
        for name in ("proxy-harvest", "dns-probe"):
            command = Path(sysconfig.get_path("scripts")) / (
                name + (".exe" if os.name == "nt" else ""))
            subprocess.run([str(command), "--help"], cwd=tmp, env=env,
                           check=True, capture_output=True, text=True)
    print(f"Installed wheel {version}: five modules and both CLI entry points passed")


if __name__ == "__main__":
    main()
