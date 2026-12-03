from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"
DESKTOP = ROOT / "desktop"
VENV_PYTHON = BACKEND / ".venv" / "Scripts" / "python.exe"


def run_step(cmd: list[str], cwd: Path) -> None:
    print(f"\n>>> Running in {cwd}: {' '.join(cmd)}")
    subprocess.run(cmd, cwd=str(cwd), check=True, shell=(cmd[0] == "npm"))


def main() -> None:
    # 1. Generate Windows .ico assets
    run_step([str(VENV_PYTHON), str(DESKTOP / "build_icon.py")], ROOT)

    # 2. Build static Next.js export into frontend/out/
    run_step(["npm", "run", "build"], FRONTEND)
    out_dir = FRONTEND / "out"
    if not out_dir.exists():
        raise RuntimeError(f"Expected Next.js static export at {out_dir}")

    # 3. Package standalone AgentShield.exe via PyInstaller
    icon_file = DESKTOP / "assets" / "agentshield.ico"
    bench_results = ROOT / "benchmarks" / "results"
    assets_dir = DESKTOP / "assets"

    pyinstaller_cmd = [
        str(VENV_PYTHON),
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "AgentShield",
        "--icon",
        str(icon_file),
        "--paths",
        str(BACKEND),
        "--add-data",
        f"{out_dir};frontend_out",
        "--add-data",
        f"{bench_results};benchmarks/results",
        "--add-data",
        f"{assets_dir};desktop/assets",
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "uvicorn.lifespan.on",
        "--hidden-import",
        "clr",
        "--hidden-import",
        "webview.platforms.edgechromium",
        "--hidden-import",
        "pystray._win32",
        "--hidden-import",
        "aiosqlite",
        "--hidden-import",
        "psycopg",
        str(DESKTOP / "launcher.py"),
    ]
    run_step(pyinstaller_cmd, ROOT)
    exe_path = ROOT / "dist" / "AgentShield.exe"
    print(f"\nSUCCESS: Standalone Windows executable created at: {exe_path}")


if __name__ == "__main__":
    main()
