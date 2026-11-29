# PyInstaller spec — run from the project root:  pyinstaller packaging/ecit_endpoint.spec
from pathlib import Path

root = Path(SPECPATH).parent
icon = str(root / "resources" / "ecit_icon.png")   # square; Pillow converts it to .ico

a = Analysis([str(root / "main.py")], pathex=[str(root)],
             datas=[(str(root / "resources"), "resources")],
             excludes=["tkinter", "PySide6.QtWebEngineCore", "PySide6.Qt3DCore", "PySide6.QtPdf",
                       "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtMultimedia"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Endpoint Security Check for Windows",
          console=False, icon=icon)
coll = COLLECT(exe, a.binaries, a.datas, name="Endpoint Security Check for Windows")
