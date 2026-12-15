"""Rebuild the GUI with the installed .NET Framework compiler; no downloads."""
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
compiler = Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
output = ROOT/'一键启动兼容服.exe'
subprocess.run([str(compiler), '/nologo', '/target:winexe', '/platform:anycpu',
    '/optimize+', '/codepage:65001', '/out:'+str(output),
    '/win32manifest:'+str(ROOT/'tools/MyHeroServiceLauncher.manifest'),
    '/reference:System.dll', '/reference:System.Core.dll',
    '/reference:System.Drawing.dll', '/reference:System.Windows.Forms.dll',
    '/reference:System.Web.Extensions.dll', str(ROOT/'tools/MyHeroServiceLauncher.cs')],
    cwd=ROOT, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
print(output)
