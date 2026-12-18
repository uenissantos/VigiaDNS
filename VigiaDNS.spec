# PyInstaller: gera dist\VigiaDNS\VigiaDNS.exe SEM janela de terminal.
# Uso: build_exe.bat  (ou: pyinstaller --noconfirm VigiaDNS.spec)
# onedir (pasta) em vez de onefile: abre mais rápido, não extrai tudo a cada
# início e os dados (data/, logs/) ficam ao lado do .exe.
from PyInstaller.utils.hooks import collect_all

datas = [('web/index.html', 'web')]
binaries = []
hiddenimports = ['pydivert', 'psutil', 'dnslib', 'pystray', 'PIL']
for pkg in ('pydivert', 'pystray'):  # driver WinDivert (.dll/.sys) vai junto
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'PIL', 'test', 'unittest'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='VigiaDNS',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,          # <-- sem terminal/console
    disable_windowed_traceback=False,
    uac_admin=True,         # pede administrador (DNS/WinDivert precisam)
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='VigiaDNS',
)
