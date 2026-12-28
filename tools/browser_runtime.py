"""Validate and stage Chromium runtime files, including Windows SxS metadata."""
import ctypes
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET


ASSEMBLY_NS = '{urn:schemas-microsoft-com:asm.v1}'


def prepare_windows_runtime(directory):
    root = str(directory.resolve())
    if not root.startswith('\\\\?\\'):
        root = ('\\\\?\\UNC\\'+root[2:]) if root.startswith('\\\\') else ('\\\\?\\'+root)
    subprocess.run([str(Path(os.environ['SystemRoot'])/'System32/icacls.exe'),
                    root, '/grant:r', '*S-1-15-2-1:(OI)(CI)(RX)', '*S-1-15-2-2:(OI)(CI)(RX)',
                    '/T', '/Q'], check=True, timeout=30)


def visible_browser_windows(pids):
    from ctypes import wintypes
    user = ctypes.WinDLL('user32', use_last_error=True)
    user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user.IsWindowVisible.argtypes = [wintypes.HWND]
    user.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    found = []

    @callback_type
    def visit(handle, _):
        pid = wintypes.DWORD()
        user.GetWindowThreadProcessId(handle, ctypes.byref(pid))
        if pid.value in pids and user.IsWindowVisible(handle):
            kind, title = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(512)
            user.GetClassNameW(handle, kind, len(kind))
            user.GetWindowTextW(handle, title, len(title))
            if kind.value == 'Chrome_WidgetWin_1':
                found.append(title.value)
        return True

    user.EnumWindows(visit, 0)
    return found


def source_version(source, expected):
    values = {}
    for line in (source/'chrome/VERSION').read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'(MAJOR|MINOR|BUILD|PATCH)=(\d+)', line.strip())
        if not match or match[1] in values:
            raise RuntimeError('Invalid Chromium chrome/VERSION')
        values[match[1]] = match[2]
    if set(values) != {'MAJOR', 'MINOR', 'BUILD', 'PATCH'}:
        raise RuntimeError('Incomplete Chromium chrome/VERSION')
    version = '.'.join(values[key] for key in ('MAJOR', 'MINOR', 'BUILD', 'PATCH'))
    if version != expected:
        raise RuntimeError('Chromium source version differs from chromium.lock.json')
    return version


def required_files(windows, version):
    files = ['chrome.exe', 'chrome.dll', 'chrome_elf.dll', version+'.manifest'] if windows else ['chrome']
    return files+['icudtl.dat', 'resources.pak', 'chrome_100_percent.pak']


def validate_runtime(directory, windows, version):
    for name in required_files(windows, version):
        if not (directory/name).is_file():
            raise RuntimeError('Missing browser runtime: '+name)
    if not windows:
        return
    manifest = directory/(version+'.manifest')
    try:
        assembly = ET.parse(manifest).getroot()
    except ET.ParseError as error:
        raise RuntimeError('Invalid browser assembly manifest: '+manifest.name) from error
    identities = assembly.findall(ASSEMBLY_NS+'assemblyIdentity')
    if (assembly.tag != ASSEMBLY_NS+'assembly' or assembly.get('manifestVersion') != '1.0'
            or len(identities) != 1
            or any(identities[0].get(key) != value for key, value in
                   {'name': version, 'version': version, 'type': 'win32'}.items())):
        raise RuntimeError('Browser assembly identity does not match the Chromium version')
    references = assembly.findall(ASSEMBLY_NS+'file')
    if not any(entry.get('name') == 'chrome_elf.dll' for entry in references):
        raise RuntimeError('Browser assembly manifest does not reference chrome_elf.dll')
    for entry in references:
        name = entry.get('name', '')
        relative = PureWindowsPath(name)
        if not name or relative.drive or relative.root or '..' in relative.parts or ':' in name:
            raise RuntimeError('Invalid browser assembly file reference')
        if not directory.joinpath(*relative.parts).is_file():
            raise RuntimeError('Missing browser assembly file: '+name)


def copy_runtime(output, stage, windows, version):
    validate_runtime(output, windows, version)
    stage.mkdir(parents=True, exist_ok=True)
    names = set(required_files(windows, version)+[
        'chrome_crashpad_handler', 'chrome_sandbox', 'chrome_proxy.exe',
        'chrome_pwa_launcher.exe', 'notification_helper.exe', 'vk_swiftshader_icd.json'])
    for file in output.iterdir():
        if file.is_file() and (file.name in names or file.suffix in {'.dll', '.pak', '.bin', '.dat'}
                               or '.so' in file.name):
            shutil.copy2(file, stage/('chrome-sandbox' if file.name == 'chrome_sandbox' else file.name))
    for directory in ['locales', 'swiftshader', 'resources']:
        if (output/directory).is_dir():
            shutil.copytree(output/directory, stage/directory, dirs_exist_ok=True)
    validate_runtime(stage, windows, version)


def check_activation_context(source, assembly_directory, resource_id=None):
    """Ask Windows to resolve a PE resource or an external application manifest."""
    if os.name != 'nt':
        raise RuntimeError('Windows activation-context validation requires Windows')
    from ctypes import wintypes

    class ActCtx(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.ULONG), ('dwFlags', wintypes.DWORD),
                    ('lpSource', wintypes.LPCWSTR), ('wProcessorArchitecture', wintypes.USHORT),
                    ('wLangId', wintypes.WORD), ('lpAssemblyDirectory', wintypes.LPCWSTR),
                    ('lpResourceName', ctypes.c_void_p), ('lpApplicationName', wintypes.LPCWSTR),
                    ('hModule', wintypes.HMODULE)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateActCtxW.argtypes = [ctypes.POINTER(ActCtx)]
    kernel.CreateActCtxW.restype = wintypes.HANDLE
    kernel.ReleaseActCtx.argtypes = [wintypes.HANDLE]
    kernel.ReleaseActCtx.restype = None
    context = ActCtx()
    context.cbSize = ctypes.sizeof(context)
    context.dwFlags = 0x004  # ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID
    context.lpSource = str(source.resolve())
    context.lpAssemblyDirectory = str(assembly_directory.resolve())
    if resource_id is not None:
        context.dwFlags |= 0x008  # ACTCTX_FLAG_RESOURCE_NAME_VALID
        context.lpResourceName = resource_id  # MAKEINTRESOURCEW
    handle = kernel.CreateActCtxW(ctypes.byref(context))
    if handle == ctypes.c_void_p(-1).value:
        code = ctypes.get_last_error()
        raise RuntimeError(f'Windows activation context failed for {source.name} '
                           f'({code}): {ctypes.FormatError(code).strip()}')
    kernel.ReleaseActCtx(handle)
