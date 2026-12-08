"""
threat_scan.py — Detect malware and malicious code in files before they are
pushed to a repository.

Complements the secret scanner in bot.py. Pure functions (no I/O), so it is
fully unit-tested offline. Findings use the same shape as the secret scanner
({"label", "snippet"}) plus a "severity", so the existing warning screen works
unchanged. `snippet` is always a short DESCRIPTION, never the matched code.

What it catches
  * native executables / installers (PE, ELF, Mach-O, Java class) and risky
    extensions (.exe .dll .scr .msi .lnk .hta .vbs …)
  * executables disguised as images/documents (MZ header in a .png, …)
  * nested archives (they hide content from every scanner)
  * reverse shells, download-and-execute, encoded PowerShell, obfuscated
    eval/exec payloads, web shells, crypto-miners, destructive commands
  * GitHub Actions workflow injection (pull_request_target + PR head checkout,
    untrusted ${{ github.event.* }} inside run:)
  * "Trojan Source" hidden bidirectional Unicode characters
"""

from __future__ import annotations

import base64
import re
from typing import Iterable

SEV_ORDER = {"critical": 3, "high": 2, "medium": 1}

# ── Binary signatures ───────────────────────────────────────────────────────
_MAGIC = (
    (b"MZ", "Windows executable (PE)", "high"),
    (b"\x7fELF", "Linux executable (ELF)", "high"),
    (b"\xfe\xed\xfa\xce", "macOS executable (Mach-O)", "high"),
    (b"\xfe\xed\xfa\xcf", "macOS executable (Mach-O)", "high"),
    (b"\xce\xfa\xed\xfe", "macOS executable (Mach-O)", "high"),
    (b"\xcf\xfa\xed\xfe", "macOS executable (Mach-O)", "high"),
    (b"\xca\xfe\xba\xbe", "Java class / universal binary", "medium"),
)
_ARCHIVE_MAGIC = (
    (b"PK\x03\x04", "ZIP"), (b"Rar!\x1a\x07", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"\x1f\x8b", "GZIP"), (b"BZh", "BZIP2"), (b"\xfd7zXZ\x00", "XZ"),
)

_DANGEROUS_EXT = {
    "exe": "high", "dll": "high", "scr": "high", "msi": "high", "pif": "high", "com": "high",
    "cpl": "high", "hta": "high", "lnk": "high", "vbs": "high", "vbe": "high", "jse": "high",
    "wsf": "high", "msp": "high", "reg": "medium", "bat": "medium", "cmd": "medium",
    "apk": "medium", "jar": "medium", "so": "medium", "dylib": "medium", "bin": "medium",
}
_ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "tbz2", "txz", "cab", "iso"}
_BENIGN_EXT = {"png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "svg", "txt", "md", "pdf",
               "doc", "docx", "xls", "xlsx", "csv", "json", "mp3", "mp4", "wav", "ttf", "woff", "woff2"}

# ── Content rules: (regex, label, severity) ─────────────────────────────────
_I, _M, _S = re.IGNORECASE, re.MULTILINE, re.DOTALL
_RULES: list[tuple[re.Pattern, str, str]] = [(re.compile(p, f), l, s) for p, l, s, f in [
    # reverse shells / remote access
    (r"bash\s+-i\s*>&?\s*/dev/(tcp|udp)/", "Reverse shell (bash /dev/tcp)", "critical", _I),
    (r"\b(nc|ncat|netcat)\b[^\n]{0,40}\s-[a-z]*e\s+/?\S*(sh|bash|cmd)", "Reverse shell (netcat -e)", "critical", _I),
    (r"os\.dup2\([^)]*fileno\(\)[^)]*\)[\s\S]{0,200}(pty\.spawn|/bin/(ba)?sh|subprocess)", "Reverse shell (Python socket + dup2)", "critical", _I),
    (r"socket\.socket\([^)]*\)[\s\S]{0,300}\.connect\(\([^)]*\)\)[\s\S]{0,300}(subprocess\.(call|Popen)|os\.system|pty\.spawn)", "Possible reverse shell (socket → shell)", "high", _I),
    (r"fsockopen\([^)]*\)[\s\S]{0,200}(exec|shell_exec|system|passthru)\(", "Reverse shell (PHP fsockopen)", "critical", _I),
    # download & execute
    (r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "Download-and-execute (curl|wget piped to shell)", "high", _I),
    (r"(iex|invoke-expression)[^\n]{0,80}(downloadstring|downloadfile|webclient|iwr|invoke-webrequest)", "PowerShell download-and-execute", "critical", _I),
    (r"powershell(\.exe)?[^\n]{0,60}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", "Encoded PowerShell command", "critical", _I),
    (r"certutil[^\n]{0,40}-urlcache|bitsadmin[^\n]{0,40}/transfer", "Windows download LOLBin (certutil/bitsadmin)", "high", _I),
    (r"mshta\s+https?://|regsvr32[^\n]{0,40}/i:https?://", "Remote script execution (mshta/regsvr32)", "critical", _I),
    # obfuscated execution
    (r"\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|atob)\s*\(", "Obfuscated eval() payload", "critical", _I),
    (r"\b(exec|eval)\s*\(\s*(base64\.b64decode|zlib\.decompress|codecs\.decode|bytes\.fromhex|marshal\.loads)\s*\(", "Obfuscated exec() payload (Python)", "critical", _I),
    (r"(Function|setTimeout|setInterval)\s*\(\s*atob\s*\(", "Obfuscated JavaScript payload (atob)", "high", _I),
    (r"String\.fromCharCode\s*\((\s*\d+\s*,){30,}", "Long fromCharCode string (obfuscated script)", "high", _I),
    (r"(\\x[0-9a-f]{2}){40,}", "Long hex-escaped string (shellcode / obfuscation)", "high", _I),
    (r"\bpickle\.loads?\s*\(\s*(base64\.b64decode|urllib|requests)", "Unpickling remote/encoded data", "high", _I),
    # web shells
    (r"<\?php[^?]{0,400}\b(eval|assert|system|passthru|shell_exec|exec)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)", "PHP web shell", "critical", _I | _S),
    (r"preg_replace\s*\(\s*['\"]/[^'\"]*/e['\"]", "PHP preg_replace /e code execution", "high", _I),
    # crypto-miners
    (r"stratum\+(tcp|ssl)://|\bxmrig\b|\bcoinhive\b|cryptonight|minexmr|nanopool\.org|supportxmr", "Cryptocurrency miner", "critical", _I),
    # destructive
    (r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(--no-preserve-root\s+)?/(\s|$|\*)", "Destructive command (rm -rf /)", "critical", _I),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "Fork bomb", "critical", _I),
    (r"\bdd\s+if=/dev/(zero|urandom)\s+of=/dev/(sd|nvme|hd|disk)", "Disk-wiping command (dd)", "critical", _I),
    (r"\bmkfs(\.\w+)?\s+/dev/(sd|nvme|hd)", "Disk formatting command", "critical", _I),
    # credential theft
    (r"(Login Data|Local State|Cookies)[\"'][\s\S]{0,200}(sqlite|CryptUnprotectData)|CryptUnprotectData[\s\S]{0,300}(Login Data|Chrome|Brave|Edge)", "Browser credential stealer", "critical", _I),
    (r"(discord(app)?\.com/api/webhooks/\d+/[\w-]+)[\s\S]{0,400}(token|passw|cookie)|(token|passw|cookie)[\s\S]{0,400}discord(app)?\.com/api/webhooks/", "Possible token/password exfiltration to Discord webhook", "high", _I),
    (r"(~|/home/\w+|\$HOME)/\.ssh/id_\w+[\s\S]{0,200}(requests\.(post|put)|curl|wget|urlopen|fetch\()", "SSH private key exfiltration", "critical", _I),
    (r"\.aws/credentials[\s\S]{0,200}(requests\.(post|put)|curl|wget|urlopen|fetch\()", "Cloud credential exfiltration", "critical", _I),
    # supply chain hooks
    (r"\"(pre|post)install\"\s*:\s*\"[^\"]*(curl|wget|powershell|nc |bash -c|node -e|python -c)", "npm install hook runs shell/network commands", "high", _I),
]]

# ── GitHub Actions ──────────────────────────────────────────────────────────
_WORKFLOW_PATH = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", re.I)
_UNTRUSTED_CTX = re.compile(
    r"\$\{\{\s*github\.(event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label))|"
    r"comment\.body|review\.body|head_commit\.(message|author\.(email|name))|commits\[\d+\]\.message)|head_ref)\s*\}\}",
    re.I)

# Trojan Source: bidi controls
_BIDI = re.compile("[‪-‮⁦-⁩]")


def _finding(label: str, desc: str, severity: str) -> dict:
    return {"label": label, "snippet": desc, "severity": severity}


def _ext(path: str) -> str:
    base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base.rsplit(".", 1)[-1] if "." in base else ""


def head_from_b64(b64: str, n: int = 24) -> bytes:
    """Decode only the first ~n bytes of a base64 string (cheap magic-number check)."""
    chunk = (b64 or "")[: ((n + 2) // 3) * 4]
    try:
        return base64.b64decode(chunk + "=" * (-len(chunk) % 4))
    except Exception:
        return b""


def scan_name_and_magic(path: str, head: bytes) -> list[dict]:
    """Cheap checks: extension, magic number, disguised executables, nested archives."""
    out: list[dict] = []
    ext = _ext(path)
    exe_label = next((l for sig, l, _s in _MAGIC if head.startswith(sig)), None)
    exe_sev = next((s for sig, _l, s in _MAGIC if head.startswith(sig)), "high")
    # "MZ" is two ASCII letters — require a plausible binary header to avoid text starting with "MZ"
    if exe_label and head[:2] == b"MZ" and b"\x00" not in head:
        exe_label = None
    if exe_label:
        if ext in _BENIGN_EXT:
            out.append(_finding("Executable disguised as ." + ext, f"{exe_label} inside a file named .{ext}", "critical"))
        else:
            out.append(_finding("Native executable", exe_label, exe_sev))
    if ext in _DANGEROUS_EXT and not exe_label:
        out.append(_finding("Risky file type", f".{ext} files can run code on a victim's machine", _DANGEROUS_EXT[ext]))
    elif ext in _DANGEROUS_EXT and exe_label and not out:
        out.append(_finding("Risky file type", f".{ext}", _DANGEROUS_EXT[ext]))
    arch = next((name for sig, name in _ARCHIVE_MAGIC if head.startswith(sig)), None)
    if arch or ext in _ARCHIVE_EXT:
        out.append(_finding("Nested archive", "archives inside archives hide their content from scanners", "medium"))
    return out


def scan_text(path: str, text: str) -> list[dict]:
    """Content checks on decoded text."""
    out: list[dict] = []
    seen: set[str] = set()
    for pat, label, sev in _RULES:
        if label not in seen and pat.search(text):
            seen.add(label)
            out.append(_finding(label, "matching code pattern found", sev))
    if _BIDI.search(text):
        out.append(_finding("Trojan Source (hidden bidirectional characters)",
                            "invisible Unicode can make code read differently than it runs", "high"))
    if _WORKFLOW_PATH.search(path.replace("\\", "/")):
        if _UNTRUSTED_CTX.search(text):
            out.append(_finding("GitHub Actions script injection",
                                "untrusted ${{ github.event.* }} value used in a workflow", "high"))
        if re.search(r"pull_request_target", text) and re.search(
                r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref", text):
            out.append(_finding("Dangerous pull_request_target workflow",
                                "checks out untrusted PR code with write access/secrets", "critical"))
    return out


def scan_threats(path: str, data: bytes, deep: bool = True) -> list[dict]:
    """Scan one file. `deep=False` limits work to name + magic number."""
    path = path or ""
    findings = scan_name_and_magic(path, data[:24])
    if deep and data:
        sample = data[:262_144]
        if b"\x00" not in sample[:2048]:
            findings += scan_text(path, sample.decode("utf-8", errors="replace"))
    findings.sort(key=lambda f: -SEV_ORDER.get(f["severity"], 0))
    return findings


def worst(findings: Iterable[dict]) -> str:
    sev = [f.get("severity", "medium") for f in findings]
    return max(sev, key=lambda s: SEV_ORDER.get(s, 0)) if sev else "medium"
