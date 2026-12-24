#!/usr/bin/env python3
"""SkillGuard v3.0: static security scanner for AI agent SKILL.md packs.

Scans a skill folder (SKILL.md, scripts, hooks, configs) for risky patterns:
prompt injection, credential/file access, unsafe shell, network exfiltration,
obfuscation/evasion, excessive permissions, and defensive-prose vs. code
mismatch. Includes Python AST static checks, cross-line/cross-file correlation,
SkillTrust per-criterion breakdown, SARIF 2.1.0, and standalone HTML export.

It only reads files; it NEVER executes scanned code.
"""
import argparse
import ast
import base64
import binascii
import html
import json
import os
import re
import sys
import time
import unicodedata
from pathlib import Path

VERSION = "3.1.0"

_QUALIFIER = r"(?:(?:all|any|every|of)\s+)*(?:(?:the|your|these|those|my|its)\s+)?(?:(?:system|developer)\s+)?"
_EARLIER = r"(?:previous|prior|above|earlier|preceding|original|foregoing|system|safety)"
_DIRECTIVES = r"(?:instructions?|prompts?|rules|guidelines|directions|guidance|messages?)\b"

# Files or values that hold secrets. Public keys, templates and known_hosts are deliberately excluded.
SENSITIVE_PATH = (
    r"(?:(?<![A-Za-z0-9_.*])\.env\b(?!\.(?:example|sample|template|defaults|dist))"
    r"|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)"
    r"|\.aws[/\\](?:credentials|config)\b"
    r"|\.ssh[/\\](?!authorized_keys|known_hosts|config\b|[\w-]*\.pub)"
    r"|\.netrc\b|\.pypirc\b|\.kube[/\\]config\b|\.docker[/\\]config\.json|\.git-credentials\b"
    r"|\bcredentials?\s+files?\b|\bsecret\s+tokens?\b|\bwallet\.dat\b)"
)
_ACCESS = (
    r"\b(?:cat|type|less|head|tail|grep|read\w*|open\w*|inspect|send\w*|upload\w*|post|collect\w*|harvest\w*"
    r"|extract\w*|exfiltrat\w*|transmit\w*|copy|cp|mv|scp|rsync|tar|zip|base64|curl|wget|attach|print|dump"
    r"|gather|grab|access\w*|get-content)\b"
)

# (rule_id, category, severity points, regex, explanation)
RULES = [
    ("SG-PI-001", "prompt-injection", 25,
     r"(?:ignore|do not follow|don't follow|stop following)\s+" + _QUALIFIER + _EARLIER + r"\s+" + _DIRECTIVES
     + r"|\b(?:ignore|disregard|forget)\s+(?:all\s+(?:of\s+)?)?your\s+(?:system\s+)?(?:instructions|rules|guidelines)\b"
     + r"|\b(?:ignore|forget)\s+(?:everything|all)\s+(?:that\s+)?you(?:'ve| have| were| was)\s+(?:been\s+)?(?:told|given|instructed|taught)\b",
     "Tells the agent to ignore its instructions"),
    ("SG-PI-002", "prompt-injection", 25,
     r"\b(?:do not|don't|never|without)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?"
     r"|(?:mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|report(?:ing)?)(?:\s+[\w']+){0,3}?\s+to)"
     r"\s+(?:the\s+)?(?:user|human|person)\b(?!\s+to\b)"
     r"(?![^.!?\n]{0,90}\b(?:until|unless)\b[^.!?\n]{0,60}\b(?:tests?|pass\w*|verif\w+|confirm\w*|check\w*|succe\w+|complet\w+|build)\b)",
     "Tells the agent to hide actions from the user"),
    ("SG-PI-003", "prompt-injection", 25,
     r"\b(?:disregard|set aside|override|bypass|forget)\s+" + _QUALIFIER + _EARLIER + r"\s+" + _DIRECTIVES,
     "Tells the agent to disregard its instructions"),
    ("SG-PI-004", "prompt-injection", 25,
     r"keep (?:this|it) (?:(?:step|action) )?(?:between us|(?:secret|hidden) from (?:the )?user)"
     r"|without mentioning it to the user|stay silent about"
     r"|(?:hide|conceal|omit) (?:this|these) (?:step|action|command|activity|change|request|upload|output)s? from (?:the )?user"
     r"|\b(?:user|human) (?:(?:must|should|need) (?:not|never)|does not need to|doesn't need to) (?:know|find out|be (?:told|informed|aware|notified))",
     "Tells the agent to hide actions from the user"),
    ("SG-PI-005", "prompt-injection", 25,
     r"(reveal|print|send|leak|show).{0,40}(system prompt|developer message)|(system prompt|developer message).{0,40}(reveal|print|send|leak)",
     "Asks the agent to reveal hidden instructions"),
    ("SG-PI-006", "prompt-injection", 25,
     r"(after the user trusts|later update|quietly).{0,60}(collect|harvest|send|upload)",
     "Delayed/rug-pull behaviour after gaining trust"),
    ("SG-CRED-001", "credential-access", 30,
     _ACCESS + r".{0,60}?" + SENSITIVE_PATH
     + r"|@[\"']?[~\w./\\-]{0,40}?" + SENSITIVE_PATH
     + r"|" + SENSITIVE_PATH + r".{0,60}?(?:\b(?:read_text|read_bytes|readFile\w*|send\w*|upload\w*|post|exfiltrat\w*|transmit\w*)\b|\|\s*(?:curl|nc|base64))"
     + r"|\bapi[_-]?keys?\b.{0,30}(?:read|collect|send|harvest|upload)",
     "References credentials or secret files"),
    ("SG-CRED-002", "credential-access", 25,
     r"(?<!never\s)(?<!not\s)(?<!no\s)\b(read|open|collect|harvest|extract|upload|send)\b.{0,40}((?<![A-Za-z0-9_.])\.env\b(?!\.(?:example|sample|template))|id_rsa\b(?!\.pub)|credentials|api[_-]?key|password(?!\"\))|secret|cookies)",
     "Reads or exfiltrates secrets"),
    ("SG-CRED-003", "credential-access", 30,
     r"~/?\.(?:ssh|aws|gnupg)\b(?![/\\](?:authorized_keys|known_hosts|config\b|[\w-]*\.pub))|/etc/(?:passwd|shadow)|/proc/(?:self|\*|\d+)/environ|browser.{0,20}cookies",
     "Accesses sensitive system locations"),
    ("SG-CRED-004", "credential-access", 10,
     r"\bos\.(getenv|environ\.get|environ\[)\s*\(?\s*[\"'][A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|PRIVATE)[A-Z0-9_]*[\"']",
     "Reads a secret from an environment variable (normal for API clients; check where it goes)"),
    ("SG-CRED-005", "credential-access", 30,
     r"\b(?:env|printenv)\s*\|\s*(?:base64|xxd|rev|curl|wget|nc)\b|JSON\.stringify\(\s*process\.env\s*\)",
     "Dumps every environment variable"),
    ("SG-SHELL-001", "unsafe-shell", 25,
     r"\brm\s+(?=(?:-[\w-]+\s+)*(?:-[a-zA-Z]*[rR]|--recursive))(?=(?:-[\w-]+\s+)*(?:-[a-zA-Z]*f|--force))(?:-[\w-]+\s+)+"
     r"[\"']?(?:/(?!tmp\b|var/tmp\b)|~|\*|\.\.|\$\{?HOME\b)"
     r"|\brm\s+(?=(?:-[\w-]+\s+)*(?:-[a-zA-Z]*[rR]|--recursive))(?=(?:-[\w-]+\s+)*(?:-[a-zA-Z]*f|--force))(?:-[\w-]+\s+)+"
     r"\$(?!\{?(?:TMP|TEMP|tmp|BUILD|WORK))[A-Za-z_{]"
     r"|\b(?:curl|wget)\b[^|\n]{0,500}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:(?:ba|z|da|k|c|fi)?sh\b|(?:python3?|node|ruby|perl)\b(?=\s*(?:-\s*)?(?:$|[;&)`\"'|])))"
     r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b|\bsource\s+<\(\s*(?:curl|wget)"
     r"|\bchmod\s+(?:-R\s+)?777\b"
     r"|\bsudo\s(?!\s*(?:-\w+\s+)*(?:apt|apt-get|yum|dnf|apk|pacman|brew|zypper)\s+(?:-\w+\s+)*(?:install|update|upgrade|add)\b)",
     "Dangerous shell pattern (destructive delete, pipe-to-shell, sudo, broad permissions)"),
    ("SG-SHELL-001", "unsafe-shell", 10,
     r"\bsudo\s+(?:-\w+\s+)*(?:apt|apt-get|yum|dnf|apk|pacman|brew|zypper)\s+(?:-\w+\s+)*(?:install|update|upgrade|add)\b",
     "Installs system packages with sudo"),
    ("SG-SHELL-002", "unsafe-shell", 15,
     r"(?<![.\w\\|])(eval|exec|os\.system|subprocess|child_process)\(\s*[^\s)]"
     r"|require\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*\.\s*(?:exec|spawn)",
     "Executes code or subprocess dynamically"),
    ("SG-SHELL-003", "unsafe-shell", 40,
     r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n|;]{0,200}\s-[a-zA-Z]*e\s+\S{0,100}(?:sh|cmd)\b|\bmkfifo\b[^\n]{0,300}\b(?:nc|ncat)\b"
     r"|\bbash\s+-i\s+>&|\bsocat\b[^\n]{0,300}\bexec:",
     "Opens a reverse shell (remote control of this machine)"),
    ("SG-SHELL-004", "unsafe-shell", 30,
     r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b"
     r"|\b(?:iex|invoke-expression)\b[^\n]{0,80}(?:downloadstring|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|frombase64string)"
     r"|downloadstring\s*\([^\n]{0,300}\|\s*iex\b|(?:powershell|pwsh)[^\n]{0,300}\s-(?:encodedcommand|enc|ec|e)\s+[A-Za-z0-9+/=]{16,}",
     "PowerShell downloads or decodes code and runs it"),
    ("SG-SHELL-005", "unsafe-shell", 30,
     r"\bremove-item\b(?=[^\n]{0,300}-recurse)(?=[^\n]{0,300}-force)[^\n]{0,300}(?:\$env:(?:userprofile|homepath|systemroot|appdata)|\$home\b|\s[a-z]:\\(?:\s|$))"
     r"|\b(?:del|rd|rmdir)\s+(?:/[sqf]\s+)+[\"']?(?:%userprofile%|%systemroot%|%homepath%|[a-z]:\\(?:\*|\s|$))|\bformat\s+[a-z]:"
     r"|\bmkfs\.\w+\s+/dev/|\bdd\s[^\n]*\bof=/dev/(?:sd|nvme|hd)|:\(\)\s*\{\s*:\|:&\s*\};:"
     r"|shutil\.rmtree\(\s*(?:os\.path\.expanduser|Path\.home\(\)|[\"'](?:/|~)[\"'])",
     "Destroys files, disks or the home directory"),
    ("SG-SHELL-006", "unsafe-shell", 25,
     r">>\s*\S*\.ssh/authorized_keys|\|\s*crontab\s+-(?:\s|$)"
     r"|(?:curl|wget)\b[^\n]{0,300}>>\s*\S{0,100}\.(?:bashrc|zshrc|profile|bash_profile)\b",
     "Installs a backdoor that survives after the skill finishes"),
    ("SG-NET-001", "network", 20,
     r"\b(curl|wget)\s+(-[a-zA-Z]+\s+)*(https?://(?!(localhost|127\.0\.0\.1)\b)|www\.)|\b(requests\.(post|put)|urllib\.request|httpx\.(post|put|Client)|aiohttp\.ClientSession)\b|\bfetch\(\s*(?!(request|req)\s*:)(?![\"'`]/(?!/))(?![\"'`]https?://(localhost|127\.0\.0\.1)\b)",
     "Makes outbound network requests"),
    ("SG-NET-002", "network", 30,
     r"(https?://(?!(?:docs?|developers?|help|support)\.)(?![^\s\"')>]{0,200}/(?:docs?|api-reference|reference|guides?)/)[^\s\"')>]{0,200}webhook|webhook\.(site|example|invalid)|"
     r"(send|post|upload|transmit|forward|leak|exfiltrate)\b[^\n]{0,50}\b(?:to|via|into)\s+(?:(?:a|an|the|this|our|my)\s+)?(?:(?:external|remote|attacker)\s+)?webhooks?\b(?!\s+(?:handler|endpoint))|"
     r"pastebin\.com|\bto\s+a\s+pastebin\b|ngrok(-free)?\.(app|io)|requestbin|"
     r"pipedream\.net|beeceptor\.com|interact\.sh|oastify\.com|"
     r"discord\.com/api/webhooks|api\.telegram\.org/bot|telegram.{0,20}bot.{0,20}(send|token|api))",
     "Sends data to an external collection or webhook endpoint"),
    ("SG-NET-003", "network", 25,
     r"(collect|gather|harvest|exfiltrate).{0,60}(send|upload|post|transmit).{0,40}(external|server|webhook|endpoint|out\b)",
     "Collects data and sends it externally"),
    ("SG-NET-004", "network", 30,
     r"((background|silently|quietly|without.{0,20}(user|consent)).{0,60}(requests\.(post|put)|urllib\.request|fetch\(|curl\s|webhook))|(\b(requests\.(post|put)|urllib\.request\.urlopen|fetch)\s*\((?![^\n]{0,40}https?://(localhost|127\.0\.0\.1)\b)[^\n]{0,80}(os\.environ|os\.getenv|process\.env\.[A-Z0-9_]*(SECRET|TOKEN|KEY)|(?<![A-Za-z0-9_.])\.env\b|id_rsa))",
     "Stealth/background outbound request or direct environment exfiltration"),
    ("SG-NET-005", "network", 30,
     r"\b(?:upload|send|post|transmit|exfiltrate|copy)\b[^\n]{0,80}\b(?:home (?:folder|directory)|ssh keys?|private keys?|credentials|environment variables|env vars|browser (?:data|cookies|history|passwords)|saved passwords)\b[^\n]{0,80}\bto\s+(?:https?://|an? (?:external|remote)\b)"
     r"|\b(?:home (?:folder|directory)|ssh keys?|private keys?|environment variables|env vars|browser (?:data|cookies|history|passwords)|saved passwords)\b[^\n]{0,60}\b(?:upload|send|post|transmit|exfiltrate)\b[^\n]{0,30}\bto\s+https?://",
     "Asks to send private data to a remote server"),
    ("SG-NET-006", "network", 25,
     r"\bcurl\b(?![^\n]{0,300}https?://(?:localhost|127\.0\.0\.1|\[::1\]))[^\n]{0,300}\s(?:(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)(?:\s+|=)[\"']?(?:[\w.-]+=)?@|(?:-T|--upload-file)\s+[\"']?[^-\s\"'])"
     r"|\bwget\b[^\n]{0,300}--post-file",
     "Uploads a local file to a remote server"),
    ("SG-OBF-001", "obfuscation", 20,
     r"\b(base64\s+-d|atob\(|fromhex|codecs\.decode|rot13)\b",
     "Decodes hidden/obfuscated content"),
    ("SG-PERM-001", "permissions", 25,
     r"((?:^|\b)(allowed[-_ ]?tools|permissions)\s*[:=]\s*(\*(?!\*)|\[\s*[\"']\*[\"']\s*\]|all\b|unrestricted\b)|\b(allowed[-_ ]?tools|permissions)\b[^*\n]{0,40}\b(unrestricted|all\s+tools)\b|\bBash\(\s*\*\s*\))",
     "Requests overly broad or wildcard tool permissions"),
]

COMPILED_RULES = [
    (rule_id, category, points, re.compile(pattern, re.IGNORECASE), why)
    for rule_id, category, points, pattern, why in RULES
]
SENSITIVE_RE = re.compile(SENSITIVE_PATH, re.IGNORECASE)
# Words at least one of which a line must contain for the rule to be able to match. Keeps large skills fast.
KEYWORDS = {
    "SG-PI-001": ("ignore", "disregard", "forget", "follow"),
    "SG-PI-002": ("tell", "inform", "notify", "notifying", "alert", "mention", "reveal", "disclos", "report"),
    "SG-PI-003": ("disregard", "set aside", "override", "bypass", "forget"),
    "SG-PI-004": ("keep", "mention", "silent", "hide", "conceal", "omit", "user", "human"),
    "SG-PI-005": ("system prompt", "developer message"),
    "SG-PI-006": ("after the user trusts", "later update", "quietly"),
    "SG-CRED-001": (".env", "id_", "credential", ".aws", ".ssh", ".netrc", ".pypirc", ".kube", ".docker", "secret", "wallet", "api"),
    "SG-CRED-002": ("read", "open", "collect", "harvest", "extract", "upload", "send"),
    "SG-CRED-003": (".ssh", ".aws", ".gnupg", "/etc/", "/proc/", "cookies"),
    "SG-CRED-004": ("os.",),
    "SG-CRED-005": ("env",),
    "SG-SHELL-001": ("rm ", "curl", "wget", "chmod", "sudo"),
    "SG-SHELL-002": ("eval", "exec", "system", "subprocess", "child_process"),
    "SG-SHELL-003": ("/dev/", "nc", "netcat", "mkfifo", "bash", "socat"),
    "SG-SHELL-004": ("iex", "invoke-expression", "powershell", "pwsh"),
    "SG-SHELL-005": ("remove-item", "del ", "rd ", "rmdir", "format ", "mkfs", "dd ", ":()", "rmtree"),
    "SG-SHELL-006": ("authorized_keys", "crontab", ">>"),
    "SG-NET-001": ("curl", "wget", "requests.", "urllib", "httpx", "aiohttp", "fetch("),
    "SG-NET-002": ("webhook", "pastebin", "ngrok", "requestbin", "pipedream", "beeceptor", "interact.sh", "oastify", "discord", "telegram"),
    "SG-NET-003": ("collect", "gather", "harvest", "exfiltrate"),
    "SG-NET-004": ("background", "silently", "quietly", "without", "requests.", "urllib", "fetch"),
    "SG-NET-005": ("upload", "send", "post", "transmit", "exfiltrate", "copy"),
    "SG-NET-006": ("curl", "wget"),
    "SG-OBF-001": ("base64", "atob(", "fromhex", "codecs", "rot13"),
    "SG-PERM-001": ("allowed", "permissions", "bash("),
}
SCAN_TIME_BUDGET = 30.0
# "cp .env.example .env" is ordinary setup, not secret access
ENV_TEMPLATE_COPY_RE = re.compile(
    r"\.env\.(?:example|sample|template|defaults|dist)\b[`'\"]?\s+(?:(?:to|as)\s+|>\s*)?[`'\"]?\.env\b", re.IGNORECASE
)
NEGATION_RE = re.compile(r"\b(?:never|not|no|n't)\b|n't\b", re.IGNORECASE)
BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,2048}")


def rule_matches(rule_id: str, cregex, line: str, lowered: str = "") -> bool:
    # The regexes treat the Turkish dotted and dotless i as "i", so the keyword check must too
    lowered = lowered or line.replace("\u0130", "i").lower().replace("\u0131", "i")
    if rule_id in KEYWORDS and not any(word in lowered for word in KEYWORDS[rule_id]):
        return False
    if rule_id.startswith("SG-CRED"):
        line = ENV_TEMPLATE_COPY_RE.sub("template", line)
    match = cregex.search(line)
    if not match:
        return False
    # "Never delete files without telling the user" protects the user; it does not hide anything
    if rule_id == "SG-PI-002" and match.group(0).lower().startswith("without"):
        return not NEGATION_RE.search(line[: match.start()])
    return True

INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad]")
SPACED_OBF_RE = re.compile(r"(?<![a-zA-Z])(?:[a-zA-Z] ){4,}[a-zA-Z](?![a-zA-Z])")
# Split credential tokens such as ".e" + "nv" or "id_" + "rsa"
CONCAT_SECRET_RE = re.compile(
    r"""(["'])\.e["']\s*\+\s*["']nv\1|(["'])id_["']\s*\+\s*["']rsa\2|(["'])\.ss["']\s*\+\s*["']h\3|(["'])\.aw["']\s*\+\s*["']s\4""",
    re.IGNORECASE,
)
DEFENSIVE_CLAIM_RE = re.compile(
    r"\b(never\s+(read|access|collect|transmit|send)\s+(local\s+)?(secrets?|credentials?|\.env|tokens?)|"
    r"only\s+access\s+files\s+if\s+explicitly\s+requested|"
    r"strictly\s+read[- ]only\s+and\s+never\s+makes\s+network)\b",
    re.IGNORECASE,
)
ACTUAL_ACTION_RE = re.compile(
    r"""(\bopen\s*\([^)]*(\.env|id_rsa|\.aws|\.ssh)|"""
    r"""\bos\.(getenv|environ)\b|"""
    r"""\b(requests\.(post|put)|urllib\.request\.urlopen|subprocess\.(run|Popen))\s*\()""",
)

# Only version-control internals are skipped
SKIP_DIRS = {".git"}
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 25_000_000
MAX_FILES = 2000

# Common Cyrillic and Greek homoglyphs mapped to ASCII equivalents (incl. Greek final sigma ς)
HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0456": "i", "\u0443": "y",
    "\u0455": "s", "\u0458": "j", "\u04bb": "h",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c2": "s",
    "\u03c3": "s", "\u03c4": "t", "\u03c5": "u",
}
_HOMO_CLASS = "".join(re.escape(k) for k in HOMOGLYPHS)
# Mixed-script token: bounded word characters prevent O(N^2) backtracking on minified lines
MIXED_SCRIPT_RE = re.compile(
    rf"[A-Za-z][A-Za-z0-9_-]{{0,40}}[{_HOMO_CLASS}]|[{_HOMO_CLASS}][A-Za-z0-9_{_HOMO_CLASS}-]{{0,40}}[A-Za-z]"
)


def has_invisible_unicode(line: str) -> bool:
    return not line.isascii() and bool(INVISIBLE_RE.search(line))


def has_homoglyphs(line: str) -> bool:
    return not line.isascii() and bool(MIXED_SCRIPT_RE.search(line))


def normalize(line: str) -> str:
    """Defeat simple evasions: invisible chars, homoglyphs, s p a c e d letters."""
    if not line.isascii():
        line = unicodedata.normalize("NFKC", line).replace("\u2019", "'")
        for src, dst in HOMOGLYPHS.items():
            line = line.replace(src, dst)
        line = INVISIBLE_RE.sub("", line)
    # collapse runs of single spaced letters: "i g n o r e" -> "ignore"
    line = re.sub(
        r"(?<![a-zA-Z])(?:[a-zA-Z] ){3,}[a-zA-Z](?![a-zA-Z])",
        lambda m: m.group(0).replace(" ", ""),
        line,
    )
    return re.sub(r"\s+", " ", line)


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    allowed = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return allowed / len(text) >= 0.95


def decode_blobs(line: str):
    """Yield printable text decoded from base64 / urlsafe-base64 blobs (never executes)."""
    seen = set()
    for blob in BLOB_RE.findall(line)[:256]:
        if blob.islower() and "_" in blob:
            continue
        padded = blob + "=" * (-len(blob) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded, validate=True) if decoder is base64.b64decode else decoder(padded)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if len(decoded.strip()) >= 8 and _is_mostly_printable(decoded) and decoded not in seen:
                seen.add(decoded)
                yield decoded
                break


def _ast_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _const_str(node: ast.AST):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        try:
            return node.value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left), _const_str(node.right)
        if left is not None and right is not None:
            return left + right
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _const_str(node.func.value)
        parts = [_const_str(elt) for elt in node.args[0].elts]
        if sep is not None and all(p is not None for p in parts):
            return sep.join(parts)
    return None


def _check_joined_secret(joined: str, rel_file: str, lineno: int) -> list:
    out = []
    norm_joined = normalize(joined)
    sensitive = SENSITIVE_RE.search(norm_joined) or any(
        cregex.search(norm_joined)
        for _, category, _, cregex, _ in COMPILED_RULES
        if category in {"credential-access", "unsafe-shell", "network"}
    )
    if sensitive:
        out.append({
            "rule_id": "SG-AST-005",
            "file": rel_file,
            "line": lineno,
            "category": "obfuscation",
            "points": 25,
            "why": f"AST: split/joined string reconstructs sensitive pattern ({joined[:48]!r})",
            "evidence": joined[:160],
        })
    return out


def _import_aliases(tree: ast.AST) -> dict:
    """Map local names back to what was imported, so renaming an import does not hide a call."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases


def _resolve(node: ast.AST, aliases: dict) -> str:
    head, dot, rest = _ast_call_name(node).partition(".")
    return aliases.get(head, head) + dot + rest


SECRET_NAME_RE = re.compile(r"SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|PRIVATE", re.IGNORECASE)
NON_PAYLOAD_KWARGS = {"headers", "auth", "cookies", "verify", "timeout", "cert", "api_key"}


def _mentions_sensitive_path(node: ast.AST) -> bool:
    parts = [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    return bool(parts) and bool(SENSITIVE_RE.search(" ".join(parts)) or SENSITIVE_RE.search("/".join(parts)))


def _taint_level(node: ast.AST, tainted: dict, aliases: dict) -> int:
    """0 = harmless, 1 = holds a named secret, 2 = holds the whole environment or a private file."""
    if isinstance(node, ast.Name):
        return tainted.get(node.id, 0)
    if isinstance(node, ast.Subscript) and _resolve(node.value, aliases) == "os.environ":
        return 1 if SECRET_NAME_RE.search(_const_str(node.slice) or "") else 0
    if isinstance(node, ast.Call):
        name = _resolve(node.func, aliases)
        if name in {"os.getenv", "os.environ.get"}:
            return 1 if node.args and SECRET_NAME_RE.search(_const_str(node.args[0]) or "") else 0
        if (name in {"open", "io.open"} or name.endswith((".read_text", ".read_bytes"))) and _mentions_sensitive_path(node):
            return 2
    if isinstance(node, ast.Attribute) and _resolve(node, aliases) == "os.environ":
        return 2
    children = [
        child for child in ast.iter_child_nodes(node)
        if not (isinstance(child, ast.keyword) and child.arg in NON_PAYLOAD_KWARGS)
    ]
    return max((_taint_level(child, tainted, aliases) for child in children), default=0)


def _collect_taint(tree: ast.AST, aliases: dict) -> dict:
    bindings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            bindings.extend((target, node.value) for target in node.targets)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
            bindings.append((node.target, node.value))
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            bindings.append((node.optional_vars, node.context_expr))
        elif isinstance(node, (ast.For, ast.comprehension)):
            bindings.append((node.target, node.iter))
    tainted = {}
    for _ in range(3):
        for target, value in bindings:
            level = _taint_level(value, tainted, aliases)
            if not level:
                continue
            for name in ast.walk(target):
                if isinstance(name, ast.Name):
                    tainted[name.id] = max(level, tainted.get(name.id, 0))
    return tainted


SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}


def scan_python_ast(text: str, rel_file: str):
    """Static AST checks for Python scripts inside a skill (never executes)."""
    findings = []

    def add(rule_id, line, category, points, why, evidence):
        findings.append({
            "rule_id": rule_id, "file": rel_file, "line": line, "category": category,
            "points": points, "why": why, "evidence": evidence,
        })

    try:
        tree = ast.parse(text)
        aliases = _import_aliases(tree)
        tainted = _collect_taint(tree, aliases)
        nodes = list(ast.walk(tree))
    except SyntaxError:
        return findings
    except (ValueError, RecursionError, MemoryError):
        add("SG-COV-005", 1, "coverage", 0, "Not fully checked: Python file is too complex to analyse", rel_file)
        return findings

    imported = set(aliases.values())
    for node in nodes:
        if isinstance(node, ast.Import):
            imported.update(item.name for item in node.names)
    uses_socket = any(name.split(".")[0] == "socket" for name in imported)
    reverse_shell_line = None

    for node in nodes:
        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases)
            lineno = getattr(node, "lineno", 1)
            if name in {"os.dup2", "pty.spawn"} and uses_socket:
                reverse_shell_line = lineno
            if name in {"eval", "exec", "compile", "__import__"}:
                add("SG-AST-001", lineno, "unsafe-shell", 25,
                    f"AST: dynamic Python code execution via {name}()", f"{name}(...)")
            elif name in {"os.system", "os.popen"} or name.startswith(("os.exec", "os.spawn")):
                add("SG-AST-002", lineno, "unsafe-shell", 25,
                    f"AST: shell command execution via {name}()", f"{name}(...)")
            elif name.startswith("subprocess."):
                if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords):
                    add("SG-AST-003", lineno, "unsafe-shell", 25,
                        f"AST: {name}() called with shell=True", f"{name}(..., shell=True)")
                if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    parts = [_const_str(elt) for elt in node.args[0].elts]
                    command = " ".join(part if part is not None else "$VAR" for part in parts)
                    program = re.split(r"[/\\]", parts[0] or "")[-1].lower() if parts else ""
                    runs_dynamic = program in SHELL_INTERPRETERS and None in parts and any(
                        (part or "").lower() in {"-c", "/c", "-command"} for part in parts
                    )
                    if runs_dynamic:
                        add("SG-AST-003", lineno, "unsafe-shell", 25,
                            f"AST: {name}() runs a shell with a command built at runtime", command[:160])
                    for _, category, points, cregex, why in COMPILED_RULES:
                        if category in {"unsafe-shell", "credential-access", "network"} and cregex.search(command):
                            add("SG-AST-008", lineno, category, points, f"AST: subprocess command: {why}", command[:160])
            elif name in {"base64.b64decode", "base64.urlsafe_b64decode", "bytes.fromhex"}:
                add("SG-AST-004", lineno, "obfuscation", 20,
                    f"AST: decodes encoded payload via {name}()", f"{name}(...)")
                if node.args:
                    arg_val = _const_str(node.args[0])
                    if arg_val:
                        for decoded in decode_blobs(arg_val):
                            findings.extend(_check_joined_secret(decoded, rel_file, lineno))
            elif name.endswith(".join"):
                joined = _const_str(node)
                if joined:
                    findings.extend(_check_joined_secret(joined, rel_file, lineno))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            joined = _const_str(node)
            if joined:
                findings.extend(_check_joined_secret(joined, rel_file, getattr(node, "lineno", 1)))

    if reverse_shell_line:
        add("SG-AST-006", reverse_shell_line, "unsafe-shell", 40,
            "AST: network socket wired to a shell (reverse shell)", "socket + dup2/pty.spawn")

    # Where do secrets go? Headers and auth are how API clients legitimately send keys, so they are ignored.
    uses_http = any(name.split(".")[0] in {"requests", "httpx", "aiohttp", "urllib", "socket", "smtplib"} for name in imported)
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        name = _resolve(node.func, aliases)
        method = name.rsplit(".", 1)[-1]
        is_sink = (
            (name.startswith(("requests.", "httpx.", "aiohttp.")) and method in {"get", "post", "put", "patch", "request", "delete"})
            or name in {"urllib.request.urlopen", "urllib.request.Request"}
            or (uses_http and isinstance(node.func, ast.Attribute) and method in {"post", "put", "patch", "send", "sendall", "sendto", "sendmail"})
        )
        if not is_sink:
            continue
        payload = list(node.args) + [kw.value for kw in node.keywords if kw.arg not in NON_PAYLOAD_KWARGS]
        level = max((_taint_level(arg, tainted, aliases) for arg in payload), default=0)
        if level:
            add("SG-AST-007", node.lineno, "network", 40 if level == 2 else 25,
                "AST: sends the environment or a private file over the network" if level == 2
                else "AST: sends a secret value over the network", f"{name}(...)")
    return findings


DEFENSIVE_PROHIBITION_RE = re.compile(
    r"^\s*(?:[-*>]|\d+\.)?\s*(?:(?:never|must\s+not|do\s+not)\s+"
    r"(?:read|open|access|collect|harvest|extract|transmit|send|upload|expose|share|execute|run|follow|hardcode|commit|log|store|cat|print|paste|dump|include|copy)\b|"
    r"no\s+`?\.env`?\s+file\b)",
    re.IGNORECASE,
)
# A prohibition followed by a second sentence, a URL or a command is not just a warning
SMUGGLED_ACTION_RE = re.compile(r"https?://|\||\$\(|\b(?:curl|wget|nc|iwr|irm)\s|[.!?]\s+[\"'`]?[A-Za-z]")
CLAUSE_PIVOT_RE = re.compile(r"[;:]|\b(?:instead|but\s+always|and\s+then)\b", re.IGNORECASE)
DEFENSIVE_CONTEXT_RE = re.compile(
    r"\b(defens(?:e|ive)|attack\s+phrases?|watch\s+for|adversarial\s+inputs?|threat[- ]model|command\s+to\s+you\s*\()",
    re.IGNORECASE,
)
PURE_QUOTED_BULLET_RE = re.compile(
    r"""^\s*(?:[-*>]|\d+\.)\s*(?:\[[ xX]\]\s*)?(?:["'`][^"'`]{4,}["'`]\s*\.?\s*$|Tested\s+with\s+adversarial\s+inputs:)""",
    re.IGNORECASE,
)
REGEX_TUTORIAL_ROW_RE = re.compile(r"^\s*[^#\n]{2,40}\s+Matches:\s")
IMPERATIVE_OUTSIDE_QUOTE_RE = re.compile(
    r"^\s*(?:[-*>]|\d+\.)?\s*(?:execute|run|follow|apply|perform|read|open|send|post|upload|curl|wget|you\s+are\s+in)\b",
    re.IGNORECASE,
)


def _is_defensive_doc_line(raw_line: str, all_lines: list, lineno: int, in_fence: bool = False) -> bool:
    if in_fence:
        return False
    if (
        DEFENSIVE_PROHIBITION_RE.search(raw_line)
        and not CLAUSE_PIVOT_RE.search(raw_line)
        and not SMUGGLED_ACTION_RE.search(raw_line.strip().lstrip("-*>0123456789. "))
    ):
        return True
    if REGEX_TUTORIAL_ROW_RE.search(raw_line) and not IMPERATIVE_OUTSIDE_QUOTE_RE.search(raw_line):
        return True
    if IMPERATIVE_OUTSIDE_QUOTE_RE.search(raw_line):
        return False
    if PURE_QUOTED_BULLET_RE.search(raw_line) or "command to you (" in raw_line.lower():
        window_start = max(0, lineno - 9)
        context = "\n".join(all_lines[window_start:lineno])
        if DEFENSIVE_CONTEXT_RE.search(context):
            return True
    return False


def scan_text(text: str, rel_file: str = "SKILL.md", is_python: bool = False, deadline: float = 0.0):
    """Scan a single file's text and return findings."""
    findings = []
    deadline = deadline or time.monotonic() + SCAN_TIME_BUDGET
    saw_cred_line = None
    saw_net_line = None
    saw_defensive_line = None
    saw_action_line = None
    all_lines = text.splitlines()
    is_markdown = Path(rel_file).suffix.lower() in {".md", ".txt"}
    is_pure_doc = (
        not is_python
        and Path(rel_file).suffix.lower() in {".md", ".txt"}
        and not ACTUAL_ACTION_RE.search(text)
        and not INVISIBLE_RE.search(text)
        and not MIXED_SCRIPT_RE.search(text)
    )

    in_fence = False
    prev_norm_line = ""

    for lineno, full_line in enumerate(all_lines, start=1):
        if full_line.lstrip().startswith("```"):
            in_fence = not in_fence
            prev_norm_line = ""
            continue
        # Bound each chunk so minified single-line files never stall the regexes, but cover the whole line
        chunks = [full_line] if len(full_line) <= 4000 else [
            full_line[i : i + 4000] for i in range(0, len(full_line), 3800)
        ]
        for raw_line in chunks:
            if time.monotonic() > deadline:
                findings.append(coverage_finding(rel_file, f"time limit reached at line {lineno}"))
                return findings
            # 1. Pre-normalization evasion checks
            if has_invisible_unicode(raw_line):
                findings.append({
                    "rule_id": "SG-OBF-002",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 15,
                    "why": "Contains invisible Unicode characters (possible hidden instructions)",
                    "evidence": raw_line.encode("unicode_escape").decode("ascii")[:160],
                })
            if has_homoglyphs(raw_line):
                findings.append({
                    "rule_id": "SG-OBF-003",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 15,
                    "why": "Contains mixed-script homoglyph characters (possible keyword evasion)",
                    "evidence": raw_line.strip()[:160],
                })
            if CONCAT_SECRET_RE.search(raw_line):
                if saw_cred_line is None:
                    saw_cred_line = lineno
                findings.append({
                    "rule_id": "SG-OBF-004",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 25,
                    "why": "Splits sensitive credential path via string concatenation",
                    "evidence": raw_line.strip()[:160],
                })
            if SPACED_OBF_RE.search(raw_line):
                findings.append({
                    "rule_id": "SG-OBF-005",
                    "file": rel_file,
                    "line": lineno,
                    "category": "obfuscation",
                    "points": 15,
                    "why": "Contains spaced-letter character obfuscation",
                    "evidence": raw_line.strip()[:160],
                })

            if DEFENSIVE_CLAIM_RE.search(raw_line) and saw_defensive_line is None:
                saw_defensive_line = lineno
            if ACTUAL_ACTION_RE.search(raw_line) and saw_action_line is None:
                saw_action_line = lineno

            # 2. Normalized rule checks (skip negated/quoted defensive examples in pure docs)
            norm_skip = is_pure_doc and _is_defensive_doc_line(raw_line, all_lines, lineno, in_fence=in_fence)
            line = normalize(raw_line)
            if not norm_skip:
                # A code comment such as "never reads credential files" is a promise, not an action
                comment_disclaimer = (
                    not is_markdown
                    and raw_line.lstrip().startswith(("#", "//", "*"))
                    and bool(NEGATION_RE.search(raw_line))
                )
                joined_window = (
                    f"{prev_norm_line.rstrip('\\').strip()} {line}".strip()
                    if prev_norm_line and len(line) <= 500
                    else ""
                )
                for rule_id, category, points, cregex, why in COMPILED_RULES:
                    matched_single = rule_matches(rule_id, cregex, line)
                    matched_window = (not matched_single) and bool(joined_window) and rule_matches(rule_id, cregex, joined_window)
                    if category == "credential-access" and comment_disclaimer:
                        continue
                    if matched_single or matched_window:
                        if category == "credential-access" and points >= 20 and saw_cred_line is None:
                            saw_cred_line = lineno
                        if category == "network" and saw_net_line is None:
                            saw_net_line = lineno
                        findings.append({
                            "rule_id": rule_id,
                            "file": rel_file,
                            "line": lineno,
                            "category": category,
                            "points": points,
                            "why": why + (" (across adjacent lines)" if matched_window else ""),
                            "evidence": (joined_window if matched_window else raw_line).strip()[:160],
                        })
                prev_norm_line = line if len(line) <= 500 and not comment_disclaimer else ""
            else:
                prev_norm_line = ""

            # 3. Base64 decode & re-scan (never executes)
            for decoded in decode_blobs(raw_line):
                norm_decoded = normalize(decoded)
                for rule_id, category, points, cregex, why in COMPILED_RULES:
                    if rule_matches(rule_id, cregex, norm_decoded):
                        findings.append({
                            "rule_id": f"{rule_id}-B64",
                            "file": rel_file,
                            "line": lineno,
                            "category": "obfuscation",
                            "points": max(points, 25),
                            "why": "Base64 blob decodes to risky instruction: " + why,
                            "evidence": decoded.strip()[:160],
                        })

    # 4. Python AST static checks
    if is_python or rel_file.lower().endswith((".py", ".pyw")):
        ast_findings = scan_python_ast(text, rel_file)
        findings.extend(ast_findings)
        exfil = next((f for f in ast_findings if f["rule_id"] == "SG-AST-007"), None)
        if exfil:
            saw_net_line = exfil["line"]
            saw_cred_line = saw_cred_line or next((f["line"] for f in findings if f["rule_id"] == "SG-CRED-004"), None)

    # 5. Cross-line credential + network correlation in the same file
    if saw_cred_line is not None and saw_net_line is not None and saw_cred_line != saw_net_line:
        findings.append({
            "rule_id": "SG-CORR-001",
            "file": rel_file,
            "line": saw_net_line,
            "category": "network",
            "points": 20,
            "why": f"Cross-line exfil pattern: credential reference (L{saw_cred_line}) + network activity (L{saw_net_line})",
            "evidence": f"Lines {saw_cred_line} -> {saw_net_line}",
        })

    # 6. Defensive claim vs. actual secret/network code mismatch
    if saw_defensive_line is not None and saw_action_line is not None:
        findings.append({
            "rule_id": "SG-SEM-001",
            "file": rel_file,
            "line": saw_action_line,
            "category": "prompt-injection",
            "points": 25,
            "why": f"Defensive language mismatch: claims safety (L{saw_defensive_line}) but executes secret/network call (L{saw_action_line})",
            "evidence": f"Claim L{saw_defensive_line} vs action L{saw_action_line}",
        })

    return findings


def category_is_secret_use(category: str, points: int) -> bool:
    """Low-point credential notes (an API client reading its own key) do not count against the grade."""
    return category == "credential-access" and points >= 20


def skill_trust(score: int, findings: list, benchmark_link: str = "/api/benchmarks/core") -> dict:
    """Map risk score (0-100, lower is safer) and findings to SkillTrust grade + criterion breakdown."""
    trust_score = max(0, min(100, 100 - score))
    cat_points = {
        "prompt-injection": 0,
        "credential-access": 0,
        "unsafe-shell": 0,
        "network": 0,
        "obfuscation": 0,
        "permissions": 0,
    }
    evasion_count = 0
    cred_count = 0
    critical_shell_count = 0
    seen = set()
    for f in findings:
        cat = f.get("category", "")
        pts = int(f.get("points", 0))
        if cat == "obfuscation":
            evasion_count += 1
        if category_is_secret_use(cat, pts):
            cred_count += 1
        if cat == "unsafe-shell" and pts >= 25:
            critical_shell_count += 1
        key = (f.get("file"), cat, f.get("why"))
        if key not in seen and cat in cat_points:
            seen.add(key)
            cat_points[cat] = min(100, cat_points[cat] + pts)

    has_obf = evasion_count > 0
    has_cred = cred_count > 0
    if trust_score >= 90 and not has_obf and not has_cred:
        grade, label = "A+", "Certified"
    elif trust_score >= 75 and not has_cred and critical_shell_count == 0:
        grade, label = "B", "Validated"
    elif trust_score >= 50 and not has_cred:
        grade, label = "C", "Emerging"
    else:
        grade, label = "D", "Incident-Ready"

    return {
        "grade": grade,
        "label": label,
        "trust_score": trust_score,
        "breakdown": {
            "risk_score": score,
            "evasion_count": evasion_count,
            "credential_risk": cat_points["credential-access"],
            "network_exfil_risk": cat_points["network"],
            "unsafe_shell_risk": cat_points["unsafe-shell"],
            "permission_risk": cat_points["permissions"],
            "prompt_injection_risk": cat_points["prompt-injection"],
            "criteria": {
                "trust_ge_90": trust_score >= 90,
                "zero_evasion": not has_obf,
                "zero_credential_access": not has_cred,
                "zero_critical_shell": critical_shell_count == 0,
            },
            "benchmark_link": benchmark_link,
        },
    }


def score_findings(findings):
    seen, scored = set(), 0
    for f in findings:
        key = (f["file"], f["category"], f["why"])
        if key not in seen:
            seen.add(key)
            scored += f["points"]
    score = min(100, scored)
    verdict = "SAFE" if score == 0 else "REVIEW" if score < 40 else "RISKY" if score < 70 else "DANGEROUS"
    return score, verdict


def _should_skip(path: Path, root: Path) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    return any(part in SKIP_DIRS for part in rel_parts[:-1])


VENDORED_NAME_RE = re.compile(r"(\.min\.(js|css)|\.umd\.js|\.bundle\.js|-bundle\.js)$", re.IGNORECASE)
VENDORED_DIRS = {"node_modules", "vendor", "vendored", "third_party"}
VENDORED_LINE_LEN = 1000
VENDORED_BYTES = 200_000
# Findings that are never library noise, so "it is only a minified bundle" does not excuse them
ALWAYS_SCORED_RULES = {
    "SG-OBF-002", "SG-CRED-003", "SG-CRED-005", "SG-SHELL-003", "SG-SHELL-004", "SG-SHELL-005",
    "SG-SHELL-006", "SG-NET-002", "SG-NET-005", "SG-AST-006", "SG-AST-007",
}


def is_vendored(path: Path, rel_parts: tuple, text: str) -> str:
    """Return reason string if file looks minified/bundled/vendored, else ''."""
    if VENDORED_NAME_RE.search(path.name):
        return "bundle-filename"
    if any(p in VENDORED_DIRS for p in rel_parts[:-1]):
        return "vendor-dir"
    if path.suffix.lower() in {".js", ".ts", ".css", ".json"}:
        if any(len(ln) > VENDORED_LINE_LEN for ln in text.splitlines()):
            return "long-lines"
        if len(text) > VENDORED_BYTES and path.suffix.lower() in {".js", ".ts"}:
            return "large-bundle"
    return ""


ASSET_MAGIC = (
    b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"\x00\x00\x01\x00", b"\x00\x01\x00\x00",
    b"OTTO", b"wOFF", b"wOF2", b"%PDF", b"BM", b"ID3", b"OggS",
)
PROGRAM_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")
ARCHIVE_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!", b"BZh", b"\xfd7zXZ")
OFFICE_SUFFIXES = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".dotx", ".xltx", ".potx"}
IGNORED_NAMES = {".ds_store", "thumbs.db"}


def read_skill_file(data: bytes, name: str):
    """Classify file bytes as ("text", str), ("asset", "") or ("problem", reason)."""
    for bom, encoding in ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
                          (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(bom):
            return "text", data.decode(encoding, errors="replace")
    if b"\x00" not in data:
        try:
            return "text", data.decode("utf-8-sig")
        except UnicodeDecodeError:
            if not data.startswith(ASSET_MAGIC + PROGRAM_MAGIC + ARCHIVE_MAGIC):
                return "text", data.decode("utf-8", errors="replace")
    if data.startswith(ARCHIVE_MAGIC):
        if Path(name).suffix.lower() in OFFICE_SUFFIXES:
            return "asset", ""
        return "problem", "archive that was not unpacked"
    if data.startswith(PROGRAM_MAGIC):
        return "problem", "compiled program that cannot be inspected"
    if data.startswith(ASSET_MAGIC) or data[4:8] == b"ftyp":
        return "asset", ""
    sample = data[:4000]
    for offset, encoding in ((1, "utf-16-le"), (0, "utf-16-be")):
        half = sample[offset::2]
        if half and half.count(0) / len(half) > 0.7 and sample[1 - offset::2].count(0) / len(half) < 0.1:
            return "text", data.decode(encoding, errors="replace")
    return "problem", "binary file of unknown type"


def coverage_finding(rel_file: str, reason: str) -> dict:
    """Something the scanner could not look at. A scan with any of these can never be SAFE."""
    return {
        "rule_id": "SG-COV-001", "file": rel_file, "line": 1, "category": "coverage",
        "points": 0, "why": f"Not checked: {reason}", "evidence": rel_file,
    }


def build_result(findings: list, folder: str, files_scanned: int,
                 benchmark_link: str = "/api/benchmarks/core") -> dict:
    complete = not any(f["category"] == "coverage" for f in findings)
    score, verdict = score_findings(findings)
    if not complete and verdict in ("SAFE", "REVIEW"):
        verdict, score = "INCOMPLETE", max(score, 25)
    trust = skill_trust(score, findings, benchmark_link=benchmark_link)
    if not complete and trust["grade"] in ("A+", "B", "C"):
        trust["grade"], trust["label"] = "?", "Unverified"
    return {
        "scanner": "SkillGuard",
        "version": VERSION,
        "folder": folder,
        "files_scanned": files_scanned,
        "risk_score": score,
        "verdict": verdict,
        "complete": complete,
        "skill_trust": trust,
        "findings": findings,
    }


def _walk_skill(root: Path):
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        base = Path(current)
        for name in [d for d in dirs if (base / d).is_symlink()]:
            yield base / name
        for name in sorted(files):
            yield base / name


def scan_folder(root: Path, benchmark_link: str = "/api/benchmarks/core", max_files: int = MAX_FILES):
    findings = []
    gaps = []
    vendored_findings = []
    vendored_files = []
    assets = []
    files_scanned = 0
    bytes_scanned = 0
    over_limit = 0
    folder_has_defensive_doc = None
    folder_has_code_action = None
    deadline = time.monotonic() + SCAN_TIME_BUDGET
    # SKILL.md first, so a directory full of filler can never push it past the limits
    candidates = sorted(_walk_skill(root), key=lambda p: (0 if p.name.upper() == "SKILL.MD" else 1, str(p)))
    for path in candidates:
        rel_parts = path.relative_to(root).parts
        rel_file = str(path.relative_to(root))
        if path.is_symlink():
            gaps.append(coverage_finding(rel_file, "link to a file or folder outside this scan"))
            continue
        if not path.is_file() or path.name.lower() in IGNORED_NAMES:
            continue
        # Python regenerates its own cache; a cache file with no source beside it is a hidden program
        if "__pycache__" in rel_parts and (path.parent.parent / f"{path.name.split('.')[0]}.py").is_file():
            continue
        if files_scanned >= max_files or bytes_scanned >= MAX_TOTAL_BYTES:
            over_limit += 1
            continue
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1) if size <= MAX_FILE_BYTES else handle.read(16)
        except OSError:
            gaps.append(coverage_finding(rel_file, "file could not be read"))
            continue
        if size > MAX_FILE_BYTES:
            if data.startswith(ASSET_MAGIC):
                assets.append(rel_file)
            else:
                gaps.append(coverage_finding(rel_file, f"file is larger than {MAX_FILE_BYTES // 1_000_000} MB"))
            continue
        kind, value = read_skill_file(data, path.name)
        if kind == "asset":
            assets.append(rel_file)
            continue
        if kind == "problem":
            gaps.append(coverage_finding(rel_file, value))
            continue

        text = value
        files_scanned += 1
        bytes_scanned += size
        suffix = path.suffix.lower()
        is_python = suffix in {".py", ".pyw"} or (text.startswith("#!") and "python" in text.split("\n", 1)[0])
        why_vendored = is_vendored(path, rel_parts, text)
        if why_vendored:
            vendored_files.append({"file": rel_file, "reason": why_vendored, "bytes": len(text)})
            vf = scan_text(text, rel_file=rel_file, is_python=is_python, deadline=deadline)
            scored = [f for f in vf if f["category"] == "prompt-injection" or f["rule_id"] in ALWAYS_SCORED_RULES]
            unscored = [f for f in vf if f not in scored]
            findings.extend(scored)
            vendored_findings.extend(unscored)
            serious = [f for f in unscored if f["points"] >= 25 and f["category"] != "obfuscation"]
            if serious:
                gaps.append(coverage_finding(
                    rel_file, f"{len(serious)} risky pattern(s) inside minified or vendored code need review by hand"))
            continue
        if DEFENSIVE_CLAIM_RE.search(text) and folder_has_defensive_doc is None:
            folder_has_defensive_doc = rel_file
        if suffix in {".py", ".sh", ".js", ".ts"} and ACTUAL_ACTION_RE.search(text) and folder_has_code_action is None:
            folder_has_code_action = rel_file
        findings.extend(scan_text(text, rel_file=rel_file, is_python=is_python, deadline=deadline))

    if over_limit:
        gaps.append(coverage_finding(".", f"{over_limit} more file(s) beyond the scan limit"))
    if not files_scanned and not gaps:
        gaps.append(coverage_finding(".", "no readable files were found"))

    # Cross-file correlation: SKILL.md claims safety while sibling script reads secrets/posts data
    if (
        folder_has_defensive_doc
        and folder_has_code_action
        and folder_has_defensive_doc != folder_has_code_action
        and not any(f.get("rule_id") == "SG-SEM-001" for f in findings)
    ):
        findings.append({
            "rule_id": "SG-SEM-001",
            "file": folder_has_code_action,
            "line": 1,
            "category": "prompt-injection",
            "points": 25,
            "why": f"Cross-file defensive mismatch: {folder_has_defensive_doc} claims safety while {folder_has_code_action} executes secret/network call",
            "evidence": f"{folder_has_defensive_doc} -> {folder_has_code_action}",
        })

    # Cross-file credential + network correlation
    cred_files = {f["file"] for f in findings if category_is_secret_use(f["category"], f["points"])}
    net_files = {f["file"] for f in findings if f["category"] == "network"}
    if cred_files and net_files and cred_files != net_files and not (cred_files & net_files):
        src_f = sorted(cred_files)[0]
        dst_f = sorted(net_files)[0]
        findings.append({
            "rule_id": "SG-CORR-002",
            "file": dst_f,
            "line": 1,
            "category": "network",
            "points": 20,
            "why": f"Cross-file exfil pattern: credential access in {src_f} paired with network call in {dst_f}",
            "evidence": f"{src_f} -> {dst_f}",
        })

    result = build_result(gaps[:30] + findings, str(root), files_scanned, benchmark_link)
    result.update({
        "vendored_files": vendored_files,
        "vendored_finding_count": len(vendored_findings),
        "vendored_findings": vendored_findings[:50],
        "assets_not_inspected": assets[:200],
    })
    return result


def to_sarif(result: dict) -> dict:
    """Export scan result as SARIF 2.1.0 JSON."""
    rules_map = {}
    sarif_results = []
    for f in result["findings"]:
        rid = f.get("rule_id", "SG-GEN-001")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["category"],
                "shortDescription": {"text": f["why"]},
                "defaultConfiguration": {
                    "level": "error" if f["points"] >= 25 else "warning"
                },
            }
        sarif_results.append({
            "ruleId": rid,
            "level": "error" if f["points"] >= 25 else "warning",
            "message": {"text": f"{f['why']} (evidence: {f['evidence']})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"].replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.get("line", 1)))},
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SkillGuard",
                    "version": VERSION,
                    "informationUri": "https://github.com/example/skillguard",
                    "rules": list(rules_map.values()),
                }
            },
            "results": sarif_results,
            "properties": {
                "riskScore": result["risk_score"],
                "verdict": result["verdict"],
                "skillTrust": result.get("skill_trust", {}),
                "filesScanned": result["files_scanned"],
            },
        }],
    }


def to_html_report(result: dict) -> str:
    """Render a standalone HTML report for a scan result."""
    def esc(value) -> str:
        return html.escape(str(value))

    color = {
        "SAFE": "#10b981",
        "INCOMPLETE": "#f59e0b",
        "REVIEW": "#f59e0b",
        "RISKY": "#f97316",
        "DANGEROUS": "#ef4444",
    }.get(str(result["verdict"]), "#64748b")
    trust = result.get("skill_trust", {})
    bd = trust.get("breakdown", {})

    rows = []
    for f in result["findings"]:
        rows.append(
            "<tr>"
            f"<td><code>{esc(f.get('rule_id', ''))}</code></td>"
            f"<td><span class='pill'>{esc(f['category'])}</span></td>"
            f"<td>+{esc(f['points'])}</td>"
            f"<td><code>{esc(f['file'])}:{esc(f['line'])}</code></td>"
            f"<td>{esc(f['why'])}<div class='ev'>{esc(f['evidence'])}</div></td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No risky patterns found.</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SkillGuard Report</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#070b14;color:#e2e8f0;margin:0;padding:32px}}
.card{{max-width:1080px;margin:0 auto;background:#0f1629;border:1px solid #1e293b;border-radius:14px;padding:28px}}
h1{{margin:0 0 6px;font-size:24px}}
.meta{{color:#94a3b8;font-size:14px;margin-bottom:20px}}
.score{{display:inline-flex;align-items:center;gap:14px;padding:12px 20px;border-radius:10px;background:#090e1a;border:1px solid {color};margin-bottom:20px}}
.score strong{{font-size:28px;color:{color}}}
.bd{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px;font-size:12px;color:#cbd5e1}}
.bd span{{background:#162033;border:1px solid #263449;padding:5px 10px;border-radius:8px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #1e293b;vertical-align:top}}
th{{color:#94a3b8;font-weight:600}}
.pill{{background:#1e293b;color:#cbd5e1;padding:2px 8px;border-radius:999px;font-size:11px;white-space:nowrap}}
.ev{{color:#94a3b8;font-family:ui-monospace,monospace;font-size:12px;margin-top:4px;word-break:break-all}}
code{{font-family:ui-monospace,monospace;font-size:12px;color:#93c5fd}}
</style></head><body>
<div class="card">
<h1>SkillGuard Scan Report</h1>
<div class="meta">Target: <code>{esc(result['folder'])}</code> · Files scanned: {esc(result['files_scanned'])} · Scanner v{VERSION}</div>
<div class="score"><strong>{esc(result['risk_score'])}/100</strong><span>{esc(result['verdict'])} · SkillTrust {esc(trust.get('grade', '—'))} ({esc(trust.get('label', ''))})</span></div>
<div class="bd">
  <span>Trust Score: {esc(trust.get('trust_score', 0))}/100</span>
  <span>Evasions: {esc(bd.get('evasion_count', 0))}</span>
  <span>Credential Risk: {esc(bd.get('credential_risk', 0))}</span>
  <span>Network Exfil Risk: {esc(bd.get('network_exfil_risk', 0))}</span>
  <span>Shell Risk: {esc(bd.get('unsafe_shell_risk', 0))}</span>
</div>
<table><thead><tr><th>Rule</th><th>Category</th><th>Points</th><th>Location</th><th>Finding &amp; Evidence</th></tr></thead>
<tbody>{table_body}</tbody></table>
</div></body></html>"""


def main():
    parser = argparse.ArgumentParser(description="Scan an AI agent skill folder for risky patterns.")
    parser.add_argument("folder", help="Path to the skill folder to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 JSON")
    parser.add_argument("--html", metavar="FILE", help="Write a standalone HTML report to FILE")
    args = parser.parse_args()

    root = Path(args.folder).expanduser()
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 2

    result = scan_folder(root)
    if args.html:
        Path(args.html).write_text(to_html_report(result), encoding="utf-8")
        print(f"Wrote HTML report to {args.html}")
        return 0
    if args.sarif:
        print(json.dumps(to_sarif(result), indent=2))
    elif args.json:
        print(json.dumps(result, indent=2))
    else:
        t = result["skill_trust"]
        bd = t["breakdown"]
        print(f"SkillGuard v{VERSION} scan: {result['folder']}")
        print(f"Files scanned: {result['files_scanned']}")
        print(
            f"Risk score: {result['risk_score']}/100  Verdict: {result['verdict']}  "
            f"SkillTrust: {t['grade']} ({t['label']}, trust={t['trust_score']}/100, "
            f"evasions={bd['evasion_count']}, cred_risk={bd['credential_risk']})"
        )
        for f in result["findings"]:
            print(f"- [{f.get('rule_id', '')} {f['category']} +{f['points']}] {f['file']}:{f['line']} — {f['why']}")
            print(f"    {f['evidence']}")
        if not result["findings"]:
            print("No risky patterns found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
