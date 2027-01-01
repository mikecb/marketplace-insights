"""Describe what the code of a Marketplace repository can do.

Static analysis with the standard library only: nothing that is read here is
ever imported or run. It reports facts with the lines they come from. It gives
no score and no verdict, because it can prove neither that code is safe nor
that it is harmful.
"""

import ast
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

# Every part of a chain is looked up, so a very long one would take forever
MAX_NAME_PARTS = 50
MAX_SOURCE_SIZE = 5 * 1024 * 1024
MAX_EVIDENCE = 5
MAX_SNIPPET = 160

GROUP_NETWORK = "network"
GROUP_SYSTEM = "system"
GROUP_HOME = "home"
GROUP_OPAQUE = "opaque"

# id: (group, title, explanation)
FINDINGS: dict[str, tuple[str, str, str]] = {
    "runtime_address": (
        GROUP_NETWORK,
        "Connects to addresses decided while running",
        "The address comes from settings or data, so it can't be listed here. "
        "This is normal for devices on your own network.",
    ),
    "open_endpoint": (
        GROUP_NETWORK,
        "Adds a web address that needs no login",
        "Anyone who can reach Home Assistant can call it. "
        "Login callbacks and device push messages often need this.",
    ),
    "webhook": (
        GROUP_NETWORK,
        "Receives webhooks",
        "Other services can send data to Home Assistant through a secret address.",
    ),
    "run_commands": (
        GROUP_SYSTEM,
        "Runs system commands",
        "It can start other programs on the system that runs Home Assistant.",
    ),
    "install_packages": (
        GROUP_SYSTEM,
        "Installs software while running",
        "It can install packages that are not listed in its manifest.",
    ),
    "write_files": (
        GROUP_SYSTEM,
        "Writes files",
        "It creates or changes files itself, outside the storage helper "
        "Home Assistant offers.",
    ),
    "delete_files": (
        GROUP_SYSTEM,
        "Deletes files",
        "It removes files or folders itself.",
    ),
    "supervisor": (
        GROUP_SYSTEM,
        "Uses the Supervisor",
        "The Supervisor manages apps, backups and the system itself.",
    ),
    "auth": (
        GROUP_HOME,
        "Works with users or login tokens",
        "It uses the part of Home Assistant that holds users and access tokens.",
    ),
    "private_files": (
        GROUP_HOME,
        "Refers to private Home Assistant files",
        "It names files that hold passwords, tokens or internal settings.",
    ),
    "storage_folder": (
        GROUP_HOME,
        "Uses the internal storage folder",
        "Many integrations keep only their own files there, but the folder also "
        "holds the passwords and tokens of other integrations.",
    ),
    "location": (
        GROUP_HOME,
        "Reads the location of your home",
        "Weather and sun integrations need this.",
    ),
    "all_states": (
        GROUP_HOME,
        "Reads all your entities",
        "It asks for the state of every entity, or listens to every event.",
    ),
    "patches_core": (
        GROUP_HOME,
        "Changes Home Assistant itself",
        "It replaces parts of Home Assistant while it runs, which can affect "
        "other integrations.",
    ),
    "frontend_code": (
        GROUP_HOME,
        "Adds code to every page",
        "It loads JavaScript in the browser of everyone who uses Home Assistant.",
    ),
    "browser_token": (
        GROUP_HOME,
        "Handles your login token in the browser",
        "It reads the token your browser uses to sign in to Home Assistant.",
    ),
    "dynamic_code": (
        GROUP_OPAQUE,
        "Runs code that is put together while running",
        "What that code does can't be read from the source.",
    ),
    "unsafe_data": (
        GROUP_OPAQUE,
        "Loads data in a format that can contain code",
        "Loading such data from an untrusted source can run code.",
    ),
    "binary_code": (
        GROUP_OPAQUE,
        "Contains compiled code",
        "Compiled files can't be read by this check.",
    ),
}

GROUP_ORDER = [GROUP_NETWORK, GROUP_SYSTEM, GROUP_HOME, GROUP_OPAQUE]

COMPILED_SUFFIXES = (".so", ".pyd", ".dll", ".dylib", ".exe", ".pyc", ".wasm", ".jar")
COMPILED_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\0asm")
JS_SUFFIXES = (".js", ".mjs", ".cjs")

# Names that only identify a format or license, nothing connects to them
IGNORED_HOSTS = {"www.w3.org", "w3.org", "json-schema.org", "www.apache.org"}
# Sites that are nearly always linked to, instead of connected to
LINK_HOSTS = {
    "github.com",
    "www.github.com",
    "www.home-assistant.io",
    "home-assistant.io",
    "developers.home-assistant.io",
    "my.home-assistant.io",
    "community.home-assistant.io",
    "opensource.org",
    "creativecommons.org",
    "polymer.github.io",
    "developer.mozilla.org",
    "stackoverflow.com",
    "lit.dev",
    "reactjs.org",
    "fb.me",
    "www.npmjs.com",
    "buymeacoffee.com",
    "www.buymeacoffee.com",
    "ko-fi.com",
}

URL = re.compile(r"\b(?:https?|wss?|mqtts?|tcp|ftp)://[^\s\"'`<>\\)]+", re.IGNORECASE)
RUNTIME_URL = re.compile(r"^(?:https?|wss?)://$", re.IGNORECASE)
# Without a dot, or ending in one, more of the host follows
PARTIAL_HOST = re.compile(r"(?:https?|wss?)://(?:[\w-]+|[\w.-]+\.)$", re.IGNORECASE)
HOSTNAME = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z]$"
)
LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localdomain")
EXAMPLE_HOST = re.compile(
    r"(^|\.)(example\.(com|org|net)|example|invalid|test)$|^(your|my)[-_]"
)


@dataclass
class Evidence:
    """A line a finding comes from."""

    file: str
    line: int
    snippet: str


@dataclass
class Finding:
    """One thing the code can do."""

    id: str
    count: int = 0
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class Host:
    """An internet host the code names."""

    host: str
    evidence: Evidence


class Report:
    """Collects what is found in the files."""

    def __init__(self) -> None:
        """Initialize the report."""
        self.findings: dict[str, Finding] = {}
        self.hosts: dict[str, Host] = {}
        self.links: dict[str, Host] = {}
        self.unread: list[dict[str, str]] = []
        self.files_read = 0

    def add(self, finding_id: str, file: str, line: int, snippet: str) -> None:
        """Add a place a finding was seen."""
        finding = self.findings.setdefault(finding_id, Finding(finding_id))
        finding.count += 1
        if len(finding.evidence) < MAX_EVIDENCE:
            finding.evidence.append(
                Evidence(file, line, snippet.strip()[:MAX_SNIPPET])
            )

    def add_urls(self, text: str, file: str, line: int, snippet: str) -> None:
        """Add the internet hosts of the URLs in a text."""
        for match in URL.finditer(text):
            if (host := internet_host(match.group())) is None:
                continue
            target = self.links if host in LINK_HOSTS else self.hosts
            target.setdefault(
                host, Host(host, Evidence(file, line, snippet.strip()[:MAX_SNIPPET]))
            )


def internet_host(url: str) -> str | None:
    """Return the host of a URL, None when it is local or not a real host."""
    try:
        host = (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return None
    try:
        return host if ipaddress.ip_address(host).is_global else None
    except ValueError:
        pass
    if (
        not HOSTNAME.match(host)
        or host in IGNORED_HOSTS
        or host.endswith(LOCAL_SUFFIXES)
        or EXAMPLE_HOST.search(host)
    ):
        return None
    return host


# Calls by their full dotted name, as resolved through the imports of the file
CALLS: dict[str, str] = {
    "os.system": "run_commands",
    "os.popen": "run_commands",
    "os.posix_spawn": "run_commands",
    "os.posix_spawnp": "run_commands",
    "pty.spawn": "run_commands",
    "asyncio.create_subprocess_exec": "run_commands",
    "asyncio.create_subprocess_shell": "run_commands",
    "asyncio.subprocess.create_subprocess_exec": "run_commands",
    "asyncio.subprocess.create_subprocess_shell": "run_commands",
    "subprocess.run": "run_commands",
    "subprocess.Popen": "run_commands",
    "subprocess.call": "run_commands",
    "subprocess.check_call": "run_commands",
    "subprocess.check_output": "run_commands",
    "subprocess.getoutput": "run_commands",
    "subprocess.getstatusoutput": "run_commands",
    "pip.main": "install_packages",
    "homeassistant.util.package.install_package": "install_packages",
    "homeassistant.requirements.async_process_requirements": "install_packages",
    "os.remove": "delete_files",
    "os.unlink": "delete_files",
    "os.rmdir": "delete_files",
    "os.removedirs": "delete_files",
    "shutil.rmtree": "delete_files",
    "shutil.copy": "write_files",
    "shutil.copy2": "write_files",
    "shutil.copyfile": "write_files",
    "shutil.copytree": "write_files",
    "shutil.move": "write_files",
    "os.rename": "write_files",
    "os.replace": "write_files",
    "eval": "dynamic_code",
    "exec": "dynamic_code",
    "compile": "dynamic_code",
    "builtins.eval": "dynamic_code",
    "builtins.exec": "dynamic_code",
    "ctypes.CDLL": "binary_code",
    "ctypes.cdll.LoadLibrary": "binary_code",
    "pickle.load": "unsafe_data",
    "pickle.loads": "unsafe_data",
    "marshal.loads": "unsafe_data",
    "dill.loads": "unsafe_data",
    "yaml.unsafe_load": "unsafe_data",
    "homeassistant.components.webhook.async_register": "webhook",
    "homeassistant.components.frontend.add_extra_js_url": "frontend_code",
}
SUBPROCESS_CALLS = {name for name, kind in CALLS.items() if kind == "run_commands"}
# The object is unknown, but nothing else in Home Assistant has these names
METHODS: dict[str, str] = {
    "write_text": "write_files",
    "write_bytes": "write_files",
    "unlink": "delete_files",
}
PRIVATE_FILES = re.compile(
    r"(^|/)(secrets\.yaml$|core\.config_entries|home-assistant_v2\.db$"
    r"|auth_provider\.homeassistant)|^(/etc/(passwd|shadow)|/ssl(/|$))|\.ssh(/|$)"
)
STORAGE_FOLDER = re.compile(r"(^|/)\.storage(/|$)")
AUTH_USE = re.compile(r"\bhass\.auth\.(\w+)$")
# Looking up who called an action is a permission check, not access to tokens
AUTH_CHECKS = {"async_get_user"}


class PythonScanner:
    """Read one Python file."""

    def __init__(self, report: Report, path: str, source: str) -> None:
        """Parse the file, raises when it is not valid Python."""
        self.report = report
        self.path = path
        self.lines = source.splitlines()
        self.tree = ast.parse(source)
        self.imports: dict[str, str] = {}
        # Text that follows a value in an f-string, like "{DOMAIN}.storage"
        self.suffixes: set[int] = set()

    def add(self, finding_id: str, node: ast.AST) -> None:
        """Add a finding at a node."""
        line = getattr(node, "lineno", 1)
        self.report.add(finding_id, self.path, line, self.snippet(line))

    def snippet(self, line: int) -> str:
        """Return the source of a line."""
        return self.lines[line - 1] if 0 < line <= len(self.lines) else ""

    def name_of(self, node: ast.AST) -> str | None:
        """Return the full dotted name of an expression, through the imports."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            if len(parts) == MAX_NAME_PARTS:
                return None
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.imports.get(node.id, node.id))
        return ".".join(reversed(parts))

    def scan(self) -> None:
        """Walk the file."""
        nodes = list(ast.walk(self.tree))
        docstrings: set[int] = set()
        patterns: set[int] = set()
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self.imports[alias.asname] = alias.name
                    else:
                        root = alias.name.split(".")[0]
                        self.imports[root] = root
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                for alias in node.names:
                    self.imports[alias.asname or alias.name] = (
                        f"{node.module}.{alias.name}"
                    )
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                # A docstring, or text used as a comment
                docstrings.add(id(node.value))
            elif isinstance(node, ast.JoinedStr):
                self._scan_f_string(node, patterns)

        for node in nodes:
            if isinstance(node, ast.Call):
                self._scan_call(node)
            elif isinstance(node, ast.Attribute):
                self._scan_attribute(node)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                self._scan_assign(node)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docstrings
            ):
                self._scan_text(node, id(node) in patterns)

    def _scan_f_string(self, node: ast.JoinedStr, patterns: set[int]) -> None:
        """Find addresses whose host is filled in while running."""
        for index, part in enumerate(node.values):
            if not (isinstance(part, ast.Constant) and isinstance(part.value, str)):
                continue
            if index:
                self.suffixes.add(id(part))
            if index + 1 == len(node.values):
                continue
            # "https://{host}", and "https://{region}.example.com" below
            tail = part.value.rsplit(maxsplit=1)[-1] if part.value.strip() else ""
            if RUNTIME_URL.match(tail):
                follow = node.values[index + 2 : index + 3]
                suffix = (
                    follow[0].value
                    if follow
                    and isinstance(follow[0], ast.Constant)
                    and isinstance(follow[0].value, str)
                    else ""
                )
                match = re.match(r"^\.([a-z0-9-]+(?:\.[a-z0-9-]+)+)", suffix, re.I)
                host = internet_host(f"https://{match[1]}") if match else None
                line = node.lineno
                if host:
                    self.report.hosts.setdefault(
                        f"*.{host}",
                        Host(
                            f"*.{host}",
                            Evidence(
                                self.path,
                                line,
                                self.snippet(line).strip()[:MAX_SNIPPET],
                            ),
                        ),
                    )
                else:
                    self.add("runtime_address", node)
                patterns.add(id(part))
            elif PARTIAL_HOST.search(tail):
                # "https://api{region}..." stops in the middle of the host
                self.add("runtime_address", node)
                patterns.add(id(part))

    def _scan_text(self, node: ast.Constant, is_partial: bool) -> None:
        """Look at a string."""
        if not is_partial:
            self.report.add_urls(
                node.value, self.path, node.lineno, self.snippet(node.lineno)
            )
        if len(node.value) < 200:
            if PRIVATE_FILES.search(node.value):
                self.add("private_files", node)
            elif STORAGE_FOLDER.search(node.value) and id(node) not in self.suffixes:
                self.add("storage_folder", node)
        if node.value in ("SUPERVISOR_TOKEN", "HASSIO_TOKEN") or node.value.startswith(
            "http://supervisor"
        ):
            self.add("supervisor", node)

    def _scan_call(self, node: ast.Call) -> None:
        """Look at a call."""
        name = self.name_of(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else None
        arguments = list(self._strings(node))

        if name in SUBPROCESS_CALLS and "pip" in " ".join(arguments).split():
            self.add("install_packages", node)
        elif name in CALLS:
            self.add(CALLS[name], node)
        elif name == "open" or method == "open":
            if self._opens_for_writing(node, is_method=name != "open"):
                self.add("write_files", node)
        elif method in METHODS and self._is_path_call(node, method):
            self.add(METHODS[method], node)
        elif method == "async_all" and name and name.endswith("hass.states.async_all"):
            if not node.args:
                self.add("all_states", node)
        elif method in ("async_listen", "listen") and node.args:
            if (self.name_of(node.args[0]) or "").endswith("MATCH_ALL"):
                self.add("all_states", node)
        elif name and name.endswith("webhook.async_register"):
            self.add("webhook", node)
        elif name and name.endswith("add_extra_js_url"):
            self.add("frontend_code", node)
        elif name == "setattr" and node.args and self._is_core_import(node.args[0]):
            self.add("patches_core", node)
        elif method in ("async_call", "call") and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and first.value == "hassio":
                self.add("supervisor", node)

    @staticmethod
    def _is_path_call(node: ast.Call, method: str) -> bool:
        """Tell the methods of a Path from others with the same name."""
        value = getattr(node.func, "value", None)
        if isinstance(value, ast.Name) and value.id == "self":
            return False
        return len(node.args) == (0 if method == "unlink" else 1)

    @staticmethod
    def _strings(node: ast.Call) -> Iterator[str]:
        """Return the strings in the arguments of a call."""
        for argument in node.args:
            for part in ast.walk(argument):
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    yield part.value

    @staticmethod
    def _opens_for_writing(node: ast.Call, *, is_method: bool) -> bool:
        """Return if an open call can change the file."""
        # open(file, mode), and file.open(mode) or aiofiles.open(file, mode)
        candidates = node.args[:2] if is_method else node.args[1:2]
        candidates = candidates + [
            keyword.value for keyword in node.keywords if keyword.arg == "mode"
        ]
        return any(
            isinstance(mode, ast.Constant)
            and isinstance(mode.value, str)
            and re.fullmatch(r"[rwaxbt+U]{1,4}", mode.value) is not None
            and any(char in mode.value for char in "wax+")
            for mode in candidates
        )

    def _is_core_import(self, node: ast.AST) -> bool:
        """Return if an expression is something imported from Home Assistant."""
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        return isinstance(root, ast.Name) and self.imports.get(root.id, "").startswith(
            "homeassistant."
        )

    def _scan_attribute(self, node: ast.Attribute) -> None:
        """Look at the use of an attribute."""
        name = self.name_of(node) or ""
        if name.endswith(("hass.config.latitude", "hass.config.longitude")):
            self.add("location", node)
        elif (match := AUTH_USE.search(name)) and match[1] not in AUTH_CHECKS:
            self.add("auth", node)

    def _scan_assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        """Look at an assignment."""
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Attribute) and self._is_core_import(target.value):
                self.add("patches_core", node)
            elif (
                isinstance(target, ast.Name)
                and target.id == "requires_auth"
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                self.add("open_endpoint", node)


JS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("dynamic_code", re.compile(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(")),
    (
        "browser_token",
        re.compile(
            r"hassTokens|\bauth\.(?:data\.)?(?:access_token|accessToken|refresh_token)"
        ),
    ),
    (
        "location",
        re.compile(
            r"\bhass\.config\.(?:latitude|longitude)"
            r"|geolocation\.(?:getCurrentPosition|watchPosition)"
        ),
    ),
    ("runtime_address", re.compile(r"(?:https?|wss?)://\$\{", re.IGNORECASE)),
]


JS_COMMENT = re.compile(r"\s*(//|/?\*)")


def scan_javascript(report: Report, path: str, source: str) -> None:
    """Look for patterns in JavaScript, which is often minified into few lines."""
    line_starts = [0, *(match.end() for match in re.finditer("\n", source))]

    def place(position: int) -> tuple[int, str]:
        line = _line_at(line_starts, position)
        start = max(line_starts[line - 1], position - 40)
        return line, source[start : start + MAX_SNIPPET].split("\n")[0]

    for finding_id, pattern in JS_PATTERNS:
        for match in pattern.finditer(source):
            report.add(finding_id, path, *place(match.start()))

    for match in URL.finditer(source):
        line_start = line_starts[_line_at(line_starts, match.start()) - 1]
        # License headers and documentation links are comments
        if JS_COMMENT.match(source, line_start, match.start()):
            continue
        report.add_urls(match.group(), path, *place(match.start()))


def _line_at(line_starts: list[int], position: int) -> int:
    """Return the line number of a position."""
    low, high = 0, len(line_starts)
    while low < high:
        middle = (low + high) // 2
        if line_starts[middle] <= position:
            low = middle + 1
        else:
            high = middle
    return low


def _read_manifest(files: dict[str, bytes]) -> dict[str, Any] | None:
    """Return the manifest.json of an integration."""
    try:
        manifest = json.loads(files["manifest.json"])
    except (KeyError, ValueError, RecursionError):
        return None
    return manifest if isinstance(manifest, dict) else None


def _requirement(requirement: str) -> dict[str, Any]:
    """Describe a Python package the integration installs."""
    from_url = "://" in requirement
    return {
        "requirement": requirement[:MAX_SNIPPET],
        # Anything else can become another version without an update
        "pinned": "==" in requirement and not from_url,
        "from_url": from_url,
    }


def scan(files: dict[str, bytes], category: str) -> dict[str, Any]:
    """Describe the files a repository installs, by their relative path."""
    report = Report()

    for path, content in sorted(files.items()):
        lowered = path.lower()
        if lowered.endswith(COMPILED_SUFFIXES) or content.startswith(COMPILED_MAGIC):
            report.add("binary_code", path, 0, "")
            continue
        is_python = lowered.endswith((".py", ".pyw"))
        if not is_python and not lowered.endswith(JS_SUFFIXES):
            if category in ("theme", "template"):
                report.files_read += 1
                text = content[:MAX_SOURCE_SIZE].decode("utf-8", "replace")
                for number, line in enumerate(text.splitlines(), 1):
                    report.add_urls(line, path, number, line)
            continue
        if len(content) > MAX_SOURCE_SIZE:
            report.unread.append({"file": path, "reason": "too large"})
            continue
        source = content.decode("utf-8-sig", "replace")
        try:
            if is_python:
                PythonScanner(report, path, source).scan()
            else:
                scan_javascript(report, path, source)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as err:
            report.unread.append({"file": path, "reason": type(err).__name__})
        else:
            report.files_read += 1

    manifest = _read_manifest(files) if category == "integration" else None
    requirements = (manifest or {}).get("requirements")
    iot_class = (manifest or {}).get("iot_class")

    return {
        "hosts": [asdict(host) for _, host in sorted(report.hosts.items())],
        "links": sorted(report.links),
        "findings": [
            {
                "id": finding.id,
                "group": FINDINGS[finding.id][0],
                "title": FINDINGS[finding.id][1],
                "description": FINDINGS[finding.id][2],
                "count": finding.count,
                "evidence": [asdict(evidence) for evidence in finding.evidence],
            }
            for finding in sorted(
                report.findings.values(),
                key=lambda item: (
                    GROUP_ORDER.index(FINDINGS[item.id][0]),
                    list(FINDINGS).index(item.id),
                ),
            )
        ],
        "requirements": [
            _requirement(item)
            for item in (requirements if isinstance(requirements, list) else [])
            if isinstance(item, str)
        ],
        "iot_class": iot_class if isinstance(iot_class, str) else None,
        "files_read": report.files_read,
        "unread": report.unread,
    }
