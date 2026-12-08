"""CampusNet KeepAlive — Windows Ruijie ePortal client, Python 3.8+."""

import argparse
import ctypes
import datetime
import html
import http.client
import http.cookiejar
import ipaddress
import json
import locale
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Optional


APP_NAME = "CampusNetKeepAlive"
MUTEX_NAME = r"Local\CampusNetKeepAlive"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEFAULT_INTERVAL = 20
WIFI_RECONNECT_DELAY = 15
LOGIN_COOLDOWN = 30 * 60
LOG_LIMIT = 2 * 1024 * 1024
MAX_RESPONSE = 512 * 1024
MAX_REDIRECTS = 6
PROBE_TIMEOUT = 2
PORTAL_TIMEOUT = 4
STOP_TIMEOUT = 3
CRYPTPROTECT_UI_FORBIDDEN = 1

PROBES = (
    ("www.msftconnecttest.com", "/connecttest.txt", b"Microsoft Connect Test"),
    ("connect.rom.miui.com", "/generate_204", None),
    ("captive.apple.com", "/hotspot-detect.html", b"Success"),
)

MESSAGES = {
    "already_online": "外网已连通，无需重新认证。",
    "automatic_login_verified": "认证成功，已验证外网连通。",
    "cancelled": "操作已停止。",
    "credentials_missing": "还没有保存校园网账号和密码，请先打开设置。",
    "credentials_unavailable": "读取凭据失败，请在当前 Windows 账号下重新保存密码。",
    "portal_required": "外网未连通，请先在设置中确认并保存学校的认证门户地址。",
    "portal_not_found": "未发现已配置门户的登录页，请核对校园网连接和门户地址。",
    "portal_already_authenticated": "门户显示已认证，外网探测仍未通过。请检查校园网是否可访问外网。",
    "portal_unavailable": "门户响应异常，请核对地址，并用浏览器确认学校仍使用锐捷 ePortal。",
    "portal_interaction_required": "需要在浏览器中完成学校的认证流程。",
    "login_rejected": "学校门户未接受本次登录，请核对账号、密码和运营商服务。",
    "login_request_failed": "登录请求未得到可用响应，请检查网络或在浏览器中登录。",
    "login_unverified": "门户显示登录成功，但外网探测仍未通过。",
    "login_in_progress": "已有一次检查或登录正在进行，请稍后重试。",
    "wifi_unavailable": "暂时无法确认当前 Wi-Fi，请检查无线网卡及 Windows 的位置权限。",
    "wifi_disconnected": "未能连上指定 Wi-Fi，请先在 Windows 中连接该网络并保存配置。",
}
SUCCESS_STATES = frozenset(("already_online", "automatic_login_verified"))
LOG_EVENTS = frozenset(MESSAGES) | {
    "worker_started", "worker_stopped", "worker_error", "cooldown_started",
    "wifi_reconnect_requested", "wifi_reconnect_failed", "setup_error",
    "portal_discovery_error", "stop_config_error", "command_error",
}


class UserError(ValueError):
    """An error with a fixed, user-facing message safe for local display."""


@dataclass(frozen=True)
class DataPaths:
    root: Path

    @property
    def config(self):
        return self.root / "config.json"

    @property
    def credentials(self):
        return self.root / "credentials.dpapi"

    @property
    def stop(self):
        return self.root / "stop"

    @property
    def log(self):
        return self.root / "keepalive.jsonl"

    @property
    def previous_log(self):
        return self.root / "keepalive.previous.jsonl"


def data_paths():
    override = os.environ.get("CAMPUS_KEEPALIVE_HOME")
    if override:
        return DataPaths(Path(override).expanduser().resolve())
    local = os.environ.get("LOCALAPPDATA")
    root = Path(local) if local else Path.home() / "AppData" / "Local"
    return DataPaths(root / APP_NAME)


@dataclass(frozen=True)
class Config:
    portal_url: str = ""
    wifi_ssid: str = ""
    service: str = ""
    check_interval: int = DEFAULT_INTERVAL
    auto_startup: bool = False


@dataclass(frozen=True, repr=False)
class Credentials:
    username: str
    password: str


def _http_parts(url):
    """Parse an HTTP URL without accepting ambiguous authorities."""
    if not isinstance(url, str) or "\\" in url or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("invalid URL")
    parts = urllib.parse.urlsplit(url)
    if (
        parts.scheme not in ("http", "https") or not parts.netloc
        or "@" in parts.netloc or "%" in parts.netloc or parts.netloc.endswith(":")
        or any(c.isspace() for c in parts.netloc)
    ):
        raise ValueError("invalid origin")
    host = parts.hostname
    port = parts.port
    if not host or port == 0:
        raise ValueError("invalid host or port")
    if parts.netloc.startswith("["):
        if not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", parts.netloc):
            raise ValueError("invalid IPv6 authority")
        host = ipaddress.IPv6Address(host).compressed
    else:
        host = host.encode("idna").decode("ascii").lower()
        labels = (host[:-1] if host.endswith(".") else host).split(".")
        if len(host) > 254 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("invalid hostname")
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return parts, (parts.scheme, host, port)


def normalize_portal_url(value):
    """Accept a host or a pasted login URL and keep only its origin."""
    if not isinstance(value, str) or not value.strip():
        raise UserError("请输入学校认证门户的地址。")
    url = value.strip()
    if url.startswith("//"):
        url = "http:" + url
    elif "://" not in re.split(r"[?#]", url, maxsplit=1)[0]:
        url = "http://" + url
    try:
        _, (scheme, host, port) = _http_parts(url)
    except (ValueError, UnicodeError):
        raise UserError("门户地址须为有效的 HTTP 或 HTTPS 地址，且不能包含账号或密码。") from None
    authority = "[" + host + "]" if ":" in host else host
    if port != (443 if scheme == "https" else 80):
        authority += ":" + str(port)
    return scheme + "://" + authority + "/"


def trusted(url, portal_base):
    try:
        return _http_parts(url)[1] == _http_parts(portal_base)[1]
    except (ValueError, UnicodeError):
        return False


def config_from_dict(raw):
    if not isinstance(raw, dict):
        raise UserError("配置文件格式不正确，请重新保存设置。")
    portal = raw.get("portal_url", "")
    ssid = raw.get("wifi_ssid", "")
    service = raw.get("service", "")
    interval = raw.get("check_interval", DEFAULT_INTERVAL)
    auto = raw.get("auto_startup", False)
    if (
        not all(isinstance(value, str) for value in (portal, ssid, service))
        or any(ord(c) < 32 or ord(c) == 127 for c in ssid)
        or type(interval) is not int or not 1 <= interval <= 86400
        or type(auto) is not bool
    ):
        raise UserError("配置文件格式不正确。检查间隔须为 1 到 86400 秒，请重新保存设置。")
    return Config(normalize_portal_url(portal) if portal else "", ssid, service, interval, auto)


def load_config(paths):
    try:
        with paths.config.open(encoding="utf-8-sig") as handle:
            return config_from_dict(json.load(handle))
    except FileNotFoundError:
        return Config()


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=path.name + ".", suffix=".tmp", delete=False
        ) as handle:
            staged = Path(handle.name)
            handle.write(data)
        os.replace(staged, path)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def save_config(paths, config):
    data = json.dumps(asdict(config), ensure_ascii=False, indent=2) + "\n"
    atomic_write(paths.config, data.encode("utf-8"))


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(data, protect):
    if os.name != "nt":
        raise OSError("DPAPI requires Windows")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.POINTER(DataBlob)
    common = [pointer, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, pointer]
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    function.argtypes = [pointer, wintypes.LPCWSTR if protect else ctypes.POINTER(wintypes.LPWSTR)] + common
    function.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    backing = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = DataBlob(len(data), backing)
    result = DataBlob()
    if not function(
        ctypes.byref(source), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(result)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        if result.pbData:
            if not protect:
                ctypes.memset(result.pbData, 0, result.cbData)
            kernel32.LocalFree(ctypes.cast(result.pbData, wintypes.HLOCAL))


def dpapi_protect(data):
    return _dpapi(data, True)


def dpapi_unprotect(data):
    return _dpapi(data, False)


def validate_credentials(credentials):
    if (
        not isinstance(credentials.username, str) or not credentials.username.strip()
        or not isinstance(credentials.password, str) or not credentials.password
    ):
        raise UserError("请填写校园网账号和密码。")
    return credentials


def encrypt_credentials(credentials):
    validate_credentials(credentials)
    return dpapi_protect(json.dumps(asdict(credentials), ensure_ascii=False).encode("utf-8"))


def load_credentials(paths):
    try:
        encrypted = paths.credentials.read_bytes()
    except FileNotFoundError:
        return None
    values = json.loads(dpapi_unprotect(encrypted).decode("utf-8"))
    if not isinstance(values, dict):
        raise UserError("已保存的校园网凭据无法读取，请重新保存密码。")
    return validate_credentials(Credentials(values.get("username"), values.get("password")))


@contextmanager
def named_mutex(name, timeout_ms=0):
    """Yield False if another thread or process holds this Windows mutex."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.ReleaseMutex.argtypes = [wintypes.HANDLE]
    kernel.ReleaseMutex.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    handle = kernel.CreateMutexW(None, False, name)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    owned = False
    try:
        state = kernel.WaitForSingleObject(handle, timeout_ms)
        if state not in (0, 0x80, 0x102):  # WAIT_OBJECT_0, WAIT_ABANDONED, WAIT_TIMEOUT
            raise ctypes.WinError(ctypes.get_last_error())
        owned = state != 0x102
        yield owned
    finally:
        if owned:
            kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)


def log_event(paths, event, error=None):
    if event not in LOG_EVENTS:
        return
    record = {
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "event": event,
    }
    if error is not None:
        record["error_type"] = type(error).__name__
    line = (json.dumps(record, ensure_ascii=True) + "\n").encode("ascii")
    try:
        with named_mutex(MUTEX_NAME + ".Log", 250) as acquired:
            if not acquired:
                return
            paths.root.mkdir(parents=True, exist_ok=True)
            if paths.log.exists() and paths.log.stat().st_size + len(line) > LOG_LIMIT:
                os.replace(paths.log, paths.previous_log)
            with paths.log.open("ab") as handle:
                handle.write(line)
    except OSError:
        # Logging must not stop connectivity recovery if the disk is unavailable.
        pass


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

    # Avoid urllib consuming redirect bodies or interpreting untrusted targets.
    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = field(default=b"", repr=False)
    location: str = field(default="", repr=False)


class HttpClient:
    def __init__(self, cookies=False):
        # Direct requests keep campus traffic and credentials out of proxies.
        handlers = [urllib.request.ProxyHandler({}), NoRedirects()]
        if cookies:
            handlers.append(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, url, *, form=None, timeout=PORTAL_TIMEOUT):
        data = None if form is None else urllib.parse.urlencode(form).encode("ascii")
        request = urllib.request.Request(url, data=data)
        try:
            response = self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.getcode()
            location = response.headers.get("Location", "")
            body = b"" if 300 <= status < 400 and location else response.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE:
                raise ValueError("response too large")
            return Response(status, body, location)


@dataclass(frozen=True)
class Portal:
    base: str
    query: str = field(default="", repr=False)
    user_index: str = field(default="", repr=False)


@dataclass(frozen=True)
class Probes:
    online: bool = False
    portal: Optional[Portal] = None
    relative_portal: bool = False


PORTAL_LINK = re.compile(
    r"""(?<![\w:/@.%+?&-])(?:(?:https?:)?//[^/\s<>"'\x60\\]+/|/|(?:\.\.?/)+)?"""
    r"""(?:eportal/)?(?:index|success)\.jsp\?[^\s<>"'\x60\\]+""",
    re.IGNORECASE,
)
HTML_BASE = re.compile(r"""<base\b[^>]*?\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
HTML_ENTITY = re.compile(r"&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);")
JS_ESCAPE = re.compile(r"\\(?:/|u00[0-9a-fA-F]{2}|x[0-9a-fA-F]{2})")
NETWORK_ERRORS = (OSError, http.client.HTTPException, ValueError)


def _body_text(body):
    text = body.decode("utf-8-sig", errors="replace")
    text = HTML_ENTITY.sub(lambda match: html.unescape(match.group()), text)

    def unescape(match):
        value = match.group()
        return "/" if value == r"\/" else chr(int(value[-2:], 16))

    return JS_ESCAPE.sub(unescape, text)


def _join_url(base, link):
    link = link.strip()
    if "\\" in link or any(ord(c) < 32 or ord(c) == 127 for c in link):
        raise ValueError("invalid redirect")
    return urllib.parse.urljoin(base, link)


def _portal_from_url(url, *, allow_success=False):
    parts, _ = _http_parts(url)
    route = parts.path.lower()
    if route not in ("/eportal/index.jsp", "/index.jsp", "/eportal/success.jsp", "/success.jsp"):
        return None
    fields = urllib.parse.parse_qsl(parts.query, max_num_fields=256)
    if route.endswith("/success.jsp"):
        if allow_success:
            for key, value in fields:
                if key.lower() == "userindex" and value:
                    return Portal(normalize_portal_url(url), user_index=value)
        return None
    if any(key.lower() in ("wlanuserip", "userip") and value for key, value in fields):
        return Portal(normalize_portal_url(url), query=parts.query)
    return None


def _probe_portal(url, response, portal_base):
    relative_portal = False
    document = _body_text(response.body)
    base_match = HTML_BASE.search(document)
    document_base = base_match.group(1) if base_match else ""
    # Public probes are never used as the authority for a relative campus URL.
    # A configured origin or an absolute HTML base can supply that authority.
    candidates = [(response.location, "")] if 300 <= response.status < 400 else []
    candidates.extend((match.group(), document_base) for match in PORTAL_LINK.finditer(document))
    for link, html_base in candidates:
        if not link:
            continue
        try:
            explicit_base = ""
            if html_base and urllib.parse.urlsplit(html_base).netloc:
                explicit_base = _join_url(url, html_base)
            authority = url if link.startswith("//") else (portal_base or url)
            target = _join_url(explicit_base or authority, link)
            found = _portal_from_url(target)
            if not found:
                continue
            if portal_base and not trusted(target, portal_base):
                continue
            if any(_http_parts(target)[1][1] == host for host, _, _ in PROBES):
                relative_portal = relative_portal or not urllib.parse.urlsplit(link).netloc
                continue
            return found, False
        except (ValueError, UnicodeError):
            continue
    return None, relative_portal


def _probe_passes(host, expected, response):
    if expected is None:
        return response.status == 204
    if response.status != 200:
        return False
    if host == "captive.apple.com":
        return expected in response.body
    return response.body.strip() == expected


def _cancelled(stop):
    return stop is not None and stop.is_set()


def _wait(seconds, stop=None):
    if stop is not None:
        return stop.wait(seconds)
    time.sleep(seconds)
    return False


def probe_network(client=None, portal_base="", stop=None, *, find_portal=True):
    client = client or HttpClient()
    candidate = None
    relative_portal = False
    for host, path, expected in PROBES:
        if _cancelled(stop):
            break
        url = "http://" + host + path
        try:
            response = client.request(url, timeout=PROBE_TIMEOUT)
        except NETWORK_ERRORS:
            continue
        if _probe_passes(host, expected, response):
            return Probes(True, candidate, relative_portal)
        if find_portal and candidate is None:
            candidate, relative = _probe_portal(url, response, portal_base)
            relative_portal = relative_portal or relative
    return Probes(False, candidate, relative_portal)


def _portal_request(client, base, url, *, form=None):
    if not trusted(url, base):
        raise UserError("已阻止发往其他来源的门户请求，请核对认证地址。")
    return client.request(url, form=form, timeout=PORTAL_TIMEOUT)


def _discover_at_base(base, client, stop):
    url = base
    seen = set()
    for hop in range(MAX_REDIRECTS + 1):
        if _cancelled(stop) or url in seen:
            return None
        seen.add(url)
        response = _portal_request(client, base, url)
        if 300 <= response.status < 400 and response.location:
            next_url = _join_url(url, response.location)
            if hop == MAX_REDIRECTS or not trusted(next_url, base):
                return None
            found = _portal_from_url(next_url, allow_success=True)
            if found:
                return found
            url = next_url
            continue
        if 200 <= response.status < 300:
            for match in PORTAL_LINK.finditer(_body_text(response.body)):
                target = _join_url(url, match.group())
                if trusted(target, base):
                    found = _portal_from_url(target, allow_success=True)
                    if found:
                        return found
        return None
    return None


def discover_portal(portal_base="", *, observation=None, client=None, probe_client=None, stop=None):
    """Find a login query or an existing session without submitting credentials."""
    base = normalize_portal_url(portal_base) if portal_base else ""
    if observation is None:
        observation = probe_network(probe_client, base, stop)
    if _cancelled(stop):
        return None
    candidate = observation.portal
    if candidate and (not base or trusted(candidate.base, base)) and not (base and observation.online):
        return candidate
    if base:
        found = _discover_at_base(base, client or HttpClient(cookies=True), stop)
        if found:
            return found
        if candidate and trusted(candidate.base, base):
            return candidate
    return None


def _portal_json(base, method, form, client=None):
    base = normalize_portal_url(base)
    url = urllib.parse.urljoin(base, "eportal/InterFace.do?method=" + method)
    response = _portal_request(client or HttpClient(cookies=True), base, url, form=form)
    if not 200 <= response.status < 300:
        raise UserError("门户接口响应异常，请在浏览器中检查认证地址。")
    data = json.loads(response.body.decode("utf-8-sig"))
    if not isinstance(data, dict):
        raise UserError("门户返回的数据格式无法识别。")
    return data


def fetch_page_info(portal_base, query, client=None):
    settings = _portal_json(
        portal_base, "pageInfo", {"queryString": urllib.parse.quote(query, safe="")}, client
    )
    if str(settings.get("result", "")).lower() in ("fail", "failed", "error"):
        raise UserError("门户未返回可用的登录设置，请重新探测。")
    return settings


def fetch_online_user_info(portal_base, user_index, client=None):
    return _portal_json(portal_base, "getOnlineUserInfo", {"userIndex": user_index}, client)


def service_names(settings):
    raw = settings.get("service")
    if isinstance(raw, str):
        raw = raw.strip()
        if raw.startswith(("{", "[")):
            try:
                raw = json.loads(raw)
            except ValueError:
                return []
        elif raw:
            raw = [raw]
    if isinstance(raw, dict):
        raw = list(raw)
    if not isinstance(raw, list):
        return []
    names = []
    for item in raw:
        if isinstance(item, dict):
            item = next(
                (item[key] for key in ("serviceName", "name", "label", "service") if item.get(key)),
                None,
            )
        if isinstance(item, str) and item.strip() and item not in names:
            names.append(item)
    return names


def build_login_payload(credentials, query, settings, service=""):
    if str(settings.get("passwordEncrypt", "false")).lower() != "false":
        raise UserError("该校启用了 RSA 密码加密，当前版本暂未支持自动提交，请在浏览器中登录。")
    if settings.get("validCodeUrl") or str(settings.get("isCheckSmsAuth", "false")).lower() == "true":
        raise UserError("该校需要验证码或短信验证，请在浏览器中完成登录。")
    if settings.get("service") and service and service not in service_names(settings):
        raise UserError("填写的运营商服务不在门户提供的列表中，请重新选择或留空。")
    validate_credentials(credentials)
    quote = urllib.parse.quote
    return {
        "userId": quote(credentials.username, safe=""),
        "password": quote(credentials.password, safe=""),
        "service": quote(service, safe=""),
        "queryString": quote(query, safe=""),
        "operatorPwd": "",
        "operatorUserId": "",
        "validcode": "",
        "passwordEncrypt": "false",
    }


@dataclass(frozen=True)
class Result:
    state: str
    attempted: bool = False
    detail: str = ""
    error: Optional[Exception] = field(default=None, repr=False, compare=False)

    @property
    def message(self):
        return self.detail or MESSAGES[self.state]


def reconnect(config, get_credentials, *, stop=None, client=None, probe_client=None):
    """Use only a configured origin for the authenticated transaction."""
    observation = probe_network(probe_client, config.portal_url, stop)
    if _cancelled(stop):
        return Result("cancelled")
    if observation.online:
        return Result("already_online")
    if not config.portal_url:
        return Result("portal_required")
    client = client or HttpClient(cookies=True)
    try:
        portal = discover_portal(config.portal_url, observation=observation, client=client, stop=stop)
        if _cancelled(stop):
            return Result("cancelled")
        if portal is None:
            return Result("portal_not_found")
        if portal.user_index:
            fetch_online_user_info(portal.base, portal.user_index, client)
            return Result("portal_already_authenticated")
    except NETWORK_ERRORS as error:
        return Result("portal_unavailable", error=error)

    try:
        credentials = get_credentials()
    except UserError as error:
        return Result("credentials_unavailable", detail=str(error), error=error)
    except (OSError, ValueError) as error:
        return Result("credentials_unavailable", error=error)
    if credentials is None:
        return Result("credentials_missing")

    try:
        settings = fetch_page_info(portal.base, portal.query, client)
    except NETWORK_ERRORS as error:
        return Result("portal_unavailable", error=error)
    try:
        payload = build_login_payload(credentials, portal.query, settings, config.service)
    except UserError as error:
        return Result("portal_interaction_required", detail=str(error), error=error)
    if _cancelled(stop):
        return Result("cancelled")
    try:
        result = _portal_json(portal.base, "login", payload, client)
    except NETWORK_ERRORS as error:
        return Result("login_request_failed", attempted=True, error=error)
    if result.get("result") != "success":
        return Result("login_rejected", attempted=True)
    for _ in range(5):
        if _wait(2, stop):
            return Result("cancelled")
        if probe_network(probe_client, stop=stop, find_portal=False).online:
            return Result("automatic_login_verified", attempted=True)
    if _cancelled(stop):
        return Result("cancelled")
    return Result("login_unverified", attempted=True)


POWERSHELL_WIFI = """
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$wireless = @(Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and $_.NdisPhysicalMedium -in @(1, 9)
} | ForEach-Object { $_.ifIndex })
$names = @(Get-NetConnectionProfile | Where-Object {
    $wireless -contains $_.InterfaceIndex
} | ForEach-Object { $_.Name })
ConvertTo-Json -InputObject $names -Compress
"""


def _system_program(*parts):
    windows = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if not windows:
        return parts[-1]
    return str(Path(windows).joinpath("System32", *parts))


def _run_hidden(args):
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=5, check=False,
    )


def _netsh(*args):
    return _run_hidden([_system_program("netsh.exe"), "wlan", *args])


def decode_command_output(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    for encoding in ("utf-8-sig", "oem", "mbcs", "gbk"):
        try:
            return data.decode(encoding)
        except (LookupError, UnicodeError):
            continue
    return data.decode(locale.getpreferredencoding(False), errors="replace")


def parse_wifi_interfaces(text):
    ssids = set()
    for line in text.splitlines():
        match = re.fullmatch(r"[ \t]*SSID[ \t]*:[ \t]?(.*)", line)
        if match and match[1]:
            ssids.add(match[1])
    return ssids


def _powershell_wifi_names():
    args = [
        _system_program("WindowsPowerShell", "v1.0", "powershell.exe"),
        "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", POWERSHELL_WIFI,
    ]
    try:
        result = _run_hidden(args)
        if result.returncode == 0:
            values = json.loads(result.stdout.decode("utf-8-sig"))
            if isinstance(values, list) and all(isinstance(name, str) for name in values):
                return set(values)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def wifi_connected(ssid):
    if not ssid:
        return True
    try:
        result = _netsh("show", "interfaces")
        if result.returncode == 0:
            return ssid in parse_wifi_interfaces(decode_command_output(result.stdout))
    except (OSError, subprocess.SubprocessError):
        pass
    names = _powershell_wifi_names()
    return None if names is None else ssid in names


def list_saved_wifi_profiles():
    try:
        result = _netsh("show", "profiles")
    except (OSError, subprocess.SubprocessError):
        return []
    names = []
    if result.returncode == 0:
        for line in decode_command_output(result.stdout).splitlines():
            # netsh indents profile entries in both localized and English output.
            match = re.fullmatch(r"[ \t]{2,}[^:]+:[ \t]?(.*)", line)
            if match and match[1] and match[1] not in names:
                names.append(match[1])
    return names


def connect_wifi(ssid):
    try:
        return _netsh("connect", "name=" + ssid).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class StopSignal:
    def __init__(self, path):
        self.path = path
        self.event = threading.Event()

    def is_set(self):
        if not self.event.is_set() and self.path.exists():
            self.event.set()
        return self.event.is_set()

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while not self.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.event.wait(min(remaining, 0.15))
        return True


@dataclass
class WorkerState:
    failures: int = 0
    cooldown_until: float = 0.0
    wifi_ssid: str = ""
    disconnected_at: Optional[float] = None
    last_state: str = ""

    def report(self, paths, result, now):
        if result.state != self.last_state or result.attempted:
            log_event(paths, result.state, result.error)
        self.last_state = result.state
        if result.state in SUCCESS_STATES:
            self.failures = 0
        elif result.attempted:
            self.failures += 1
            if self.failures >= 3:
                self.cooldown_until = now + LOGIN_COOLDOWN
                self.failures = 0
                log_event(paths, "cooldown_started")


def _guarded_reconnect(paths, config, stop=None):
    with named_mutex(MUTEX_NAME + ".Login") as acquired:
        if not acquired:
            return Result("login_in_progress")
        return reconnect(config, lambda: load_credentials(paths), stop=stop)


def worker_cycle(paths, config, state, stop):
    if config.wifi_ssid != state.wifi_ssid:
        state.wifi_ssid = config.wifi_ssid
        state.disconnected_at = None
    wifi = wifi_connected(config.wifi_ssid) if config.wifi_ssid else True
    now = time.monotonic()
    if _cancelled(stop):
        return 0
    if wifi is None:
        state.disconnected_at = None
        state.report(paths, Result("wifi_unavailable"), now)
        return config.check_interval
    if not wifi:
        state.report(paths, Result("wifi_disconnected"), now)
        if state.disconnected_at is None:
            state.disconnected_at = now
        elapsed = now - state.disconnected_at
        if elapsed >= WIFI_RECONNECT_DELAY:
            accepted = connect_wifi(config.wifi_ssid)
            log_event(paths, "wifi_reconnect_requested" if accepted else "wifi_reconnect_failed")
            state.disconnected_at = time.monotonic()
            return min(3, config.check_interval)
        return min(3, config.check_interval, WIFI_RECONNECT_DELAY - elapsed)
    state.disconnected_at = None
    if now < state.cooldown_until:
        return min(config.check_interval, state.cooldown_until - now)
    result = _guarded_reconnect(paths, config, stop)
    if not _cancelled(stop):
        state.report(paths, result, time.monotonic())
    return 1 if result.state == "login_in_progress" else config.check_interval


def _worker_iteration(paths, state, stop):
    delay = DEFAULT_INTERVAL
    try:
        config = load_config(paths)
        delay = worker_cycle(paths, config, state, stop)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        log_event(paths, "worker_error", error)
    return delay


def worker(paths):
    with named_mutex(MUTEX_NAME) as acquired:
        if not acquired or paths.stop.exists():
            return
        stop = StopSignal(paths.stop)
        state = WorkerState()
        log_event(paths, "worker_started")
        try:
            while not stop.is_set():
                delays = []

                def check():
                    delays.append(_worker_iteration(paths, state, stop))

                job = threading.Thread(target=check, daemon=True)
                job.start()
                while job.is_alive() and not stop.wait(0.1):
                    pass
                if stop.is_set():
                    # Requests check the signal between operations. A stalled OS call
                    # must not keep the old worker alive when its settings are replaced.
                    job.join(1)
                    break
                if stop.wait(delays[0] if delays else DEFAULT_INTERVAL):
                    break
        finally:
            log_event(paths, "worker_stopped")


def worker_is_running():
    with named_mutex(MUTEX_NAME) as acquired:
        return not acquired


def pythonw():
    executable = Path(sys.executable)
    if executable.name.lower() == "python.exe":
        quiet = executable.with_name("pythonw.exe")
        if quiet.is_file():
            return str(quiet)
    return str(executable)


def worker_command():
    if getattr(sys, "frozen", False):
        return [sys.executable, "--worker"]
    return [pythonw(), str(Path(__file__).resolve()), "--worker"]


def spawn_worker():
    env = os.environ.copy()
    if getattr(sys, "frozen", False):
        # The worker outlives the one-file GUI and needs its own extraction.
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    subprocess.Popen(
        worker_command(), env=env, close_fds=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def set_startup(enabled):
    import winreg

    if enabled:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            command = subprocess.list2cmdline(worker_command())
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, command)
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, APP_NAME)
        except FileNotFoundError:
            pass


def startup_is_registered():
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _ = winreg.QueryValueEx(key, APP_NAME)
            return bool(value)
    except FileNotFoundError:
        return False


def _signal_stop(paths):
    atomic_write(paths.stop, b"")


def _wait_worker_exit():
    with named_mutex(MUTEX_NAME, STOP_TIMEOUT * 1000) as acquired:
        return acquired


def disable_worker(paths):
    with named_mutex(MUTEX_NAME + ".Control", STOP_TIMEOUT * 1000) as control:
        if not control:
            raise UserError("另一项设置操作正在进行，请稍后重试。")
        _signal_stop(paths)
        set_startup(False)
        try:
            config = load_config(paths)
            if config.auto_startup:
                save_config(paths, replace(config, auto_startup=False))
        except (OSError, ValueError) as error:
            log_event(paths, "stop_config_error", error)
        return _wait_worker_exit()


def entered_credentials(paths, username, password):
    if password:
        return validate_credentials(Credentials(username, password))
    try:
        existing = load_credentials(paths)
    except (OSError, ValueError):
        raise UserError("无法读取上次保存的密码，请重新输入。") from None
    if existing and existing.username == username:
        return existing
    raise UserError("请为当前账号填写密码。只有账号不变时才能保留已保存的密码。")


def _save_settings(paths, config, credentials):
    encrypted = encrypt_credentials(credentials)
    try:
        old_blob = paths.credentials.read_bytes()
    except FileNotFoundError:
        old_blob = None
    atomic_write(paths.credentials, encrypted)
    try:
        save_config(paths, config)
    except OSError:
        if old_blob is None:
            paths.credentials.unlink(missing_ok=True)
        else:
            atomic_write(paths.credentials, old_blob)
        raise


def save_and_enable(paths, config, username, password):
    with named_mutex(MUTEX_NAME + ".Control", STOP_TIMEOUT * 1000) as control:
        if not control:
            raise UserError("另一项设置操作正在进行，请稍后重试。")
        credentials = entered_credentials(paths, username, password)
        _signal_stop(paths)
        if not _wait_worker_exit():
            raise UserError("旧守护仍在退出。请稍等片刻，再次点击保存。")
        _save_settings(paths, config, credentials)
        try:
            set_startup(config.auto_startup)
        except OSError as error:
            log_event(paths, "setup_error", error)
            raise UserError("配置已保存，Windows 未能更新开机自启。请重试保存。") from None
        paths.stop.unlink(missing_ok=True)
        try:
            spawn_worker()
        except OSError as error:
            log_event(paths, "setup_error", error)
            _signal_stop(paths)
            raise UserError("配置已保存，守护未能启动。请检查程序位置，再次点击保存。") from None


def login_now(paths, config=None, get_credentials=None):
    config = load_config(paths) if config is None else config
    with named_mutex(MUTEX_NAME + ".Login") as acquired:
        if not acquired:
            return Result("login_in_progress")
        if config.wifi_ssid:
            wifi = wifi_connected(config.wifi_ssid)
            if wifi is not True:
                if wifi is None:
                    return Result("wifi_unavailable")
                if not connect_wifi(config.wifi_ssid):
                    return Result("wifi_disconnected")
                for _ in range(4):
                    _wait(2)
                    if wifi_connected(config.wifi_ssid) is True:
                        break
                else:
                    return Result("wifi_disconnected")
        result = reconnect(config, get_credentials or (lambda: load_credentials(paths)))
    log_event(paths, result.state, result.error)
    return result


def status_summary(paths):
    try:
        config = load_config(paths)
        config_status = "saved" if paths.config.exists() else "missing"
    except (OSError, ValueError):
        config = Config()
        config_status = "unreadable"
    try:
        credential_status = "available" if load_credentials(paths) else "missing"
    except (OSError, ValueError):
        credential_status = "unreadable"
    try:
        startup = startup_is_registered()
    except OSError:
        startup = None
    return {
        "config_status": config_status,
        "config": asdict(config),
        "worker_running": worker_is_running(),
        "stop_requested": paths.stop.exists(),
        "startup_registered": startup,
        "online": probe_network(find_portal=False).online,
        "wifi_connected": wifi_connected(config.wifi_ssid) if config.wifi_ssid else None,
        "credentials": credential_status,
        "data_directory": str(paths.root),
        "log_path": str(paths.log),
    }


@dataclass(frozen=True)
class PortalDetails:
    services: tuple = ()
    active: bool = False
    username: str = field(default="", repr=False)
    service: str = ""


def portal_details(portal):
    if not portal.user_index:
        return PortalDetails(tuple(service_names(fetch_page_info(portal.base, portal.query))))
    data = fetch_online_user_info(portal.base, portal.user_index)
    if str(data.get("result", "")).lower() in ("fail", "failed", "error"):
        raise UserError("学校门户未能读取当前登录状态。")
    details = data.get("data")
    if isinstance(details, dict):
        data = dict(data, **details)
    username = next(
        (data[key] for key in ("userId", "userAccount", "account", "userName")
         if isinstance(data.get(key), str) and data[key]),
        "",
    )
    service = next(
        (data[key] for key in ("serviceName", "service")
         if isinstance(data.get(key), str) and data[key]),
        "",
    )
    return PortalDetails(tuple(service_names(data)), True, username, service)


def _lookup_portal(base):
    observation = probe_network(portal_base=base)
    found = discover_portal(base, observation=observation)
    if found:
        return found, ""
    if observation.relative_portal and not base:
        return None, "发现锐捷登录页，但跳转只包含相对路径。请粘贴浏览器地址栏中的完整登录页链接。"
    if observation.online:
        return None, "当前外网已连通。可填写学校的认证地址后再探测，或在触发登录页时探测。"
    return None, "未发现锐捷 ePortal。请先连接校园网，并在浏览器中核对认证地址。"


def _init_dpi():
    user32 = ctypes.windll.user32
    try:
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except AttributeError:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except (AttributeError, OSError):
        user32.SetProcessDPIAware()


class SetupWindow:
    def __init__(self, root, paths):
        import tkinter as tk
        from tkinter import font, messagebox, ttk

        self.root = root
        self.paths = paths
        self.dialog = messagebox
        self.answers = queue.Queue()
        self.busy = ""
        self.waiting_for_worker = 0.0
        self.dpi_scale = max(1.0, root.winfo_fpixels("1i") / 96)
        self.scrollable = False
        px = self.px

        root.title("CampusNet KeepAlive")
        root.configure(background="#F3F6FA")
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        font.nametofont("TkDefaultFont").configure(family="Segoe UI", size=10)
        font.nametofont("TkTextFont").configure(family="Segoe UI", size=10)
        style.configure(".", foreground="#142D40", background="#F3F6FA")
        style.configure("Title.TLabel", font=("Segoe UI", 19, "bold"))
        style.configure("Hint.TLabel", foreground="#455C6D")
        style.configure("TButton", padding=(px(10), px(7)))
        style.configure("TEntry", padding=(px(7), px(6)), fieldbackground="#FFFFFF")
        style.configure("TCombobox", padding=(px(7), px(6)), fieldbackground="#FFFFFF")
        style.configure("Primary.TButton", background="#08675E", foreground="#FFFFFF")
        style.map(
            "Primary.TButton",
            background=[("disabled", "#D9E4E3"), ("pressed", "#05483F"), ("active", "#07574F")],
            foreground=[("disabled", "#536A6B"), ("!disabled", "#FFFFFF")],
        )
        style.configure("Footer.TFrame", background="#E6EDF4")
        style.configure("Footer.TLabel", background="#E6EDF4", foreground="#314C62")
        style.configure("State.TLabel", background="#E6EDF4", font=("Segoe UI", 10, "bold"))

        try:
            self.config = load_config(paths)
            note = "填好后可先测试登录，也可直接保存并启用。"
        except (OSError, ValueError):
            self.config = Config()
            note = "本地配置无法读取，请重新填写并保存。"
        try:
            saved = load_credentials(paths)
        except (OSError, ValueError):
            saved = None
            note = "已保存的密码无法读取，请重新输入后保存。"
        self.has_password = saved is not None
        self.portal = tk.StringVar(value=self.config.portal_url)
        self.ssid = tk.StringVar(value=self.config.wifi_ssid)
        self.username = tk.StringVar(value=saved.username if saved else "")
        self.password = tk.StringVar()
        self.service = tk.StringVar(value=self.config.service)
        self.startup = tk.BooleanVar(value=self.config.auto_startup)
        self.status = tk.StringVar(value=note)
        self.presence = tk.StringVar(value="正在检查守护状态…")
        self.password_hint = tk.StringVar(value=self._password_hint())

        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        scroller = ttk.Frame(root)
        scroller.grid(row=0, column=0, sticky="nsew")
        scroller.columnconfigure(0, weight=1)
        scroller.rowconfigure(0, weight=1)
        self.canvas = tk.Canvas(scroller, background="#F3F6FA", highlightthickness=0, borderwidth=0)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.scrollbar = ttk.Scrollbar(scroller, orient="vertical", command=self.canvas.yview)
        self.scrollbar.grid(row=0, column=1, sticky="ns")
        self.scrollbar.grid_remove()
        self.canvas.configure(yscrollcommand=self.scrollbar.set)

        body = ttk.Frame(self.canvas, padding=(px(24), px(19), px(24), px(20)))
        self.body = body
        self.body_id = self.canvas.create_window(0, 0, window=body, anchor="nw")
        body.columnconfigure(1, weight=1)
        ttk.Label(body, text="CampusNet KeepAlive", style="Title.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w",
        )
        ttk.Label(body, text="Windows 校园网自动重连 · 锐捷 ePortal", style="Hint.TLabel").grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(px(4), px(17)),
        )
        self.inputs = []

        def field_row(row, label, widget, span=2):
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w", padx=(0, px(18)))
            widget.grid(row=row, column=1, columnspan=span, sticky="ew", pady=px(4))
            self.inputs.append(widget)

        self.portal_entry = ttk.Entry(body, textvariable=self.portal, width=32)
        field_row(2, "认证门户", self.portal_entry, 1)
        discover_btn = ttk.Button(body, text="自动探测", command=self.discover)
        discover_btn.grid(row=2, column=2, sticky="e", padx=(px(8), 0))
        self.inputs.append(discover_btn)
        ttk.Label(body, text="可粘贴浏览器地址栏里的登录页链接", style="Hint.TLabel").grid(
            row=3, column=1, columnspan=2, sticky="w", pady=(0, px(4)),
        )
        self.wifi_combo = ttk.Combobox(body, textvariable=self.ssid)
        field_row(4, "Wi-Fi 名称", self.wifi_combo)
        ttk.Label(body, text="选填。留空适用于有线网或不自动切换 Wi-Fi", style="Hint.TLabel").grid(
            row=5, column=1, columnspan=2, sticky="w", pady=(0, px(4)),
        )
        field_row(6, "校园网账号", ttk.Entry(body, textvariable=self.username))
        field_row(7, "校园网密码", ttk.Entry(body, textvariable=self.password, show="●"))
        ttk.Label(body, textvariable=self.password_hint, style="Hint.TLabel").grid(
            row=8, column=1, columnspan=2, sticky="w", pady=(0, px(4)),
        )
        self.service_combo = ttk.Combobox(body, textvariable=self.service)
        field_row(9, "运营商 / 服务", self.service_combo)
        ttk.Label(body, text="按学校登录页填写，没有选项时可留空", style="Hint.TLabel").grid(
            row=10, column=1, columnspan=2, sticky="w", pady=(0, px(4)),
        )
        startup = ttk.Checkbutton(
            body, text="开机自动运行（登录 Windows 后静默守护）", variable=self.startup,
        )
        startup.grid(row=11, column=0, columnspan=3, sticky="w", pady=(px(10), px(12)))
        self.inputs.append(startup)
        ttk.Separator(body).grid(row=12, column=0, columnspan=3, sticky="ew", pady=(0, px(10)))
        actions = ttk.Frame(body)
        actions.grid(row=13, column=0, columnspan=3, sticky="ew")
        actions.columnconfigure((0, 1), weight=1, uniform="actions")
        for index, (label, command) in enumerate((
            ("保存并启用自动重连", self.save), ("立即登录测试", self.test_login),
            ("停用后台守护", self.stop), ("打开数据/日志目录", self.open_directory),
        )):
            button = ttk.Button(
                actions, text=label, command=command,
                style="Primary.TButton" if index == 0 else "TButton",
            )
            button.grid(row=index // 2, column=index % 2, sticky="ew", padx=px(3), pady=px(3))
            self.inputs.append(button)

        footer = ttk.Frame(root, style="Footer.TFrame", padding=(px(24), px(9)))
        footer.grid(row=1, column=0, sticky="ew")
        footer.columnconfigure(0, weight=1)
        ttk.Label(footer, textvariable=self.presence, style="State.TLabel").grid(row=0, sticky="w")
        info = ttk.Label(footer, textvariable=self.status, style="Footer.TLabel", wraplength=px(475))
        info.grid(row=1, sticky="ew", pady=(px(3), 0))
        footer.bind("<Configure>", lambda event: info.configure(wraplength=max(px(240), event.width - px(48))))
        self.canvas.bind("<Configure>", self.layout_body)
        body.bind("<Configure>", self.layout_body)
        root.bind("<MouseWheel>", self.scroll)

        root.update_idletasks()
        work = wintypes.RECT()
        if ctypes.windll.user32.SystemParametersInfoW(48, 0, ctypes.byref(work), 0):
            left, top, right, bottom = work.left, work.top, work.right, work.bottom
        else:
            left, top, right, bottom = 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()
        width = min(right - left - px(32), max(px(544), body.winfo_reqwidth() + px(20)))
        height = min(bottom - top - px(64), body.winfo_reqheight() + footer.winfo_reqheight())
        root.minsize(min(width, body.winfo_reqwidth() + px(16)), min(height, px(355)))
        x = left + (right - left - width) // 2
        y = top + (bottom - top - height) // 2
        root.geometry("{}x{}{:+d}{:+d}".format(width, height, x, y))
        self.portal_entry.focus_set()
        root.after(50, self.poll_answers)
        root.after(50, self.refresh_presence)

        def saved_profiles():
            self.answers.put(("profiles", list_saved_wifi_profiles(), None, None))

        threading.Thread(target=saved_profiles, daemon=True).start()

    def px(self, value):
        return round(value * self.dpi_scale)

    def _password_hint(self):
        return "账号不变时，留空可保留已保存的密码。" if self.has_password else "密码由 Windows 加密保存在本机。"

    def layout_body(self, _event):
        width, height = self.canvas.winfo_width(), self.canvas.winfo_height()
        needs_scroll = self.body.winfo_reqheight() > height
        if self.scrollable != needs_scroll:
            self.scrollable = needs_scroll
            if needs_scroll:
                self.scrollbar.grid()
            else:
                self.scrollbar.grid_remove()
                self.canvas.yview_moveto(0)
        self.canvas.itemconfigure(self.body_id, width=width)
        self.canvas.configure(scrollregion=(0, 0, width, self.body.winfo_reqheight()))

    def scroll(self, event):
        if self.scrollable:
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")

    def close(self):
        if self.busy not in ("save", "stop"):
            self.root.destroy()

    def refresh_presence(self):
        try:
            running = worker_is_running()
            if running and self.paths.stop.exists():
                text = "后台守护正在退出"
            elif running:
                text = "后台守护运行中"
                self.waiting_for_worker = 0.0
            elif self.waiting_for_worker > time.monotonic():
                text = "后台守护正在启动"
            elif self.waiting_for_worker:
                text = "未检测到后台守护，请查看日志或重新保存"
                self.waiting_for_worker = 0.0
                self.status.set(text)
            else:
                text = "后台守护未运行"
        except OSError:
            text = "暂时无法检查守护状态"
        self.presence.set(text)
        self.root.after(850, self.refresh_presence)

    def task(self, name, message, action, done):
        if self.busy:
            return
        self.busy = name
        self.status.set(message)
        for widget in self.inputs:
            widget.state(["disabled"])

        def call():
            try:
                self.answers.put((name, action(), None, done))
            except Exception as error:
                event = "portal_discovery_error" if name == "discover" else "setup_error"
                log_event(self.paths, event, error)
                message = str(error) if isinstance(error, UserError) else "操作失败，请检查校园网或本地配置后重试。"
                self.answers.put((name, None, message, done))

        threading.Thread(target=call, daemon=True).start()

    def poll_answers(self):
        while True:
            try:
                name, value, error, done = self.answers.get_nowait()
            except queue.Empty:
                break
            if name == "profiles":
                self.wifi_combo.configure(values=value)
                continue
            self.busy = ""
            for widget in self.inputs:
                widget.state(["!disabled"])
            if error:
                self.status.set(error)
                self.dialog.showwarning("CampusNet KeepAlive", error, parent=self.root)
            else:
                done(value)
        self.root.after(50, self.poll_answers)

    def form(self, *, require_portal):
        portal = self.portal.get().strip()
        if portal or require_portal:
            portal = normalize_portal_url(portal)
        config = config_from_dict({
            "portal_url": portal,
            "wifi_ssid": self.ssid.get(),
            "service": self.service.get().strip(),
            "check_interval": self.config.check_interval,
            "auto_startup": self.startup.get(),
        })
        return config, self.username.get().strip(), self.password.get()

    def discover(self):
        try:
            address = self.portal.get().strip()
            base = normalize_portal_url(address) if address else ""
        except UserError as error:
            self.dialog.showwarning("认证门户", str(error), parent=self.root)
            return

        def found(answer):
            portal, note = answer
            if portal is None:
                self.status.set(note)
                return
            if not base and not self.dialog.askyesno(
                "确认认证门户",
                "检测到 " + portal.base + "\n\n请核对它与学校浏览器登录页的来源是否一致。"
                "\n确认后填入地址并读取服务列表。",
                parent=self.root,
            ):
                self.status.set("请填入学校的认证门户地址后重新探测。")
                return
            self.portal.set(portal.base)
            self.task("discover", "正在读取认证门户设置…", lambda: portal_details(portal), self.fill_portal)

        self.task("discover", "正在探测校园网认证门户…", lambda: _lookup_portal(base), found)

    def fill_portal(self, details):
        self.service_combo.configure(values=details.services)
        if details.username and not self.username.get():
            self.username.set(details.username)
        if details.service and not self.service.get():
            self.service.set(details.service)
        if details.active:
            note = "门户显示当前已认证。请核对账号和运营商服务。"
        elif details.services:
            note = "已找到锐捷认证门户，请按学校登录页选择运营商服务。"
        else:
            note = "已找到锐捷认证门户。如果学校没有运营商选项，可留空。"
        self.status.set(note)

    def save(self):
        try:
            config, username, password = self.form(require_portal=True)
        except UserError as error:
            self.dialog.showwarning("配置未保存", str(error), parent=self.root)
            return

        def saved(_value):
            self.config = config
            self.has_password = True
            self.portal.set(config.portal_url)
            self.username.set(username)
            self.password.set("")
            self.password_hint.set(self._password_hint())
            self.waiting_for_worker = time.monotonic() + 20
            self.status.set("配置已保存，下次掉线时会按当前设置自动重连。")

        self.task(
            "save", "正在保存设置并启动守护…",
            lambda: save_and_enable(self.paths, config, username, password), saved,
        )

    def test_login(self):
        try:
            config, username, password = self.form(require_portal=False)
        except UserError as error:
            self.dialog.showwarning("登录测试", str(error), parent=self.root)
            return

        def tested(result):
            self.status.set(result.message)
            dialog = self.dialog.showinfo if result.state in SUCCESS_STATES else self.dialog.showwarning
            dialog("校园网登录测试", result.message, parent=self.root)

        self.task(
            "login", "正在检查网络和登录状态…",
            lambda: login_now(self.paths, config, lambda: entered_credentials(self.paths, username, password)),
            tested,
        )

    def stop(self):
        def stopped(exited):
            self.waiting_for_worker = 0
            self.startup.set(False)
            self.status.set(
                "后台守护和开机自启已停用，所保存的密码仍可使用。"
                if exited else "开机自启已移除，后台守护已收到停止信号。"
            )

        self.task("stop", "正在停止后台守护…", lambda: disable_worker(self.paths), stopped)

    def open_directory(self):
        try:
            self.paths.root.mkdir(parents=True, exist_ok=True)
            os.startfile(str(self.paths.root))
        except OSError as error:
            log_event(self.paths, "setup_error", error)
            self.dialog.showwarning("打开数据目录", "无法打开数据和日志目录。", parent=self.root)


def setup(paths):
    import tkinter as tk

    _init_dpi()
    root = tk.Tk()
    SetupWindow(root, paths)
    root.mainloop()


def notify(title, message, *, warning=False):
    import tkinter as tk
    from tkinter import messagebox

    _init_dpi()
    root = tk.Tk()
    root.withdraw()
    try:
        dialog = messagebox.showwarning if warning else messagebox.showinfo
        dialog(title, message, parent=root)
    finally:
        root.destroy()


def print_json(value):
    output = json.dumps(value, ensure_ascii=False, indent=2)
    if sys.stdout is not None:
        try:
            print(output)
        except UnicodeEncodeError:
            print(json.dumps(value, ensure_ascii=True, indent=2))
        return
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetStdHandle.argtypes = [wintypes.DWORD]
    kernel.GetStdHandle.restype = wintypes.HANDLE
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.WriteFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    kernel.WriteFile.restype = wintypes.BOOL
    kernel.WriteConsoleW.argtypes = [
        wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    kernel.WriteConsoleW.restype = wintypes.BOOL

    def write():
        handle = kernel.GetStdHandle(wintypes.DWORD(-11))  # STD_OUTPUT_HANDLE
        kind = kernel.GetFileType(handle)
        count = wintypes.DWORD()
        if kind in (1, 3):  # FILE_TYPE_DISK, FILE_TYPE_PIPE
            payload = (output + "\n").encode("utf-8")
            return kernel.WriteFile(handle, payload, len(payload), ctypes.byref(count), None)
        if kind == 2:  # FILE_TYPE_CHAR (including the console)
            message = output.replace("\n", "\r\n") + "\r\n"
            length = len(message.encode("utf-16-le")) // 2
            return kernel.WriteConsoleW(handle, message, length, ctypes.byref(count), None)
        return False

    if write():
        return
    kernel.AttachConsole(wintypes.DWORD(-1))  # ATTACH_PARENT_PROCESS
    if not write():
        notify("CampusNet KeepAlive", output)


def main(argv=None):
    parser = argparse.ArgumentParser(description="CampusNet KeepAlive · 锐捷 ePortal 校园网自动重连")
    flags = parser.add_mutually_exclusive_group()
    flags.add_argument("--worker", action="store_true", help="运行后台守护")
    flags.add_argument("--login-now", action="store_true", help="立即检查并尝试登录")
    flags.add_argument("--stop", action="store_true", help="停止守护并停用开机自启")
    flags.add_argument("--check", action="store_true", help="打印 JSON 状态摘要")
    flags.add_argument("--discover", action="store_true", help="探测锐捷认证门户地址")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.exit(1, "CampusNet KeepAlive 当前仅支持 Windows。\n")

    paths = data_paths()
    try:
        if args.worker:
            worker(paths)
        elif args.check:
            print_json(status_summary(paths))
        elif args.discover:
            base = load_config(paths).portal_url
            portal, note = _lookup_portal(base)
            print_json({
                "detected": portal is not None,
                "portal_url": portal.base if portal else None,
                "portal_state": ("authenticated" if portal.user_index else "login") if portal else None,
                "message": note or "已识别锐捷 ePortal。请核对地址与浏览器登录页是否一致。",
            })
            return 0 if portal else 1
        elif args.login_now:
            result = login_now(paths)
            success = result.state in SUCCESS_STATES
            notify("校园网立即重连", result.message, warning=not success)
            return 0 if success else 1
        elif args.stop:
            exited = disable_worker(paths)
            notify(
                "校园网自动重连",
                "后台守护和开机自启已停用，加密凭据已保留。"
                if exited else "开机自启已移除，后台守护正在处理停止信号。",
                warning=not exited,
            )
            return 0 if exited else 1
        else:
            setup(paths)
    except Exception as error:
        log_event(paths, "command_error", error)
        message = str(error) if isinstance(error, UserError) else "操作失败，请检查设置及数据目录权限。"
        if args.check or args.discover:
            print_json({"error": message})
        elif not args.worker:
            try:
                notify("CampusNet KeepAlive", message, warning=True)
            except Exception:
                if sys.stderr is not None:
                    print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
