from __future__ import annotations
import os, re, time, threading, mimetypes, base64, json
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode, quote, unquote
from typing import Any
from pathlib import Path
import requests
from .models import FetchResult
from .extract import extract_html_links, extract_uri_strings, decode_layers
from .adapters import extract_structured_nodes
from .models import SUPPORTED_SCHEMES
from .happ_compat import (
    build_default_happ_hwid,
    build_happ_user_agent,
    is_valid_happ_hwid,
    parse_happ_response,
    resolve_happ_url,
)

DEFAULT_UA = "Happ/4.4.1/ios CFNetwork/3860.300.31 Darwin/24.3.0"
_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

CLIENT_LANDING_MARKERS = (
    "вставлять в клиент", "вставить в клиент", "а не по ней переходить",
    "вставить в приложение", "откройте ссылку в приложении", "используйте ссылку в клиенте",
    "insert this link into the client", "paste this link into the client",
    "open this link in the app", "use this link in the app", "client is not supported",
    "app not supported", "use happ", "unsupported client",
)


def has_supported_payload(content: str) -> bool:
    """True only when content contains proxy share links or convertible structured nodes."""
    if not content or not content.strip():
        return False
    try:
        layers = decode_layers(content)
    except Exception:
        layers = [content]
    for layer in layers:
        try:
            for link in extract_uri_strings(layer):
                scheme = urlsplit(link).scheme.lower()
                if scheme in SUPPORTED_SCHEMES:
                    return True
        except Exception:
            pass
        try:
            links, _, xray_outbounds = extract_structured_nodes(layer)
            if links or xray_outbounds:
                return True
        except Exception:
            pass
    return False


def _http_error_diagnostic(response: requests.Response) -> str:
    """Summarize an HTTP error page without recording its body or any credentials."""
    header_names = (
        "Server",
        "Via",
        "CF-Ray",
        "X-Request-ID",
        "X-Gitlab-Meta",
        "X-Gitlab-Custom-Error",
        "WWW-Authenticate",
    )
    fields: list[str] = []
    for name in header_names:
        value = str(response.headers.get(name, "")).strip()
        if value:
            # Headers can be controlled by a remote server; keep them compact and single-line.
            value = re.sub(r"[\r\n\x00-\x1f]+", " ", value)[:120]
            fields.append(f"{name.lower().replace('-', '_')}={value}")

    body = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=1024):
            if chunk:
                body.extend(chunk[: max(0, 4096 - len(body))])
            if len(body) >= 4096:
                break
    except Exception:
        pass

    text = bytes(body).decode("utf-8-sig", errors="replace")
    lowered = text.lower()
    if any(marker in lowered for marker in (
        "cloudflare", "cf-chl-", "attention required", "error 1020",
        "checking your browser", "ray id",
    )):
        body_kind = "cloudflare_or_edge_block"
    elif any(marker in lowered for marker in (
        "sign in", "log in", "authentication required", "you must be authenticated",
    )):
        body_kind = "login_or_authentication_page"
    elif any(marker in lowered for marker in (
        "not allowed to download", "access forbidden", "permission denied",
        "you are not authorized", "insufficient permissions",
    )):
        body_kind = "application_permission_denied"
    elif "nginx" in lowered and ("403" in lowered or "forbidden" in lowered):
        body_kind = "nginx_forbidden_page"
    elif "<html" in lowered or "<!doctype html" in lowered:
        body_kind = "generic_html_error_page"
    else:
        body_kind = "unclassified_error_body"

    title_match = re.search(
        r"<title[^>]*>(.*?)</title\s*>",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if title_match:
        title = re.sub(r"<[^>]+>", " ", title_match.group(1))
        title = re.sub(r"\s+", " ", title).strip()[:100]
        if title:
            fields.append(f"title={title}")

    fields.append(f"body_kind={body_kind}")
    return "; ".join(fields)[:500]


def _safe_set_header(headers: dict[str, Any], name: str, value: str) -> None:
    """Set an HTTP header without keeping duplicate keys with different casing."""
    for existing in list(headers):
        if str(existing).lower() == name.lower():
            del headers[existing]
    headers[name] = value


def _happ_headers(url: str, existing: dict[str, Any], settings: dict[str, Any]) -> dict[str, Any]:
    """Build the exact default Happ request profile used by the supplied parser."""
    profile = dict(settings.get("happ_profile", {}) or {})
    profile["device_os"] = (
        os.environ.get("HAPP_DEVICE_OS", "").strip()
        or str(profile.get("device_os") or profile.get("platform") or "iOS")
    )
    profile["platform"] = (
        os.environ.get("HAPP_DEVICE_OS", "").strip()
        or str(profile.get("platform") or profile["device_os"])
    )
    profile["os_version"] = (
        os.environ.get("HAPP_OS_VERSION", "").strip()
        or str(profile.get("os_version") or "18.3")
    )
    profile["device_model"] = (
        os.environ.get("HAPP_DEVICE_MODEL", "").strip()
        or str(profile.get("device_model") or "iPhone 16 Pro Max")
    )
    profile["app_version"] = str(profile.get("app_version") or "4.4.1")
    profile["user_agent"] = (
        os.environ.get("HAPP_USER_AGENT", "").strip()
        or str(profile.get("user_agent") or "").strip()
        or build_happ_user_agent(profile)
    )

    source_hwid = next(
        (
            str(value[0] if isinstance(value, (list, tuple)) and value else value).strip()
            for key, value in existing.items()
            if str(key).lower() == "x-hwid"
        ),
        "",
    )
    configured_hwid = os.environ.get("HAPP_HWID", "").strip()
    hwid = configured_hwid or source_hwid
    if not is_valid_happ_hwid(hwid):
        hwid = build_default_happ_hwid()

    # These are the six request headers used by the uploaded parser's Happ/iOS
    # default profile. Keep the HWID in the UUID format it actually generates.
    headers: dict[str, Any] = {
        "User-Agent": profile["user_agent"],
        "X-HWID": hwid,
        "X-Device-OS": profile["device_os"],
        "X-Ver-OS": profile["os_version"],
        "X-Device-Model": profile["device_model"],
        "Accept": "*/*",
    }
    for name, raw_value in existing.items():
        name_text = str(name)
        if isinstance(raw_value, (list, tuple)):
            value = raw_value[0] if raw_value else ""
        else:
            value = raw_value
        if name_text.lower() == "x-hwid" and not is_valid_happ_hwid(str(value)):
            continue
        _safe_set_header(headers, name_text, str(value))
    return headers

def _needs_happ_compatibility(url: str, result: FetchResult) -> bool:
    """Recognize provider wrappers that return a browser instruction instead of data."""
    path = urlsplit(url).path.lower()
    if "bypass-hwid-lock" in path or "happ" in path:
        return not has_supported_payload(result.content)
    body = (result.content or "").lower()
    if any(marker in body for marker in CLIENT_LANDING_MARKERS):
        return not has_supported_payload(result.content)
    return False


def _is_moshub_url(url: str) -> bool:
    """Return True only for HTTPS URLs hosted by Mos.Hub or one of its subdomains."""
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        return parsed.scheme.lower() == "https" and (
            host == "hub.mos.ru" or host.endswith(".hub.mos.ru")
        )
    except Exception:
        return False


def _moshub_gitlab_file_info(url: str) -> dict[str, str] | None:
    """Extract the project, ref and file path from a GitLab /-/raw/ or /-/blob/ URL."""
    if not _is_moshub_url(url):
        return None
    try:
        parsed = urlsplit(url)
        match = re.match(
            r"^/(?P<project>.+?)/-/(?P<view>raw|blob)/(?P<ref>[^/]+)/(?P<file>.+)$",
            parsed.path,
        )
        if not match:
            return None

        project = "/".join(
            unquote(part) for part in match.group("project").split("/") if part
        )
        ref = unquote(match.group("ref"))
        file_path = unquote(match.group("file"))
        if len(project.split("/")) < 2 or not ref or not file_path:
            return None
        if file_path.startswith("/") or "\\" in file_path:
            return None
        if any(part in {".", ".."} for part in file_path.split("/")):
            return None

        host = parsed.hostname or ""
        port = parsed.port
        origin = f"https://{host}"
        if port and port != 443:
            origin = f"{origin}:{port}"
        return {
            "origin": origin,
            "project": project,
            "ref": ref,
            "file_path": file_path,
            "view": match.group("view"),
        }
    except (ValueError, TypeError):
        return None


def _moshub_fallback_candidates(url: str) -> list[tuple[str, str]]:
    """Build documented GitLab retrieval routes on the same Mos.Hub instance."""
    info = _moshub_gitlab_file_info(url)
    if not info:
        return []

    origin = info["origin"]
    project = quote(info["project"], safe="")
    file_path = quote(info["file_path"], safe="")
    ref_query = urlencode({"ref": info["ref"]})
    api_file = (
        f"{origin}/api/v4/projects/{project}/repository/files/{file_path}"
    )
    candidates: list[tuple[str, str]] = []

    # A GitLab blob page can be converted to its raw-file route without changing
    # the project, branch, file, host or access permissions.
    if info["view"] == "blob":
        raw_path = (
            f"/{quote(info['project'], safe='/')}/-/raw/"
            f"{quote(info['ref'], safe='')}/{quote(info['file_path'], safe='/')}"
        )
        candidates.append(("raw-route", f"{origin}{raw_path}"))

    # GitLab's documented Repository Files API exposes both raw bytes and a
    # JSON/Base64 representation. Public repositories can be read anonymously;
    # private repositories still require the caller's configured credentials.
    candidates.append(("gitlab-api-raw", f"{api_file}/raw?{ref_query}"))
    candidates.append(("gitlab-files-api", f"{api_file}?{ref_query}"))

    unique: list[tuple[str, str]] = []
    seen: set[str] = set()
    for strategy, candidate in candidates:
        if candidate not in seen and candidate != url:
            seen.add(candidate)
            unique.append((strategy, candidate))
    return unique


def _decode_gitlab_files_api(result: FetchResult, max_bytes: int) -> bool:
    """Decode the Base64 file body returned by GitLab's Repository Files API."""
    try:
        document = json.loads(result.content)
        if not isinstance(document, dict) or document.get("encoding") != "base64":
            return False
        encoded = document.get("content")
        if not isinstance(encoded, str):
            return False
        raw = base64.b64decode("".join(encoded.split()), validate=False)
        if len(raw) > max_bytes:
            result.error = f"GitLab file exceeded max_source_bytes ({max_bytes})"
            return False
        result.content = raw.decode("utf-8-sig", errors="replace")
        result.bytes_downloaded = len(raw)
        result.content_type = "text/plain; charset=utf-8"
        return True
    except Exception:
        return False


def resolve_env(value: Any) -> Any:
    if isinstance(value,str):
        def sub(m):
            key=m.group(1)
            if key not in os.environ or not os.environ[key]:
                raise ValueError(f"required environment variable {key} referenced by the source list is not set")
            return os.environ[key]
        return _ENV_RE.sub(sub,value)
    if isinstance(value,dict): return {str(k):resolve_env(v) for k,v in value.items()}
    if isinstance(value,list): return [resolve_env(v) for v in value]
    return value


def redact_url(url: str) -> str:
    try:
        p=urlsplit(url)
        # Query strings often contain opaque panel tokens or signatures whose names
        # are unknown. Preserve keys for diagnostics, redact every value.
        query=[(k, "***") for k,v in parse_qsl(p.query,keep_blank_values=True)]
        netloc=p.netloc
        if "@" in netloc: netloc="***@"+netloc.rsplit("@",1)[1]
        # Opaque path segments are also commonly used as bearer tokens by panels.
        # Preserve ordinary filenames, but mask long token-like path components.
        path_parts=[]
        for segment in p.path.split("/"):
            if len(segment) >= 24 and re.fullmatch(r"[A-Za-z0-9._~-]+", segment):
                path_parts.append("***")
            else:
                path_parts.append(segment)
        safe_path="/".join(path_parts)
        return urlunsplit((p.scheme,netloc,safe_path,urlencode(query),""))
    except Exception: return "<redacted-url>"

class Fetcher:
    def __init__(self, settings: dict[str,Any]):
        self.settings = dict(settings or {})
        settings = self.settings
        self.timeout_connect=float(settings.get("connect_timeout_seconds",4))
        self.timeout_read=float(settings.get("read_timeout_seconds",8))
        self.max_bytes=int(settings.get("max_source_bytes",20*1024*1024))
        self.retries=max(0,int(settings.get("retries",1)))
        self.follow_pages=bool(settings.get("follow_web_pages",True))
        self._local=threading.local()

    def _session(self):
        if not hasattr(self._local,"session"):
            s=requests.Session(); s.trust_env=False
            s.headers.update({"User-Agent":DEFAULT_UA,"Accept":"text/plain, text/html, application/yaml, application/json, */*"})
            self._local.session=s
        return self._local.session

    def fetch(self, source: dict[str, Any], deadline: float | None = None) -> FetchResult:
        """Fetch every source with the configured Happ/Android request identity.

        Source-specific headers take precedence over the shared profile, while
        HAPP_HWID is added only when explicitly configured as an environment secret.
        """
        raw_url = str(source.get("url") or "").strip()
        try:
            url = str(resolve_env(raw_url)).strip() if raw_url else ""
            url = resolve_happ_url(url) if url.lower().startswith("happ://") else url
        except Exception as exc:
            return FetchResult(
                url=redact_url(raw_url) if raw_url else "<local-file>",
                source_name=str(source.get("name") or "source"),
                error=f"Happ URL resolution failed ({type(exc).__name__})",
            )

        original_headers = source.get("headers") or {}
        if not isinstance(original_headers, dict):
            original_headers = {}

        compatible_source = dict(source)
        compatible_source["url"] = url
        compatible_source["headers"] = _happ_headers(
            url,
            original_headers,
            self.settings,
        )

        result = self._fetch_once(compatible_source, deadline)
        user_agent = next(
            (str(value) for key, value in compatible_source["headers"].items()
             if str(key).lower() == "user-agent"),
            "",
        )
        platform_match = re.search(r"(?i)\bHapp/[^/\s]+/([^/\s]+)", user_agent)
        result.client_profile = f"happ-{platform_match.group(1).lower()}" if platform_match else "custom-user-agent"
        result = self._fetch_moshub_fallback(compatible_source, result, deadline)
        return result

    def _fetch_moshub_fallback(
        self,
        source: dict[str, Any],
        initial: FetchResult,
        deadline: float | None = None,
    ) -> FetchResult:
        """Retry only HTTP 403 responses from Mos.Hub using documented GitLab file routes."""
        if not bool(self.settings.get("moshub_compatibility_fallback", True)):
            return initial
        if initial.status_code != 403:
            return initial

        raw_url = str(source.get("url") or "").strip()
        try:
            url = str(resolve_env(raw_url)).strip() if raw_url else ""
        except Exception:
            return initial
        if not _is_moshub_url(url):
            return initial

        candidates = _moshub_fallback_candidates(url)
        if not candidates:
            initial.compatibility_note = (
                "Mos.Hub returned HTTP 403, but the URL is not a supported GitLab "
                "/-/raw/ or /-/blob/ file URL; no alternate route was constructed."
            )
            return initial

        original_headers = source.get("headers") or {}
        if not isinstance(original_headers, dict):
            original_headers = {}
        attempts: list[str] = []

        for strategy, candidate_url in candidates:
            if deadline is not None and time.monotonic() >= deadline:
                attempts.append(f"{strategy}=skipped-deadline")
                break

            candidate_source = dict(source)
            candidate_source["url"] = candidate_url
            candidate_source["headers"] = dict(original_headers)
            alternative = self._fetch_once(candidate_source, deadline)

            if strategy == "gitlab-files-api" and alternative.status == "ok":
                _decode_gitlab_files_api(alternative, self.max_bytes)

            if alternative.status == "ok" and has_supported_payload(alternative.content):
                alternative.url = initial.url
                alternative.source_name = initial.source_name
                alternative.client_profile = f"moshub-{strategy}"
                alternative.compatibility_note = (
                    "The original Mos.Hub URL returned HTTP 403. "
                    f"Configuration retrieval succeeded through the GitLab {strategy} route."
                )
                return alternative

            outcome = (
                f"HTTP {alternative.status_code}"
                if alternative.status_code is not None
                else (alternative.error or "no-response")
            )
            if alternative.status == "ok":
                outcome = "HTTP 200 without recognized proxy data"
            diagnostic = f" ({alternative.http_diagnostic})" if alternative.http_diagnostic else ""
            attempts.append(f"{strategy}={outcome}{diagnostic}")

        initial.http_diagnostic = (
            f"initial=HTTP 403 ({initial.http_diagnostic})" if initial.http_diagnostic else "initial=HTTP 403"
        ) + ("; " + "; ".join(attempts) if attempts else "")
        initial.compatibility_note = (
            "The original Mos.Hub URL returned HTTP 403. GitLab fallback attempts: "
            + "; ".join(attempts)
            + ". No alternate route returned recognized proxy data. "
            "Private projects still require valid configured credentials; "
            "this fallback does not bypass project permissions."
        )
        return initial

    def _fetch_once(self, source: dict[str,Any], deadline: float | None = None) -> FetchResult:
        raw_url=str(source.get("url") or "").strip()
        try: url=str(resolve_env(raw_url)).strip() if raw_url else ""
        except Exception as exc:
            return FetchResult(url=redact_url(raw_url) if raw_url else "<local-file>",source_name=str(source.get("name") or "source"),error=f"{type(exc).__name__}: {exc}"[:220])
        name=str(source.get("name") or (urlsplit(url).netloc if url else "local-file"))
        start=time.monotonic(); result=FetchResult(url=redact_url(url) if url else "<local-file>",source_name=name)
        local_value=source.get("file") or source.get("path")
        if local_value:
            path=Path(str(local_value)).expanduser()
            if not path.is_absolute(): path=Path.cwd()/path
            try:
                if not path.is_file(): raise FileNotFoundError(path)
                if path.stat().st_size>self.max_bytes: raise ValueError(f"local file exceeds max_source_bytes ({self.max_bytes})")
                raw=path.read_bytes(); content=raw.decode("utf-8-sig",errors="replace")
                result.content, result.response_metadata = parse_happ_response(content, url="https://local.invalid/")
                result.status="ok"; result.bytes_downloaded=len(raw); result.final_url=f"file://{path.resolve()}"
                result.content_type=mimetypes.guess_type(path.name)[0] or "text/plain"
                result.elapsed_ms=round((time.monotonic()-start)*1000)
                return result
            except Exception as exc:
                result.error=f"{type(exc).__name__}: {exc}"[:500]; result.elapsed_ms=round((time.monotonic()-start)*1000); return result
        p=urlsplit(url)
        if p.scheme not in {"http","https"} or not p.hostname:
            result.error="source URL must be an absolute HTTP(S) URL, or provide file/path"; return result
        if deadline is not None and start>=deadline:
            result.error="global runtime budget exceeded before fetch"; return result
        try:
            headers=resolve_env(source.get("headers") or {})
        except Exception as exc:
            result.error=f"{type(exc).__name__}: {exc}"[:220]
            result.elapsed_ms=round((time.monotonic()-start)*1000)
            return result
        if not isinstance(headers,dict):
            result.error="source headers must be a mapping"; return result
        headers={str(k):str(v[0] if isinstance(v,(list,tuple)) and v else "" if isinstance(v,(list,tuple)) else v) for k,v in headers.items()}
        if not any(k.lower()=="user-agent" for k in headers): headers["User-Agent"]=DEFAULT_UA
        last_error=""
        for attempt in range(self.retries+1):
            if deadline is not None and time.monotonic()>=deadline:
                last_error="global runtime budget exceeded"; break
            try:
                remaining = deadline - time.monotonic() if deadline is not None else max(self.timeout_connect,self.timeout_read)
                if remaining <= 0.1:
                    last_error="global runtime budget exceeded"; break
                # requests applies these per socket phase. Cap both by the remaining
                # whole-run budget before opening the connection, then re-check while streaming.
                timeout_connect=max(0.1,min(self.timeout_connect,remaining))
                timeout_read=max(0.1,min(self.timeout_read,remaining))
                response=self._session().get(url,headers=headers,timeout=(timeout_connect,timeout_read),stream=True,allow_redirects=True)
                with response:
                    result.status_code=response.status_code
                    result.final_url=redact_url(response.url)
                    result.content_type=str(response.headers.get("Content-Type",""))[:160]
                    if response.status_code == 403:
                        result.http_diagnostic = _http_error_diagnostic(response)
                    response.raise_for_status()
                    chunks=[]; size=0
                    for chunk in response.iter_content(64*1024):
                        if not chunk: continue
                        size+=len(chunk)
                        if size>self.max_bytes: raise ValueError(f"source exceeded max_source_bytes ({self.max_bytes})")
                        chunks.append(chunk)
                        if deadline is not None and time.monotonic()>=deadline: raise TimeoutError("global runtime budget exceeded while downloading")
                    raw=b"".join(chunks)
                    # BOM/Windows text and subscription responses are common.
                    content=raw.decode("utf-8-sig",errors="replace")
                    content, result.response_metadata = parse_happ_response(content, response.headers, url=url, max_decoded_bytes=self.max_bytes)
                    result.status="ok"; result.bytes_downloaded=size; result.content=content
                    if self.follow_pages and ("html" in result.content_type.lower() or "<html" in content[:4096].lower() or "<!doctype html" in content[:4096].lower()):
                        original_host=(urlsplit(response.url).hostname or "").lower()
                        for candidate in extract_html_links(content,response.url):
                            cp=urlsplit(candidate)
                            if (cp.hostname or "").lower()==original_host and candidate!=response.url:
                                result.discovered_urls.append({"url":candidate,"name":f"web-link:{name}","headers":headers,"parent":redact_url(url)})
                    result.elapsed_ms=round((time.monotonic()-start)*1000)
                    return result
            except Exception as exc:
                # Requests exceptions often echo the full URL (including signed query
                # parameters). Never save exception messages that could leak credentials.
                last_error=f"{type(exc).__name__}"
                # Keep retries bounded and never sleep if overall budget is almost gone.
                if attempt<self.retries and (deadline is None or time.monotonic()+0.2<deadline): time.sleep(0.15*(attempt+1))
        result.error=last_error[:500]; result.elapsed_ms=round((time.monotonic()-start)*1000)
        return result
