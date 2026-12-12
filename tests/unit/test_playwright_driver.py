"""PlaywrightBrowserSession driver — unit tests (browser-worker-playwright tasks 2.x/4.x/5.x).

Two layers:

- Browser-independent tests (host validation, screenshot scrubbing + artifact
  storage, the default-image guard) run everywhere.
- Browser-dependent tests are gated on Playwright being importable *and* a
  launchable Chromium; they skip cleanly when either is absent so the suite runs
  without the optional ``quarry[browser]`` extra.
"""

from __future__ import annotations

import http.server
import json
import shutil
import threading
from collections.abc import Iterator
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

from quarry.schemas import ArtifactKind, RedactionStatus, ScopeExclusion
from quarry_activities.sandbox import ContainerSandbox, ToolSecurityError
from quarry_artifacts.local import LocalArtifactStore
from quarry_models.redaction import Scrubber

_LOGIN_HTML = """<!doctype html><html><body>
<form id="login" method="post" action="/login">
  <input id="user" name="user">
  <input id="pass" name="pass" type="password">
  <button id="submit" type="submit">Log in</button>
</form></body></html>"""

_DASHBOARD_HTML = """<!doctype html><html><body>
<h1 id="welcome">Welcome</h1><p>session established</p>
</body></html>"""


class _LoginHandler(http.server.BaseHTTPRequestHandler):
    """Tiny login target: GET /login, POST /login -> 302 + cookie, GET /dashboard."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - base API name
        return

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path == "/login":
            self._send(200, _LOGIN_HTML)
        elif self.path == "/dashboard":
            self._send(200, _DASHBOARD_HTML)
        else:
            self._send(404, "not found")

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.send_response(302)
        self.send_header("Location", "/dashboard")
        self.send_header("Set-Cookie", "session=sess-token-xyz; Path=/")
        self.end_headers()

    def _send(self, code: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def login_server() -> Iterator[tuple[str, int]]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield str(server.server_address[0]), int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Browser-independent: URL host validation (spec Requirement 4)
# ---------------------------------------------------------------------------


class TestHostValidation:
    def test_allowed_host_passes(self) -> None:
        from quarry_activities.playwright_driver import (
            _validate_host,  # pyright: ignore[reportPrivateUsage]
        )

        _validate_host("http://localhost:8000/login", ("localhost",))  # no raise

    def test_disallowed_host_raises_before_navigation(self) -> None:
        from quarry_activities.playwright_driver import (
            _validate_host,  # pyright: ignore[reportPrivateUsage]
        )

        with pytest.raises(ToolSecurityError):
            _validate_host("http://evil.example.com/", ("localhost",))

    def test_hostless_url_raises(self) -> None:
        from quarry_activities.playwright_driver import (
            _validate_host,  # pyright: ignore[reportPrivateUsage]
        )

        with pytest.raises(ToolSecurityError):
            _validate_host("not-a-url", ("localhost",))


# ---------------------------------------------------------------------------
# Browser-independent: screenshot scrubbing + artifact storage (spec Requirement 3)
# ---------------------------------------------------------------------------


class TestScreenshotScrub:
    def test_clean_bytes_are_unchanged(self) -> None:
        from quarry_activities.playwright_driver import scrub_screenshot

        data = b"\x89PNG\r\n\x1a\nclean-image-bytes"
        out, status = scrub_screenshot(data, Scrubber())
        assert out == data
        assert status is RedactionStatus.NOT_REQUIRED

    def test_registered_secret_is_redacted(self) -> None:
        from quarry_activities.playwright_driver import scrub_screenshot

        scrubber = Scrubber()
        scrubber.register_secret("sess-token-xyz")
        data = b"\x89PNG" + b"cookie=sess-token-xyz" + b"\x00\xff"
        out, status = scrub_screenshot(data, scrubber)
        assert b"sess-token-xyz" not in out
        assert status is RedactionStatus.REDACTED

    def test_store_screenshot_artifact_is_stable(self, tmp_path: Path) -> None:
        from quarry_activities.playwright_driver import store_screenshot

        store = LocalArtifactStore(tmp_path / "artifacts")
        scrubber = Scrubber()
        scrubber.register_secret("sess-token-xyz")
        data = b"\x89PNG" + b"session=sess-token-xyz"

        ref = store_screenshot(store, "scan1/login.png", data, scrubber)

        assert ref.kind is ArtifactKind.SCREENSHOT
        assert ref.uri.startswith("file://")
        assert ref.content_type == "image/png"
        assert ref.redaction_status is RedactionStatus.REDACTED
        stored = store.get_bytes(ref)
        assert b"sess-token-xyz" not in stored
        assert ref.sha256 == sha256(stored).hexdigest()
        assert ref.size_bytes == len(stored)

        # The reference survives sandbox-teardown: deleting the sandbox work dir
        # (a different path from the artifact root) leaves it resolvable.
        work_dir = tmp_path / "sandbox-workdir"
        work_dir.mkdir()
        shutil.rmtree(work_dir)
        assert store.get_bytes(ref) == stored


# ---------------------------------------------------------------------------
# Browser-independent: default image guard (spec scenario
# non-browser-scans-do-not-require-browser-image)
# ---------------------------------------------------------------------------


class TestDefaultImageUnchanged:
    def test_default_image_is_slim(self) -> None:
        assert ContainerSandbox.DEFAULT_IMAGE == "python:3.12-slim"

    def test_construction_needs_no_browser_image(self) -> None:
        sandbox = ContainerSandbox()
        assert sandbox is not None


# ---------------------------------------------------------------------------
# Browser-independent: HAR structural redaction (spec HAR requirement)
# ---------------------------------------------------------------------------


class _FakeRequest:
    def __init__(self, method: str, url: str, headers: dict[str, str]) -> None:
        self.method = method
        self.url = url
        self.headers = headers


class _FakeResponse:
    def __init__(self, status: int, headers: dict[str, str]) -> None:
        self.status = status
        self.headers = headers


class TestHarRecorderStructuralRedaction:
    def test_response_content_contains_metadata_without_body_or_text(self) -> None:
        from quarry_activities.playwright_driver import HarRecorder

        recorder = HarRecorder()
        recorder.record(
            _FakeRequest("GET", "http://localhost/page", {"Accept": "text/html"}),
            _FakeResponse(200, {"Content-Type": "text/html"}),
        )

        entry = recorder.entries[0]
        assert entry["response"]["content"] == {"mimeType": "text/html"}
        stored_json = recorder.to_json_bytes().decode("utf-8")
        assert '"body"' not in stored_json
        assert '"text"' not in stored_json

    def test_credential_header_values_are_redacted_at_record_time(self) -> None:
        """A HAR entry must never carry a credential-header value (capture boundary)."""
        from quarry_activities.playwright_driver import HarRecorder

        late_token = "LATE-LOGIN-SESSION-TOKEN-a1b2c3d4e5"
        recorder = HarRecorder()
        recorder.record(
            _FakeRequest(
                "GET",
                "http://localhost/x",
                {
                    "Authorization": f"Bearer {late_token}",
                    "Accept": "application/json",
                },
            ),
            _FakeResponse(
                200,
                {
                    "Set-Cookie": f"sid={late_token}; Path=/",
                    "Content-Type": "text/html; charset=utf-8",
                },
            ),
        )
        blob = recorder.to_json_bytes().decode("utf-8")
        assert late_token not in blob
        assert "REDACTED_CREDENTIAL" in blob
        # Non-credential header values survive (route discovery needs them).
        assert "application/json" in blob
        assert "text/html" in blob

    def test_proxy_authorization_and_cookie_are_redacted(self) -> None:
        from quarry_activities.playwright_driver import HarRecorder

        recorder = HarRecorder()
        recorder.record(
            _FakeRequest(
                "GET",
                "http://localhost/x",
                {"Cookie": "session=opaque-xyz-9", "Proxy-Authorization": "Basic abc12345"},
            ),
            None,
        )
        blob = recorder.to_json_bytes().decode("utf-8")
        assert "opaque-xyz-9" not in blob
        assert "abc12345" not in blob


class TestCustomCredentialHeaderRedaction:
    """Opaque credentials riding custom auth header
    names must be redacted at the capture boundary, not only cookie/authorization."""

    @pytest.mark.parametrize(
        "header_name",
        [
            "X-API-Key",
            "API-Key",
            "X-Auth-Token",
            "X-Session-Token",
            "X-Access-Token",
            "X-CSRF-Token",
            "X-XSRF-Token",
        ],
    )
    def test_custom_credential_header_value_is_redacted_at_record_time(
        self, header_name: str
    ) -> None:
        from quarry_activities.playwright_driver import HarRecorder

        token = "SYNTH-OPAQUE-TOKEN-4a5b6c7d8e"
        recorder = HarRecorder()
        recorder.record(_FakeRequest("GET", "http://localhost/api", {header_name: token}), None)
        blob = recorder.to_json_bytes().decode("utf-8")
        assert token not in blob, f"{header_name} value leaked into the stored HAR"
        # The *name* survives (route discovery needs it); only the value goes.
        assert header_name in blob
        assert "REDACTED_CREDENTIAL" in blob


class TestHarQueryAndResponseHeaderRedaction:
    """Query-string values and unread response headers must not reach the HAR."""

    def test_query_values_are_redacted_and_names_survive(self) -> None:
        from quarry_activities.playwright_driver import HarRecorder

        secret = "QUERY-ONLY-OTP-f2708192a3"
        recorder = HarRecorder()
        recorder.record(
            _FakeRequest("GET", f"http://localhost/dashboard?token={secret}&page=2", {}), None
        )
        blob = recorder.to_json_bytes().decode("utf-8")
        assert secret not in blob, "query-string value leaked into the stored HAR"
        assert "localhost/dashboard" in blob
        assert "token" in blob
        assert "page" in blob

    def test_url_without_a_query_is_unchanged(self) -> None:
        from quarry_activities.playwright_driver import HarRecorder

        recorder = HarRecorder()
        recorder.record(_FakeRequest("GET", "http://localhost/dashboard", {}), None)
        blob = recorder.to_json_bytes().decode("utf-8")
        assert "http://localhost/dashboard" in blob

    def test_response_headers_beyond_content_type_are_not_recorded(self) -> None:
        from quarry_activities.playwright_driver import HarRecorder

        secret = "RESP-HDR-SECRET-038192a4b5"
        recorder = HarRecorder()
        recorder.record(
            _FakeRequest("GET", "http://localhost/x", {}),
            _FakeResponse(200, {"X-Session-Id": secret, "Content-Type": "text/html"}),
        )
        blob = recorder.to_json_bytes().decode("utf-8")
        assert secret not in blob, "an unread response header leaked into the stored HAR"
        assert "X-Session-Id" not in blob
        assert "text/html" in blob


# ---------------------------------------------------------------------------
# Browser-dependent: real Chromium driver (spec Requirement 2 + 5)
# ---------------------------------------------------------------------------


def _new_session(host: str, port: int, **kwargs: Any) -> Any:
    from quarry_activities.playwright_driver import (
        BrowserLaunchError,
        PlaywrightBrowserSession,
    )

    pytest.importorskip("playwright.sync_api")
    try:
        return PlaywrightBrowserSession(
            allowed_hosts=(host,), target_host=host, target_port=port, **kwargs
        )
    except BrowserLaunchError as exc:  # pragma: no cover - env-dependent
        pytest.skip(f"Chromium not available: {exc}")


class TestPlaywrightBrowserSession:
    def test_satisfies_browser_session_protocol(self, login_server: tuple[str, int]) -> None:
        from quarry_activities.browser_login import BrowserSession

        session = _new_session(*login_server)
        try:
            assert isinstance(session, BrowserSession)
        finally:
            session.close()

    def test_navigate_fill_click_drive_real_browser(self, login_server: tuple[str, int]) -> None:
        host, port = login_server
        session = _new_session(host, port)
        try:
            session.navigate(f"http://{host}:{port}/login")
            session.fill("#user", "alice")
            session.fill("#pass", "hunter2")
            session.click("#submit")
            session.wait_for("#welcome")
            assert session.current_url().endswith("/dashboard")
            assert session.has_text("Welcome")
            assert session.has_selector("#welcome")
        finally:
            session.close()

    def test_storage_state_returns_cookies(self, login_server: tuple[str, int]) -> None:
        host, port = login_server
        session = _new_session(host, port)
        try:
            session.navigate(f"http://{host}:{port}/login")
            session.fill("#user", "alice")
            session.fill("#pass", "hunter2")
            session.click("#submit")
            session.wait_for("#welcome")
            state = session.storage_state()
            assert "cookies" in state
            assert "origins" in state
            names = {c["name"] for c in state["cookies"]}
            assert "session" in names
        finally:
            session.close()

    def test_screenshot_returns_png_bytes(self, login_server: tuple[str, int]) -> None:
        host, port = login_server
        session = _new_session(host, port)
        try:
            session.navigate(f"http://{host}:{port}/login")
            shot = session.screenshot()
            assert isinstance(shot, bytes)
            assert shot.startswith(b"\x89PNG")
        finally:
            session.close()

    def test_action_timeout_raises_named_error(self, login_server: tuple[str, int]) -> None:
        from quarry_activities.playwright_driver import BrowserActionTimeoutError

        host, port = login_server
        session = _new_session(host, port)
        try:
            # Navigate under the default budget: a 250 ms session-wide timeout races
            # the page load on a loaded runner and fires in navigate() instead of in
            # the wait_for() under test.
            session.navigate(f"http://{host}:{port}/login")
            session._timeout_ms = 250
            # A selector that never appears forces the per-action timeout to fire.
            with pytest.raises(BrowserActionTimeoutError):
                session.wait_for("#never-appears")
        finally:
            session.close()

    def test_navigate_disallowed_host_raises(self, login_server: tuple[str, int]) -> None:
        session = _new_session(*login_server)
        try:
            with pytest.raises(ToolSecurityError):
                session.navigate("http://evil.example.com/")
        finally:
            session.close()

    def test_post_navigation_assertion_rejects_disallowed_final_url(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, _context = _fake_session(monkeypatch)

        class _RedirectedPage:
            url = "http://localhost/start"

            def goto(self, url: str, *, timeout: int) -> None:  # noqa: ARG002
                self.url = "http://evil.example.com/landing"

        monkeypatch.setattr(session, "_page", _RedirectedPage())

        with pytest.raises(ToolSecurityError):
            session.navigate("http://localhost/start")

    def test_close_terminates_browser(self, login_server: tuple[str, int]) -> None:
        session = _new_session(*login_server)
        browser = session._browser
        assert browser.is_connected() is True
        session.close()
        assert browser.is_connected() is False
        session.close()  # idempotent — safe from a sandbox-deadline finally block


# ---------------------------------------------------------------------------
# Browser-independent: guard wiring against a fake Playwright sync API
# (no browser needed). Covers the WebSocket guard, the blocked service-worker
# surface, and the network-layer redirect guard.
# ---------------------------------------------------------------------------


class _GuardFrame:
    """The frame a routed request belongs to; ``page`` is the owning page."""

    def __init__(self, page: Any) -> None:
        self.page = page


class _GuardRequest:
    def __init__(
        self, url: str, method: str = "GET", navigation: bool = False, page: Any = None
    ) -> None:
        self.url = url
        self.method = method
        self._navigation = navigation
        self.frame = _GuardFrame(page) if page is not None else None
        self.headers: dict[str, str] = {"user-agent": "test"}

    def is_navigation_request(self) -> bool:
        return self._navigation


class _GuardRoute:
    """A route handle recording how the guard disposed of it."""

    def __init__(self, request: _GuardRequest, response: Any = None) -> None:
        self.request = request
        self._response = response
        self.aborted = False
        self.continued = False
        self.fulfilled = False

    def abort(self) -> None:
        self.aborted = True

    def continue_(self, **_: Any) -> None:
        self.continued = True

    def fetch(self, **_: Any) -> Any:
        return self._response

    def fulfill(self, **_: Any) -> None:
        self.fulfilled = True


class _FakeWebSocket:
    def __init__(self, url: str) -> None:
        self.url = url
        self.connected = False
        self.closed = False

    def connect_to_server(self) -> _FakeWebSocket:
        self.connected = True
        return self

    def close(self, **_: Any) -> None:
        self.closed = True


class _FakeCDPSession:
    def __init__(self) -> None:
        self.sent: list[tuple[str, Any]] = []
        self.handlers: dict[str, Any] = {}
        self.detached = False

    def send(self, method: str, params: Any = None) -> None:
        self.sent.append((method, params))

    def on(self, event: str, handler: Any) -> None:
        self.handlers[event] = handler

    def detach(self) -> None:
        self.detached = True


class _FakeContext:
    def __init__(self) -> None:
        self.route_handlers: list[tuple[str, Any]] = []
        self.ws_handlers: list[tuple[str, Any]] = []
        self.new_context_kwargs: dict[str, Any] = {}
        self.cdp_sessions: list[_FakeCDPSession] = []
        self.page_handlers: list[tuple[str, Any]] = []
        self.closed = False

    def route(self, pattern: str, handler: Any) -> None:
        self.route_handlers.append((pattern, handler))

    def route_web_socket(self, pattern: str, handler: Any) -> None:
        self.ws_handlers.append((pattern, handler))

    def on(self, event: str, handler: Any) -> None:
        self.page_handlers.append((event, handler))

    def new_page(self) -> Any:
        return object()

    def new_cdp_session(self, page: Any) -> _FakeCDPSession:  # noqa: ARG002
        session = _FakeCDPSession()
        self.cdp_sessions.append(session)
        return session

    @property
    def cdp(self) -> _FakeCDPSession:
        """The session guarding the page the browser session opened first."""
        return self.cdp_sessions[0]

    def cookies(self) -> list[Any]:
        return []

    def storage_state(self) -> dict[str, Any]:
        return {"cookies": [], "origins": []}

    def close(self) -> None:
        self.closed = True


class _FakeBrowserObj:
    def __init__(self) -> None:
        self.context = _FakeContext()

    def new_context(self, **kwargs: Any) -> _FakeContext:
        self.context.new_context_kwargs = kwargs
        return self.context

    def close(self) -> None:
        return


class _FakeChromium:
    def __init__(self) -> None:
        self.browser = _FakeBrowserObj()
        self.launch_kwargs: dict[str, Any] = {}

    def launch(self, **kwargs: Any) -> _FakeBrowserObj:
        self.launch_kwargs = kwargs
        return self.browser


class _FakePlaywright:
    def __init__(self) -> None:
        self.chromium = _FakeChromium()

    def stop(self) -> None:
        return


class _FakeSyncApi:
    class TimeoutError(Exception):
        pass

    def __init__(self) -> None:
        self.playwright = _FakePlaywright()

    def sync_playwright(self) -> Any:
        class _Starter:
            def __init__(self, pw: _FakePlaywright) -> None:
                self._pw = pw

            def start(self) -> _FakePlaywright:
                return self._pw

        return _Starter(self.playwright)


def _fake_session(
    monkeypatch: pytest.MonkeyPatch,
    *,
    allowed_hosts: tuple[str, ...] = ("localhost",),
    **kwargs: Any,
) -> tuple[Any, _FakeContext]:
    """Build a PlaywrightBrowserSession backed by the fake sync API."""
    from quarry_activities import playwright_driver as pd

    api = _FakeSyncApi()
    monkeypatch.setattr(pd, "_load_sync_api", lambda: api)
    session = pd.PlaywrightBrowserSession(allowed_hosts=allowed_hosts, **kwargs)
    return session, api.playwright.chromium.browser.context


class TestGuardWiring:
    def test_context_blocks_service_workers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _session, context = _fake_session(monkeypatch)
        assert context.new_context_kwargs.get("service_workers") == "block"

    def test_launch_disables_non_proxied_webrtc(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from quarry_activities import playwright_driver as pd

        api = _FakeSyncApi()
        monkeypatch.setattr(pd, "_load_sync_api", lambda: api)
        pd.PlaywrightBrowserSession(allowed_hosts=("localhost",))
        args = api.playwright.chromium.launch_kwargs.get("args", [])
        assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args

    def test_websocket_route_is_registered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _session, context = _fake_session(monkeypatch)
        assert [pattern for pattern, _ in context.ws_handlers] == ["**/*"]

    def test_disallowed_websocket_is_not_bridged(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch)
        handler = context.ws_handlers[0][1]
        ws = _FakeWebSocket("ws://evil.example.com/socket")
        handler(ws)
        assert ws.connected is False, "a disallowed WebSocket must never reach the network"
        assert "ws://evil.example.com/socket" in session.blocked_requests

    def test_allowed_websocket_is_bridged(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch)
        handler = context.ws_handlers[0][1]
        ws = _FakeWebSocket("ws://localhost:8000/socket")
        handler(ws)
        assert ws.connected is True
        assert session.blocked_requests == []

    def test_route_guard_aborts_and_counts_a_disallowed_host(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, context = _fake_session(monkeypatch)
        guard = context.route_handlers[0][1]
        route = _GuardRoute(_GuardRequest("http://evil.example.com/beacon"))
        guard(route)
        assert route.aborted is True
        assert "http://evil.example.com/beacon" in session.blocked_requests

    def test_empty_allowlist_aborts_a_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch, allowed_hosts=())
        guard = context.route_handlers[0][1]
        route = _GuardRoute(_GuardRequest("http://localhost/page", page=object()))

        guard(route)

        assert route.aborted is True
        assert route.continued is False
        assert session.blocked_requests == ["http://localhost/page"]

    def test_route_guard_continues_an_allowed_host(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch)
        guard = context.route_handlers[0][1]
        route = _GuardRoute(_GuardRequest("http://localhost/x", page=object()))
        guard(route)
        assert route.continued is True
        assert route.aborted is False
        assert session.blocked_requests == []

    def test_network_guard_enables_fetch_interception(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _session, context = _fake_session(monkeypatch)
        methods = [method for method, _ in context.cdp.sent]
        assert "Fetch.enable" in methods
        assert "Fetch.requestPaused" in context.cdp.handlers

    def test_network_guard_fails_a_disallowed_hop(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch)
        handler = context.cdp.handlers["Fetch.requestPaused"]
        handler({"requestId": "1", "request": {"url": "http://127.0.0.2/steal"}})
        assert ("Fetch.failRequest", {"requestId": "1", "errorReason": "BlockedByClient"}) in (
            context.cdp.sent
        )
        assert "http://127.0.0.2/steal" in session.blocked_requests

    def test_network_guard_continues_an_allowed_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, context = _fake_session(monkeypatch)
        handler = context.cdp.handlers["Fetch.requestPaused"]
        handler({"requestId": "2", "request": {"url": "http://localhost/x"}})
        assert ("Fetch.continueRequest", {"requestId": "2"}) in context.cdp.sent
        assert session.blocked_requests == []

    def test_blocked_requests_counts_a_url_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The route guard and the network guard both see a refused request."""
        session, context = _fake_session(monkeypatch)
        route = _GuardRoute(_GuardRequest("http://evil.example.com/beacon"))
        context.route_handlers[0][1](route)
        context.cdp.handlers["Fetch.requestPaused"](
            {"requestId": "1", "request": {"url": "http://evil.example.com/beacon"}}
        )
        assert session.blocked_requests == ["http://evil.example.com/beacon"]

    def test_network_guard_covers_every_page_the_context_opens(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A popup is a new target, so it gets its own Fetch session."""
        _session, context = _fake_session(monkeypatch)
        assert [event for event, _ in context.page_handlers] == ["page"]
        assert len(context.cdp_sessions) == 1  # the first page is guarded at start
        context.page_handlers[0][1](object())
        assert len(context.cdp_sessions) == 2
        popup_session = context.cdp_sessions[1]
        assert ("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}) in (
            popup_session.sent
        )
        assert "Fetch.requestPaused" in popup_session.handlers

    def test_a_popup_hop_is_failed_on_the_popups_own_session(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The hop is refused on the session that observed it, and counted once."""
        session, context = _fake_session(monkeypatch)
        context.page_handlers[0][1](object())
        popup_session = context.cdp_sessions[1]
        popup_session.handlers["Fetch.requestPaused"](
            {"requestId": "9", "request": {"url": "http://127.0.0.2/steal"}}
        )
        assert (
            "Fetch.failRequest",
            {"requestId": "9", "errorReason": "BlockedByClient"},
        ) in popup_session.sent
        assert session.blocked_requests == ["http://127.0.0.2/steal"]

    def test_route_guard_installs_the_network_guard_before_continuing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page routed before its ``page`` event cannot continue unguarded."""
        _session, context = _fake_session(monkeypatch)
        popup = object()
        route = _GuardRoute(_GuardRequest("http://localhost/redir", page=popup))
        context.route_handlers[0][1](route)
        assert route.continued is True
        assert len(context.cdp_sessions) == 2

    def test_route_guard_refuses_a_request_it_cannot_guard(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page that cannot be guarded is refused rather than let through."""
        session, context = _fake_session(monkeypatch)

        def _closed_page(page: Any) -> Any:  # noqa: ARG001 - fake raising attach
            raise RuntimeError("page closed")

        monkeypatch.setattr(context, "new_cdp_session", _closed_page)
        route = _GuardRoute(_GuardRequest("http://localhost/redir", page=object()))
        context.route_handlers[0][1](route)
        assert route.aborted is True
        assert route.continued is False
        assert session.blocked_requests == ["http://localhost/redir"]

    def test_close_detaches_every_page_guard(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch)
        context.page_handlers[0][1](object())
        session.close()
        assert len(context.cdp_sessions) == 2
        assert all(cdp.detached for cdp in context.cdp_sessions)


class TestNavigationBeforeTarget:
    """A popup's first navigation is routed before its page target exists."""

    def _guard(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        url: str = "http://localhost/redir",
        navigation: bool = True,
        response: Any = None,
    ) -> tuple[Any, _GuardRoute]:
        session, context = _fake_session(monkeypatch)
        route = _GuardRoute(_GuardRequest(url, navigation=navigation), response=response)
        context.route_handlers[0][1](route)
        return session, route

    def test_a_hop_to_a_disallowed_host_is_refused_and_counted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, route = self._guard(
            monkeypatch, response=_FakeResponse(302, {"Location": "http://127.0.0.2/steal"})
        )
        assert route.aborted is True
        assert route.fulfilled is False
        assert session.blocked_requests == ["http://127.0.0.2/steal"]

    def test_a_hop_to_an_allowed_host_is_refused_before_the_unguarded_target(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An allowed hop would leave the hop after it unchecked: fail closed."""
        session, route = self._guard(
            monkeypatch, response=_FakeResponse(302, {"Location": "/next"})
        )
        assert route.aborted is True
        assert session.blocked_requests == ["http://localhost/redir"]

    def test_a_final_response_is_fulfilled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, route = self._guard(
            monkeypatch, url="http://localhost/popup", response=_FakeResponse(200, {})
        )
        assert route.fulfilled is True
        assert route.aborted is False
        assert session.blocked_requests == []

    def test_har_recording_covers_a_popup_first_navigation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, route = self._guard(
            monkeypatch, url="http://localhost/popup", response=_FakeResponse(200, {})
        )
        assert route.fulfilled is True
        assert session.stop_har() == b""

        session.start_har()
        route = _GuardRoute(
            _GuardRequest("http://localhost/popup2", navigation=True),
            response=_FakeResponse(200, {}),
        )
        session._context.route_handlers[0][1](route)
        assert route.fulfilled is True
        assert json.loads(session.stop_har())["log"]["entries"]

    def test_a_navigation_that_cannot_be_fetched_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, context = _fake_session(monkeypatch)
        route = _GuardRoute(_GuardRequest("http://localhost/redir", navigation=True))

        def _unfetchable(**_: Any) -> Any:
            raise RuntimeError("network error")

        monkeypatch.setattr(route, "fetch", _unfetchable)
        context.route_handlers[0][1](route)
        assert route.aborted is True
        assert session.blocked_requests == ["http://localhost/redir"]

    def test_a_page_less_request_that_is_not_a_navigation_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        session, route = self._guard(
            monkeypatch,
            url="http://localhost/api",
            navigation=False,
            response=_FakeResponse(200, {}),
        )
        assert route.aborted is True
        assert session.blocked_requests == ["http://localhost/api"]


def _route_exclusion(value: str = "/admin/*", *, block_dynamic: bool = True) -> ScopeExclusion:
    return ScopeExclusion(
        kind="route", value=value, reason="out of scope", block_dynamic=block_dynamic
    )


class TestScopeExclusionRouteGuard:
    """F5: a scope exclusion must hold for every request, not only open_url."""

    def test_route_guard_aborts_an_excluded_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch, scope_exclusions=(_route_exclusion(),))
        guard = context.route_handlers[0][1]
        route = _GuardRoute(_GuardRequest("http://localhost/admin/panel"))
        guard(route)
        assert route.aborted is True
        assert "http://localhost/admin/panel" in session.blocked_requests

    def test_route_guard_allows_a_non_excluded_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch, scope_exclusions=(_route_exclusion(),))
        guard = context.route_handlers[0][1]
        route = _GuardRoute(_GuardRequest("http://localhost/public", page=object()))
        guard(route)
        assert route.continued is True
        assert session.blocked_requests == []

    def test_network_guard_fails_an_excluded_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(monkeypatch, scope_exclusions=(_route_exclusion(),))
        handler = context.cdp.handlers["Fetch.requestPaused"]
        handler({"requestId": "1", "request": {"url": "http://localhost/admin/panel"}})
        assert ("Fetch.failRequest", {"requestId": "1", "errorReason": "BlockedByClient"}) in (
            context.cdp.sent
        )
        assert "http://localhost/admin/panel" in session.blocked_requests

    def test_path_glob_exclusion_is_matched(self, monkeypatch: pytest.MonkeyPatch) -> None:
        exclusion = ScopeExclusion(
            kind="path_glob", value="/admin/*", reason="source tree", block_dynamic=True
        )
        session, context = _fake_session(monkeypatch, scope_exclusions=(exclusion,))
        route = _GuardRoute(_GuardRequest("http://localhost/admin/panel"))
        context.route_handlers[0][1](route)
        assert route.aborted is True
        assert "http://localhost/admin/panel" in session.blocked_requests

    def test_non_dynamic_exclusion_is_ignored(self, monkeypatch: pytest.MonkeyPatch) -> None:
        session, context = _fake_session(
            monkeypatch, scope_exclusions=(_route_exclusion(block_dynamic=False),)
        )
        route = _GuardRoute(_GuardRequest("http://localhost/admin/panel", page=object()))
        context.route_handlers[0][1](route)
        assert route.continued is True
        assert session.blocked_requests == []
