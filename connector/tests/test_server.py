"""The connector on its own, in front of a small scripted gateway."""

import asyncio
import datetime
import gzip
import json
import logging
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from connector.server import Connector, FixedKey, KeySource, KeyUnavailable, is_allowed

KEY = "sk-bf-test"
MESSAGES = "/anthropic/v1/messages"


class Gateway:
    """Records each request, then answers it with ``answer(handler)``."""

    def __init__(self, answer=None, port=0):
        self.requests = []
        self.answer = answer or (lambda handler: reply(handler, 200, b"{}"))
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.gateway = self
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc_info):
        self.server.shutdown()
        self.server.server_close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def handle_request(self):
        self.body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.gateway.requests.append(self)
        self.server.gateway.answer(self)

    do_GET = do_POST = do_DELETE = handle_request


def reply(handler, status, body, **headers):
    handler.send_response(status)
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


@contextmanager
def connected(gateway_url, keys=None, **options):
    """A client that carries the token, for a connector in front of ``gateway_url``."""
    with (
        Connector(gateway_url, keys or FixedKey(KEY), **options) as connector,
        httpx.Client(
            base_url=connector.url,
            headers={"Authorization": f"Bearer {connector.token}"},
            timeout=30,
            trust_env=False,
        ) as client,
    ):
        yield client


def unused_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_request_reaches_the_gateway_with_the_key():
    target = "/anthropic/v1/models/a%2Fb?beta=true&q=a%20b"
    body = '{"text": "Zoë"}'.encode()
    with Gateway() as gateway, connected(gateway.url) as client:
        token = client.headers["Authorization"].removeprefix("Bearer ")
        # Anthropic's own header for a key: some clients send it as well.
        headers = {"x-api-key": token, "x-bf-session-id": "s1", "anthropic-version": "2023-06-01"}
        answer = client.post(
            "/", content=body, headers=headers, extensions={"target": target.encode()}
        )

    assert answer.status_code == 200
    [request] = gateway.requests
    assert request.command == "POST"
    assert request.path == target
    assert request.body == body
    assert request.headers.get_all("Authorization") == [f"Bearer {KEY}"]
    assert request.headers.get_all("Host") == [gateway.url.removeprefix("http://")]
    for name in ("x-bf-session-id", "anthropic-version", "user-agent", "accept-encoding"):
        assert request.headers[name] == (headers | dict(client.headers))[name]
    assert token not in str(request.headers)


def test_only_known_headers_reach_the_gateway():
    known = {
        "Accept": "application/json, text/event-stream",
        "Accept-Encoding": "gzip",
        "Accept-Language": "de",
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "User-Agent": "pi/1.11.0",
        "Anthropic-Version": "2023-06-01",
        "anthropic-beta": "b1",
        "anthropic-dangerous-direct-browser-access": "true",
        "Mcp-Session-Id": "m1",
        "mcp-protocol-version": "2025-11-25",
        "mcp-method": "tools/call",
        "mcp-name": "echo",
        "mcp-param-region": "eu",
        "Last-Event-ID": "7",
        "X-BF-Session-Id": "s1",
    }
    others = {
        # The gateway takes a key from each of these.
        "x-bf-vk": "sk-bf-other",
        "x-api-key": "sk-bf-other",
        "x-goog-api-key": "sk-bf-other",
        "api-key": "sk-bf-other",
        "xi-api-key": "sk-bf-other",
        "Ocp-Apim-Subscription-Key": "sk-bf-other",
        "X-Bifrost-Temp-Token": "other",
        "Cookie": "token=other",
        "Proxy-Authorization": "Bearer other",
        # These steer it.
        "x-bf-api-key": "other",
        "x-bf-api-key-id": "other",
        "x-bf-direct-key": "true",
        "x-bf-eh-authorization": "other",
        "x-bf-mcp-include-clients": "other",
        "x-bf-mcp-session-id": "other",
        "x-bf-disable-content-logging": "true",
        "x-bf-session-id-2": "other",
        "baggage": "session-id=other",
        "X-Forwarded-For": "10.0.0.1",
        # These are about the client's connection to the connector.
        "Connection": "keep-alive, X-Hop",
        "X-Hop": "1",
        "TE": "trailers",
        "x-not-invented-yet": "other",
    }
    with Gateway() as gateway, connected(gateway.url) as client:
        client.post("/mcp", content=b"{}", headers=known | others)

    [request] = gateway.requests
    received = {name.lower(): value for name, value in request.headers.items()}
    # The connector's own.
    assert received.pop("authorization") == f"Bearer {KEY}"
    assert received.pop("host") == gateway.url.removeprefix("http://")
    assert received.pop("content-length") == "2"
    assert received == {name.lower(): value for name, value in known.items()}


def test_answers_headers_about_one_connection_stay_there():
    def answer(handler):
        reply(handler, 200, b"{}", Connection="close, X-Hop", X_Hop="1", X_End="2")

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        answer = client.post(MESSAGES)

    assert "X-Hop" not in answer.headers
    assert answer.headers["X-End"] == "2"


def test_only_model_requests_turn_off_the_gateways_own_tools():
    with Gateway() as gateway, connected(gateway.url) as client:
        client.post(MESSAGES)
        client.post("/mcp")
        client.get("/health")

    sent = [request.headers["x-bf-mcp-include-clients"] for request in gateway.requests]
    assert sent == ["none", None, None]


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer wrong"},
        {"Authorization": "Bearer"},
        {"Authorization": b"Bearer \xe9"},
        {"Authorization": f"Bearer {KEY}"},
    ],
)
def test_no_request_without_the_token(headers):
    with Gateway() as gateway, Connector(gateway.url, FixedKey(KEY)) as connector:
        for path in (MESSAGES, "/mcp", "/health", "/api/users"):
            answer = httpx.get(connector.url + path, headers=headers, trust_env=False)
            assert answer.status_code == 401
    assert gateway.requests == []


@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/api/users",
        "/anthropic",
        "/anthropicx/v1",
        "/mcp/",
        "/mcp/../api/users",
        "/health/x",
        "/anthropic/../api/users",
        "/anthropic/v1/../../api/users",
        "/anthropic/..",
        "/anthropic/%2e%2e/api/users",
        "/anthropic/%2E./api/users",
        "/anthropic/..%2fapi/users",
        "/anthropic/%252e%252e%252fapi/users",
        "/anthropic/..%5capi/users",
        "/anthropic/%" + "25" * 20 + "2e",
        "/anthropic/..\\api/users",
        "/anthropic/..;/api/users",
        "/%61nthropic/../api/users",
        "//api/users",
        "http://127.0.0.1/api/users",
    ],
)
def test_other_paths_are_not_found(target):
    with Gateway() as gateway, connected(gateway.url) as client:
        answer = client.get("/", extensions={"target": target.encode()})
        assert answer.status_code == 404
    assert gateway.requests == []


def test_path_encoded_many_times_is_refused_quickly():
    started = time.monotonic()
    assert not is_allowed(b"/anthropic/%" + b"25" * 30_000)
    assert time.monotonic() - started < 0.5


def test_streamed_answer_arrives_piece_by_piece():
    first_arrived = threading.Event()

    def answer(handler):
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        handler.wfile.write(b"3\r\none\r\n")
        # The second piece is only sent once the client has the first.
        assert first_arrived.wait(20)
        handler.wfile.write(b"3\r\ntwo\r\n0\r\n\r\n")

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        with client.stream("POST", MESSAGES) as streamed:
            pieces = streamed.iter_raw()
            assert next(pieces) == b"one"
            first_arrived.set()
            assert b"".join(pieces) == b"two"
        assert streamed.headers["Content-Type"] == "text/event-stream"


@pytest.mark.parametrize("started", [True, False], ids=["during the answer", "before it"])
def test_closing_the_client_ends_the_upstream_request(started):
    ended = threading.Event()

    def answer(handler):
        if started:
            handler.send_response(200)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            handler.wfile.write(b"3\r\none\r\n")
        handler.connection.settimeout(20)
        try:
            closed = handler.connection.recv(1) == b""
        except ConnectionError:  # Windows may report it this way.
            closed = True
        if closed:
            ended.set()
        handler.close_connection = True

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        if started:
            with client.stream("POST", MESSAGES) as streamed:
                assert next(streamed.iter_raw()) == b"one"
        else:
            with pytest.raises(httpx.ReadTimeout):
                client.post(MESSAGES, timeout=1)
        assert ended.wait(10)


def test_answer_cut_off_by_the_gateway_is_not_passed_off_as_complete():
    def answer(handler):
        handler.send_response(200)
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        handler.wfile.write(b"3\r\none\r\n")
        handler.close_connection = True

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            client.post(MESSAGES)
    assert len(gateway.requests) == 1


@pytest.mark.parametrize("status", [307, 400, 401, 429, 500, 502, 503, 504])
def test_gateways_own_answer_passes_unchanged(status):
    body = b'{"type":"error","error":{"type":"guardrail_intervention","message":"blocked"}}'
    headers = {"Content_Type": "application/json", "Retry_After": "7", "Location": "/elsewhere"}
    with (
        Gateway(lambda handler: reply(handler, status, body, **headers)) as gateway,
        connected(gateway.url) as client,
    ):
        answer = client.post(MESSAGES)

    assert (answer.status_code, answer.content) == (status, body)
    for name, value in headers.items():
        assert answer.headers.get_list(name.replace("_", "-")) == [value]
    assert len(gateway.requests) == 1


def test_short_outage_goes_unnoticed():
    port = unused_port()
    with connected(f"http://127.0.0.1:{port}") as client:
        gateway = None

        def start():
            nonlocal gateway
            gateway = Gateway(port=port).__enter__()

        timer = threading.Timer(2, start)
        timer.start()
        try:
            answer = client.post(MESSAGES, content=b"hello")
        finally:
            timer.join()
            gateway.__exit__()

    assert answer.status_code == 200
    assert [request.body for request in gateway.requests] == [b"hello"]


def test_offline_gateway_gives_a_clear_error():
    address = f"127.0.0.1:{unused_port()}"
    started = time.monotonic()
    with connected(f"http://{address}", connect_wait=1) as client:
        answer = client.post(MESSAGES)

    assert 0.5 < time.monotonic() - started < 10
    assert answer.status_code == 400  # Pi repeats 5xx answers for 3 minutes.
    body = answer.json()
    assert body["type"] == "error"
    assert isinstance(body["error"]["type"], str)
    assert body["error"]["message"] == (
        f"Can't reach the gateway at {address}. "
        "Check your connection, or ask your administrator whether it is running."
    )


def test_untrusted_certificate_has_its_own_error_at_once(tmp_path):
    with Gateway() as gateway:
        gateway.server.socket = self_signed(tmp_path).wrap_socket(
            gateway.server.socket, server_side=True
        )
        address = gateway.url.removeprefix("http://")
        with connected(f"https://{address}", connect_wait=20) as client:
            started = time.monotonic()
            answer = client.post(MESSAGES)
            assert time.monotonic() - started < 5

    assert answer.status_code == 400
    assert answer.json()["error"]["message"] == (
        f"The gateway at {address} has a certificate that this computer doesn't trust. "
        "Ask your administrator."
    )
    assert gateway.requests == []


def self_signed(folder):
    """A server's TLS settings, with a certificate for 127.0.0.1 that nobody vouches for."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    file = folder / "gateway.pem"
    file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(file)
    return context


def test_requests_in_a_row_wait_for_the_same_outage_once():
    # One prompt asks for the tools twice and for the model once.
    started = time.monotonic()
    with connected(f"http://127.0.0.1:{unused_port()}", connect_wait=4) as client:
        for _ in range(3):
            assert client.post(MESSAGES).status_code == 400
    assert 3 < time.monotonic() - started < 11


def test_slow_answer_is_not_offline():
    def answer(handler):
        time.sleep(1.5)
        reply(handler, 200, b"late")

    with (
        Gateway(answer) as gateway,
        connected(gateway.url, connect_wait=0.5) as client,
    ):
        assert client.post(MESSAGES).content == b"late"
    assert len(gateway.requests) == 1


def test_request_the_gateway_may_have_is_not_sent_again():
    def answer(handler):
        handler.close_connection = True  # Without a word.

    with Gateway(answer) as gateway, connected(gateway.url) as client:
        answer = client.post(MESSAGES)

    assert answer.status_code == 502
    assert answer.json()["type"] == "error"
    assert len(gateway.requests) == 1


class RenewingKeys(KeySource):
    def __init__(self):
        self.rejected = []

    async def current(self):
        return "sk-bf-old"

    async def renewed(self, rejected):
        self.rejected.append(rejected)
        return "sk-bf-new"


@pytest.mark.parametrize("accepted", ["sk-bf-new", "none of them"])
def test_refused_key_is_renewed_and_the_request_repeated_once(accepted):
    def answer(handler):
        fits = handler.headers["Authorization"] == f"Bearer {accepted}"
        reply(handler, 200 if fits else 401, b"{}")

    keys = RenewingKeys()
    with Gateway(answer) as gateway, connected(gateway.url, keys) as client:
        answer = client.post(MESSAGES, content=b"hello")

    assert answer.status_code == (200 if accepted == "sk-bf-new" else 401)
    assert keys.rejected == ["sk-bf-old"]
    sent = [(request.headers["Authorization"], request.body) for request in gateway.requests]
    assert sent == [("Bearer sk-bf-old", b"hello"), ("Bearer sk-bf-new", b"hello")]


def test_no_key_at_all_says_why():
    class NoKey(RenewingKeys):
        async def current(self):
            raise KeyUnavailable("Sign in again.")

    with Gateway() as gateway, connected(gateway.url, NoKey()) as client:
        answer = client.post(MESSAGES)

    assert answer.status_code == 400
    error = {"type": "invalid_request_error", "message": "Sign in again."}
    assert answer.json() == {"type": "error", "error": error}
    assert gateway.requests == []


def test_failed_renewal_says_why():
    class Refused(RenewingKeys):
        async def renewed(self, rejected):
            raise KeyUnavailable("Sign in again.")

    with (
        Gateway(lambda handler: reply(handler, 401, b"{}")) as gateway,
        connected(gateway.url, Refused()) as client,
    ):
        answer = client.post(MESSAGES)

    assert (answer.status_code, answer.json()["error"]["message"]) == (400, "Sign in again.")
    assert len(gateway.requests) == 1


def test_model_providers_refusal_does_not_renew_the_key():
    # The gateway names the provider only once it has accepted the key.
    headers = {"x_bifrost_routing_info_provider": "anthropic"}
    keys = RenewingKeys()
    with (
        Gateway(lambda handler: reply(handler, 401, b"{}", **headers)) as gateway,
        connected(gateway.url, keys) as client,
    ):
        assert client.post(MESSAGES).status_code == 401

    assert keys.rejected == []
    assert len(gateway.requests) == 1


EXPIRED = (
    b'{"type":"error","error":'
    b'{"type":"permission_error","message":"virtual key has expired"}}'
)


@pytest.mark.parametrize(
    ("body", "provider", "renews"),
    [
        (EXPIRED, None, True),
        (EXPIRED, "anthropic", False),
        (EXPIRED.replace(b"has expired", b"is inactive"), None, False),
        (EXPIRED.replace(b"virtual key", b"access profile"), None, False),
        (b"\x1f\x8bnot JSON", None, False),
        (b'["virtual key has expired"]', None, False),
    ],
)
def test_only_a_403_for_an_expired_key_renews_it(body, provider, renews):
    headers = {"Content_Type": "application/json", "X_Twice": "1"}
    if provider:
        headers["x_bifrost_routing_info_provider"] = provider
    keys = RenewingKeys()
    with (
        Gateway(lambda handler: reply(handler, 403, body, **headers)) as gateway,
        connected(gateway.url, keys) as client,
    ):
        answer = client.post(MESSAGES)

    assert (answer.status_code, answer.content) == (403, body)
    assert answer.headers["x-twice"] == "1"
    assert keys.rejected == (["sk-bf-old"] if renews else [])
    assert len(gateway.requests) == (2 if renews else 1)


def test_compressed_403_for_an_expired_key_renews_it():
    body = gzip.compress(EXPIRED)
    keys = RenewingKeys()
    with (
        Gateway(lambda handler: reply(handler, 403, body, Content_Encoding="gzip")) as gateway,
        connected(gateway.url, keys) as client,
        client.stream("POST", MESSAGES) as answer,
    ):
        passed_on = b"".join(answer.iter_raw())

    assert keys.rejected == ["sk-bf-old"]
    assert (answer.status_code, passed_on) == (403, body)
    assert answer.headers["content-encoding"] == "gzip"


@pytest.mark.parametrize("body", [gzip.compress(EXPIRED.replace(b"expired", b"gone")), EXPIRED])
def test_other_403_that_claims_to_be_compressed_passes_unchanged(body):
    keys = RenewingKeys()
    with (
        Gateway(lambda handler: reply(handler, 403, body, Content_Encoding="gzip")) as gateway,
        connected(gateway.url, keys) as client,
        client.stream("POST", MESSAGES) as answer,
    ):
        passed_on = b"".join(answer.iter_raw())

    assert keys.rejected == []
    assert (answer.status_code, passed_on) == (403, body)


@pytest.mark.parametrize("failing", ["current", "renewed"])
# A renewal over HTTP can fail like this too. It doesn't mean that the gateway is offline.
@pytest.mark.parametrize("problem", [ValueError, httpx.ConnectError])
def test_unexpected_problem_with_the_key_names_only_its_type(caplog, failing, problem):
    caplog.set_level(1)

    async def fail(*args):
        raise problem(f"bad answer: {KEY}")

    keys = RenewingKeys()
    setattr(keys, failing, fail)
    with (
        Gateway(lambda handler: reply(handler, 401, b"{}")) as gateway,
        connected(gateway.url, keys) as client,
    ):
        answer = client.post(MESSAGES)

    assert answer.status_code == 401
    assert answer.json() == {
        "type": "error",
        "error": {
            "type": "authentication_error",
            "message": "The connector couldn't get the gateway key.",
        },
    }
    assert KEY not in caplog.text
    [record] = [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert problem.__name__ in record.getMessage()
    assert record.exc_info is None


def test_key_is_never_logged(caplog):
    caplog.set_level(1)

    def answer(handler):
        if handler.path == "/mcp":
            handler.close_connection = True
        else:
            reply(handler, 401, b"{}")

    texts = []
    # The HTTP library quotes a key with a line break in its log, if it gets one.
    for key in (KEY, f"{KEY}\n"):
        with Gateway(answer) as gateway, connected(gateway.url, FixedKey(key)) as client:
            texts += [client.post(MESSAGES).text, client.post("/mcp").text]
    with connected(f"http://127.0.0.1:{unused_port()}", connect_wait=0.5) as client:
        texts.append(client.post(MESSAGES).text)

    assert "send_request_headers" in caplog.text, "the HTTP library's own log isn't there"
    assert KEY not in caplog.text
    assert KEY not in json.dumps(texts)


def test_each_start_has_its_own_token_on_this_computer_only():
    with Gateway() as gateway:
        with Connector(gateway.url, FixedKey(KEY)) as first:
            pass
        with Connector(gateway.url, FixedKey(KEY)) as second:
            assert second.url.startswith("http://127.0.0.1:")
    assert first.token != second.token
    assert len(first.token) >= 43  # 32 bytes in base64.
    with pytest.raises(httpx.ConnectError):
        httpx.get(second.url, trust_env=False)


def test_connector_can_start_again_at_the_same_address():
    token = "t" * 32
    with Gateway() as gateway:
        with Connector(gateway.url, FixedKey(KEY), token=token) as first:
            url = first.url
        port = int(url.rpartition(":")[2])
        for _ in range(2):
            with Connector(gateway.url, FixedKey(KEY), port=port, token=token) as again:
                assert (again.url, again.token) == (url, token)
                headers = {"Authorization": f"Bearer {token}"}
                answer = httpx.post(url + MESSAGES, headers=headers, trust_env=False)
                assert answer.status_code == 200


def test_short_token_is_refused():
    with pytest.raises(ValueError, match="32 characters") as refusal:
        Connector("http://127.0.0.1:1", FixedKey(KEY), token="t" * 31)
    assert "ttt" not in str(refusal.value)


@pytest.mark.parametrize(
    "url",
    ["", "localhost:8080", "ftp://gateway.test", "https://", "http://:80", "http://gateway.test:x"],
)
def test_address_must_be_http_with_a_host(url):
    with pytest.raises(ValueError, match="http"):
        Connector(url, FixedKey(KEY))


def test_proxy_settings_are_ignored(monkeypatch):
    # The key goes to the gateway's address and nowhere else.
    for name in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{unused_port()}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    with Gateway() as gateway, connected(gateway.url) as client:
        assert client.post(MESSAGES).status_code == 200


@pytest.mark.parametrize("state", ["waiting for the key", "before the answer", "during it"])
def test_leaving_ends_requests_promptly_and_quietly(caplog, state):
    under_way = threading.Event()

    class SlowKeys(RenewingKeys):
        async def current(self):
            under_way.set()
            await asyncio.sleep(30)

    def answer(handler):
        if state == "during it":
            handler.send_response(200)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.end_headers()
            handler.wfile.write(b"3\r\none\r\n")
        else:
            under_way.set()
        handler.connection.settimeout(20)
        try:
            handler.connection.recv(1)
        except ConnectionError:
            pass
        handler.close_connection = True

    failures = []

    def ask(connector):
        headers = {"Authorization": f"Bearer {connector.token}"}
        try:
            with httpx.stream(
                "POST", connector.url + MESSAGES, headers=headers, timeout=20, trust_env=False
            ) as streamed:
                for _ in streamed.iter_raw():
                    under_way.set()
        except httpx.TransportError as problem:
            failures.append(problem)

    keys = SlowKeys() if state == "waiting for the key" else FixedKey(KEY)
    with Gateway(answer) as gateway:
        with Connector(gateway.url, keys) as connector:
            client = threading.Thread(target=ask, args=[connector])
            client.start()
            assert under_way.wait(10)
            left = time.monotonic()
        assert time.monotonic() - left < 1
        client.join(10)

    assert len(failures) == 1, "the client must see that its request was cut off"
    assert [record for record in caplog.records if record.levelno >= logging.WARNING] == []


def test_failed_start_says_why_and_closes_the_port(monkeypatch, tmp_path):
    broken = tmp_path / "certificates.pem"
    broken.write_text("not a certificate")
    monkeypatch.setenv("SSL_CERT_FILE", str(broken))
    connector = Connector("http://127.0.0.1:1", FixedKey(KEY))
    with pytest.raises(RuntimeError, match="didn't start") as failure:
        connector.__enter__()

    assert isinstance(failure.value.__cause__, ssl.SSLError)
    port = int(connector.url.rpartition(":")[2])
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", port), timeout=5)
