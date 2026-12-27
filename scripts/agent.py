"""An MCP client for the tests with real containers: it signs in, and makes calls."""

import base64
import hashlib
import json
import secrets
import time
from urllib import error, parse, request

# What the gateway in examples/first-two-weeks calls itself.
GATEWAY = "http://127.0.0.1:18080"
CLIENT = "guide-test"
CALLBACK = "http://localhost/callback"

# Takes the place of the document on claude.ai, which CI should not depend on.
REGISTER = f"""INSERT INTO oauth_clients (client_id, client_name, agent_id, redirect_uris, allowed_audiences,
    allowed_scopes, enabled)
  VALUES ('{CLIENT}', 'Test', 'first-agent', ARRAY['{CALLBACK}'], ARRAY['{GATEWAY}/mcp'],
    ARRAY['mcp:tools:call'], true)"""


def expect(ok, problem):
    if not ok:
        raise SystemExit("FAIL: " + problem)


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Agent:
    """Does what Claude Code does."""

    def __init__(self, password=""):
        self.password = password
        self.token = self.refresh_token = self.session = ""
        self.at = GATEWAY  # another gateway with the same settings can have another address

    def send(self, path, form=None, body=None):
        """Returns the status, the headers and the body."""
        headers = {}
        if body:
            headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                       "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18"}
            if self.session:
                headers["Mcp-Session-Id"] = self.session
        data = parse.urlencode(form).encode() if form else json.dumps(body).encode()
        try:
            with request.build_opener(NoRedirect).open(
                    request.Request(self.at + path, data, headers), timeout=60) as response:
                return response.status, response.headers, response.read().decode()
        except error.HTTPError as e:
            return e.code, e.headers, e.read().decode()

    def rpc(self, method, params=None, notification=False):
        body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notification:
            body["id"] = 1
        return self.send("/mcp", body=body)

    def approve(self):
        """Returns what the client needs to get its tokens."""
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        status, headers, _ = self.send("/oauth/authorize", form={
            "username": "me", "password": self.password, "decision": "approve", "response_type": "code",
            "client_id": CLIENT, "redirect_uri": CALLBACK, "resource": GATEWAY + "/mcp",
            "code_challenge": challenge, "code_challenge_method": "S256"})
        expect(status == 303, f"the sign-in returned {status}")
        code = parse.parse_qs(parse.urlparse(headers["Location"]).query)["code"][0]
        return {"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK,
                "client_id": CLIENT, "code_verifier": verifier, "resource": GATEWAY + "/mcp"}

    def get_tokens(self, form):
        status, _, body = self.send("/oauth/token", form=form)
        expect(status == 200, f"the token request returned {status}: {body}")
        tokens = json.loads(body)
        self.token, self.refresh_token = tokens["access_token"], tokens["refresh_token"]

    def refresh(self):
        self.get_tokens({"grant_type": "refresh_token", "refresh_token": self.refresh_token, "client_id": CLIENT})

    def sign_in(self):
        self.get_tokens(self.approve())
        self.connect()

    def connect(self):
        """Starts a new MCP session, as soon as the gateway is up. Returns what the server says about itself."""
        self.wait()
        self.session = ""
        status, headers, body = self.rpc("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": CLIENT, "version": "1"}})
        expect(status == 200, f"initialize returned {status}: {body}")
        self.session = headers.get("Mcp-Session-Id", "")
        self.rpc("notifications/initialized", notification=True)
        return json.loads(body)["result"]

    def wait(self):
        for _ in range(60):
            try:
                if request.urlopen(self.at + "/readyz", timeout=5).status == 200:
                    return
            except OSError:
                time.sleep(1)
        expect(False, f"the gateway at {self.at} does not start")

    def tools(self):
        return {tool["name"] for tool in json.loads(self.rpc("tools/list")[2])["result"]["tools"]}

    def call(self, name, arguments, want):
        status, _, body = self.rpc("tools/call", {"name": name, "arguments": arguments})
        expect(status == want, f"{name} with {arguments} returned {status}, not {want}: {body[:300]}")
