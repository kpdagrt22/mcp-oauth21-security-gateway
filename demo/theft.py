"""Steal a refresh token from the demo gateway, two ways. Standard library only.

  docker compose -f demo/compose.yaml up --build -d
  docker run --rm --network mcp-gateway-demo_default -v "${PWD}/demo:/demo:ro" python:3.14-slim python /demo/theft.py
  docker compose -f demo/compose.yaml down
"""
import base64, hashlib, json, secrets
from urllib import error, parse, request

GATEWAY = "http://gateway:8080"
CLIENT = "support-triage-client"
CALLBACK = GATEWAY + "/callback"


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def send(path, form=None, token=None, body=None):
    data = parse.urlencode(form).encode() if form else json.dumps(body).encode()
    req = request.Request(GATEWAY + path, data)
    if token:
        req.add_header("Authorization", "Bearer " + token)
        req.add_header("Content-Type", "application/json")
    try:
        with request.build_opener(NoRedirect).open(req) as r:
            return r.status, json.load(r)
    except error.HTTPError as e:
        return e.code, e.headers.get("Location") or json.load(e)


def sign_in():
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    _, location = send("/oauth/authorize", {
        "username": "demo", "password": "demo-only", "decision": "approve",
        "response_type": "code", "client_id": CLIENT, "redirect_uri": CALLBACK,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "resource": GATEWAY + "/mcp"})
    code = parse.parse_qs(parse.urlparse(location).query)["code"][0]
    return send("/oauth/token", {
        "grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK,
        "client_id": CLIENT, "code_verifier": verifier, "resource": GATEWAY + "/mcp"})[1]


def refresh(token):
    return send("/oauth/token", {
        "grant_type": "refresh_token", "refresh_token": token, "client_id": CLIENT})


def read_ticket(token):
    return send("/mcp", token=token, body={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "tickets.read", "arguments": {"tenant": "acme-dev"}}})[0]


def show(what, result):
    print(f"  {what:<46}{result}")


print("Case 1: the agent refreshes first")
agent = sign_in()
stolen = agent["refresh_token"]
status, agent = refresh(agent["refresh_token"])
show("Agent refreshes", status)
status, answer = refresh(stolen)
show("Thief tries the old refresh token", f"{status} {answer['error']}")
show("Agent reads a ticket with its new token", read_ticket(agent["access_token"]))

print("Case 2: the thief refreshes first")
agent = sign_in()
status, thief = refresh(agent["refresh_token"])
show("Thief refreshes with the stolen token", status)
show("Thief reads a ticket", read_ticket(thief["access_token"]))
status, answer = refresh(agent["refresh_token"])
show("Agent refreshes, one step too late", f"{status} {answer['error']}")
show("Thief reads another ticket", read_ticket(thief["access_token"]))
show("Thief refreshes again", refresh(thief["refresh_token"])[0])
