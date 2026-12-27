#!/usr/bin/env python3
"""Upgrades from the last release while agents work, and goes back again.

Starts the last release with the settings of examples/first-two-weeks, signs in, makes
calls, and then starts this version next to it with the same database, as a rolling update
does. Sessions, records and settings have to work with both, and with each one alone.

NEW_IMAGE has the image to test, otherwise it is built. Needs Docker with Compose.
"""

import base64
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import tempfile
from concurrent import futures

from agent import CLIENT, REGISTER, Agent, expect

ROOT = pathlib.Path(__file__).resolve().parent.parent
NEW = "http://127.0.0.1:18082"

# The same settings, so also the same address in the tokens.
OVERRIDE = """
name: mcp-gateway-upgrade
services:
  new:
    extends:
      file: compose.yaml
      service: gateway
    image: ${NEW_IMAGE}
    ports: !override ["127.0.0.1:18082:8080"]
"""


class Compose:
    def __init__(self, directory):
        self.directory = directory

    def __call__(self, *arguments, stdin=None):
        """Returns the exit status and the output."""
        result = subprocess.run(["docker", "compose", "-f", "compose.yaml", "-f", "upgrade.yaml", *arguments],
                                cwd=self.directory, input=stdin, capture_output=True, encoding="utf-8")
        self.errors = result.stderr
        return result.returncode, result.stdout

    def must(self, *arguments, stdin=None):
        status, output = self(*arguments, stdin=stdin)
        expect(status == 0, f"{' '.join(arguments)}: {output}{self.errors}")
        return output

    def gateway(self, service, *arguments, stdin=None):
        """Runs a command of the gateway."""
        return self.must("exec", "-T", service, "/app/gateway", *arguments, stdin=stdin)


def step(text):
    print("==> " + text, flush=True)


def key():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def records(compose, service):
    """Returns the audit records by ID, as this version reads them."""
    lines = [json.loads(line) for line in compose.gateway(service, "audit", "-since", "24h").splitlines()]
    return {line["event_id"]: line for line in lines}


def verify(compose, service, everything):
    """Checks the audit trail with the logs of all gateways, also of those that are gone."""
    everything += compose.must("logs", "--no-log-prefix", "gateway", "new").splitlines()
    answer = compose.gateway(service, "audit", "-verify", "-log", "-", stdin="\n".join(everything))
    print("    " + answer.strip().replace("\n", "\n    "))


def works(agent, at):
    """Makes an allowed call and one that the policy refuses."""
    agent.at = at
    agent.call("get-sum", {"a": 20, "b": 22}, 200)
    agent.call("get-structured-content", {"location": "Los Angeles"}, 403)


def start_last_release(compose, directory):
    password = secrets.token_hex(12)
    settings = {
        "POSTGRES_PASSWORD": secrets.token_hex(16), "GATEWAY_JWT_PRIVATE_KEY": key(), "GATEWAY_TRACE_KEK": key(),
        "GATEWAY_TRIAL_MODE": "false", "GATEWAY_TOOLS_PATH": "config/tools.json",
    }

    def save():
        (directory / ".env").write_text("".join(f"{name}='{value}'\n" for name, value in settings.items()))

    save()
    password_hash = compose.must("run", "--rm", "--no-deps", "-T", "gateway", "-hash-password", stdin=password + "\n").strip()
    settings["GATEWAY_APPROVERS"] = json.dumps([{"username": "me", "password_hash": password_hash, "agents": ["first-agent"]}])
    save()
    shutil.copy(directory / "config" / "policy-after-trial.json", directory / "config" / "policy.json")
    # The container has another user than the owner of the folder.
    (directory / "config").chmod(0o777)
    (directory / "config" / "tools.json").chmod(0o666)
    compose.must("up", "-d", "--wait", "practice-server")
    compose.must("run", "--rm", "-T", "approve-tools")
    compose.must("up", "-d", "gateway")
    Agent().wait()
    compose.must("exec", "-T", "postgres", "psql", "-U", "gateway", "-c", REGISTER)
    return password


def test(compose, directory):
    everything = []

    step("Start the last release, sign in, and make calls")
    password = start_last_release(compose, directory)
    worker, traveler, suspect, late = (Agent(password) for _ in range(4))
    old = worker.at
    for agent in worker, traveler, suspect:
        agent.sign_in()
        works(agent, old)
    code = late.approve()  # the client does not use it yet
    before = records(compose, "gateway")
    expect(len(before) >= 9, f"only {len(before)} records")

    step("Start this version next to it")
    compose.must("up", "-d", "--no-deps", "new")
    traveler.at = NEW
    traveler.wait()

    step("Each one accepts the tokens, codes and MCP sessions of the other one")
    works(worker, NEW)
    works(worker, old)
    traveler.refresh()
    works(traveler, NEW)
    works(traveler, old)
    traveler.refresh()
    works(traveler, NEW)
    late.at = NEW
    late.get_tokens(code)
    late.connect()
    works(late, old)
    newcomer = Agent(password)
    newcomer.at = NEW
    newcomer.sign_in()
    works(newcomer, old)

    step("Both write records at the same time")
    with futures.ThreadPoolExecutor(8) as pool:
        for call in [pool.submit(agent.send, "/mcp", None, {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get-sum", "arguments": {"a": 1, "b": i}}})
                for i in range(40) for agent in (worker, newcomer)]:
            expect(call.result()[0] == 200, f"a call returned {call.result()}")
        # newcomer is at the last release now, and worker too
        worker.at = NEW
        for call in [pool.submit(works, agent, agent.at) for _ in range(20) for agent in (worker, newcomer)]:
            call.result()

    step("Ending a session with one of them ends it at both")
    listed = [json.loads(line) for line in compose.gateway("new", "sessions", "-json").splitlines()]
    expect(len(listed) == 5, f"{len(listed)} sessions, not 5: {listed}")
    ended = json.loads(base64.urlsafe_b64decode(suspect.token.split(".")[1] + "=="))["sid"]
    compose.gateway("new", "sessions", "-end", "-session", ended)
    for suspect.at in old, NEW:
        expect(suspect.rpc("tools/list")[0] == 401, f"{suspect.at} still lets the agent in")

    step("A stolen refresh token that somebody used at one of them is noticed by the other one")
    stolen = Agent(password)
    stolen.at = old
    stolen.sign_in()
    used = stolen.refresh_token
    stolen.refresh()
    stolen.at = NEW
    status, _, _ = stolen.send("/oauth/token", form={"grant_type": "refresh_token", "refresh_token": used, "client_id": CLIENT})
    expect(status == 400, f"an old refresh token returned {status}")
    stolen.at = old
    expect(stolen.rpc("tools/list")[0] == 401, "the session of a stolen token goes on")

    step("All records are still there, and each version reads those of the other one")
    now = records(compose, "new")
    expect(all(now.get(event) == record for event, record in before.items()), "records of the last release are missing or different")
    expect(records(compose, "gateway").keys() == now.keys(), "the last release does not find the same records")
    verify(compose, "new", everything)
    verify(compose, "gateway", everything)

    step("Stop the last release")
    compose.must("stop", "gateway")
    for agent in worker, traveler, late, newcomer:
        works(agent, NEW)
        agent.refresh()
        works(agent, NEW)
        agent.connect()
        works(agent, NEW)
        expect(agent.tools() == {"get-sum", "get-structured-content"}, f"other tools than before: {agent.tools()}")
    verify(compose, "new", everything)

    step("Go back to the last release")
    compose.must("stop", "new")
    compose.must("start", "gateway")
    worker.at = old
    worker.wait()
    for agent in worker, traveler, late, newcomer:
        works(agent, old)
        agent.refresh()
        works(agent, old)
    verify(compose, "gateway", everything)

    step("And upgrade again")
    compose.must("stop", "gateway")
    compose.must("start", "new")
    worker.at = NEW
    worker.wait()
    for agent in worker, traveler, late, newcomer:
        works(agent, NEW)
    verify(compose, "new", everything)


def last_release():
    """The load test compares with it too. The example has the next one as soon as somebody prepares it."""
    return re.search(r"image: (ghcr\.io/kpdagrt22/\S+)", (ROOT / "loadtest" / "compose.yaml").read_text())[1]


def main():
    os.environ["GATEWAY_IMAGE"] = last_release()
    if not os.environ.get("NEW_IMAGE"):
        os.environ["NEW_IMAGE"] = "mcp-gateway:upgrade-test"
        subprocess.run(["docker", "build", "-q", "-t", os.environ["NEW_IMAGE"], str(ROOT)], check=True)
    directory = pathlib.Path(tempfile.mkdtemp()) / "upgrade"
    shutil.copytree(ROOT / "examples" / "first-two-weeks", directory)
    (directory / "upgrade.yaml").write_text(OVERRIDE)
    compose = Compose(directory)
    try:
        test(compose, directory)
        print(f"The upgrade from {last_release()} works.")
    except BaseException:
        print(compose("logs", "--tail", "30", "gateway", "new")[1])
        raise
    finally:
        compose("--profile", "tools", "down", "--volumes")


if __name__ == "__main__":
    main()
