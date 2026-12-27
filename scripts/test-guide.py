#!/usr/bin/env python3
"""Runs the commands of docs/first-two-weeks.md, in order, in a copy of
examples/first-two-weeks, so that none of them is wrong.

Claude Code cannot run here, so a small client takes its place: it signs in, and
makes the calls that the guide asks for. GATEWAY_IMAGE tests another image than the
released one. Needs Docker with Compose, jq and openssl.
"""

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import agent as client
from agent import expect

ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDE = ROOT / "docs" / "first-two-weeks.md"
END = "end-of-block"


class Agent(client.Agent):
    """Does what Claude Code does in the guide."""

    def practise(self, get_env):
        """Asks the three questions of the guide. Only get-env is ever refused."""
        self.connect()
        self.call("get-sum", {"a": 20, "b": 22}, 200)
        self.call("get-structured-content", {"location": "Chicago"}, 200)
        self.call("get-env", {}, get_env)


class Shell:
    """One Bash for all blocks, because later ones use functions and variables of
    earlier ones."""

    def __init__(self, directory):
        self.bash = subprocess.Popen(["bash"], cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, encoding="utf-8")

    def run(self, commands):
        """Returns the output, and the exit status of the last command that failed, or 0."""
        self.bash.stdin.write(f"""set -o pipefail; failed=0; trap 'failed=$?' ERR
            {{\n{commands}\n}} </dev/null
            trap - ERR; echo; echo {END} $failed\n""")
        self.bash.stdin.flush()
        output = ""
        for line in self.bash.stdout:
            if line.startswith(END):
                return output, int(line.split()[1])
            output += line
        raise SystemExit("FAIL: Bash ended in this block:\n" + commands)


def blocks():
    return re.findall(r"^ *```bash\n(.*?)^ *```$", GUIDE.read_text(encoding="utf-8"), re.S | re.M)


def main():
    agent = Agent()
    directory = pathlib.Path(tempfile.mkdtemp()) / "mcp-gateway-trial"
    shutil.copytree(ROOT / "examples" / "first-two-weeks", directory)
    shell = Shell(directory)

    def register():
        output, status = shell.run(f"""docker compose exec -T postgres psql -U gateway -c "{client.REGISTER}" """)
        expect(status == 0, output)

    # What a person does before a block, and what the block must print. Each key is a
    # part of the block.
    before = {}
    after = {}
    steps(shell, agent, register, before, after)

    try:
        for block in blocks():
            keys = [key for key in after if key in block]
            expect(len(keys) == 1, f"{len(keys)} checks fit to this block, not one:\n{block}")
            key = keys[0]
            print("==> " + block.strip().replace("\n", "\n    "), flush=True)
            if key in before:
                before.pop(key)()
            commands = "\n".join(line for line in block.splitlines()
                                 if not line.startswith(("claude ", "git clone", "cp -r", "cd ")))
            output, status = shell.run(commands) if commands.strip() else ("", 0)
            print(output, flush=True)
            after.pop(key)(output, status)
        expect(not after, "the guide has no block with " + ", ".join(after))
        print("All commands of the guide work.")
    finally:
        shell.run("docker compose --profile tools down --volumes")


def steps(shell, agent, register, before, after):
    def works(output, status):
        expect(status == 0, f"exit status {status}")

    def shows(*texts, want=0):
        def check(output, status):
            expect(status == want, f"exit status {status}, not {want}")
            for text in texts:
                expect(text in output, f"the output does not contain {text!r}")
        return check

    def only(text):
        def check(output, status):
            works(output, status)
            expect(output.split() == text.split(), f"the output is not just {text!r}")
        return check

    def newest(output, status):
        works(output, status)
        logged, _ = shell.run("docker compose logs --no-log-prefix gateway")
        expect(output.strip() in logged, "the newest record is not in the log")

    def approver(output, status):
        works(output, status)
        agent.password = re.search(r"password: (\S+)", output).group(1)

    def connected(output, status):
        register()
        agent.sign_in()
        expect("get-env" in agent.tools(), "in trial mode, agents see every tool")
        agent.practise(get_env=200)

    def tools_only():
        # Unknown tools are blocked now, but the policy still only watches.
        agent.practise(get_env=403)
        agent.call("get-structured-content", {"location": "Los Angeles"}, 200)

    def protected(output, status):
        works(output, status)
        agent.practise(get_env=403)
        expect(agent.tools() == {"get-sum", "get-structured-content"}, "agents see other tools than the allowed ones")
        agent.call("get-structured-content", {"location": "Los Angeles"}, 403)

    def stopped(output, status):
        shows("Ended sessions: 1")(output, status)
        expect(agent.rpc("tools/list")[0] == 401, "the agent still has access")

    after["git clone"] = works
    after["key()"] = works
    after["-hash-password"] = approver
    after["gw()"] = works
    after['gw tools -policy ""'] = shows('new      "get-env"', want=1)
    after["claude mcp add"] = connected
    after["mcp.tool.completed"] = shows("first-agent\tget-sum", "first-agent\tget-env")
    after["jq -r .trace.tool |"] = shows("1 get-sum", "1 get-env")
    after["-tool get-structured-content"] = shows('1 {"location":"Chicago"}')
    # So that the calls until now do not fall into the same second as $since.
    before["-check-policy"] = lambda: time.sleep(1)
    after["-check-policy"] = shows("The policy is valid")
    before['-since "$since"'] = lambda: agent.practise(get_env=200)
    after['-since "$since"'] = only("1 get-env\ttool_not_found")
    after["approve-tools"] = shows('new      "get-sum"', "Wrote config/tools.json")
    after["GATEWAY_TOOLS_PATH"] = works
    after["gw tools\n"] = only("All tools are as approved (2).")
    before["tail -n 3"] = tools_only
    after["tail -n 3"] = shows('"event_type":"mcp.tool.completed"')
    after["jq -r .event_id"] = newest
    after["-verify -log -"] = shows("Checked ")
    after["GATEWAY_TRIAL_MODE=false"] = protected
    after["mcp.tool.denied"] = shows("get-structured-content\tno_matching_allow")
    after["curl --max-time"] = lambda output, status: expect(status != 0, "the way around the gateway is open")
    after["gw sessions -end"] = stopped
    after["incident.jsonl"] = works
    after["-since 336h"] = shows("1 get-structured-content\tdenied", "get-sum\tallowed")
    after["claude mcp remove"] = works


if __name__ == "__main__":
    sys.exit(main())
