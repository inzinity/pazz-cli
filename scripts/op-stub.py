#!/usr/bin/env python3
"""A stand-in for the 1Password CLI (`op`), enough for contrib/backends/pazz-backend-1password:
`item list|get|create|edit|delete` with `--format json`. Items live in $OP_STUB_STATE (JSON), and
every command line is appended to $OP_STUB_ARGV, so a test can check no value ever appears in one."""
import json
import os
import stat
import sys
import uuid

args = sys.argv[1:]
with open(os.environ["OP_STUB_ARGV"], "a") as f:
    f.write(" ".join(args) + "\n")
if args == ["--version"]:
    print("2.99.0")
    sys.exit(0)


def opt(name):
    return args[args.index(name) + 1] if name in args else None


state_path = os.environ["OP_STUB_STATE"]
state = json.load(open(state_path)) if os.path.exists(state_path) else {"vaults": {"Engineering": []}}
vault = opt("--vault")
if vault not in state["vaults"]:
    sys.exit(f'[ERROR] "{vault}" isn\'t a vault in this account')
items = state["vaults"][vault]
cmd, sub = args[0], args[1]
by_id = {i["id"]: i for i in items}


def save():
    json.dump(state, open(state_path, "w"))


def template():
    # like op: a piped stdin is read as the item, and clashes with --template
    if stat.S_ISFIFO(os.fstat(0).st_mode):
        sys.exit("[ERROR] cannot create an item from template and stdin at the same time")
    return json.load(open(opt("--template")))


if (cmd, sub) == ("item", "list"):
    print(json.dumps([{"id": i["id"], "title": i["title"], "category": i["category"]} for i in items]))
elif (cmd, sub) == ("item", "get"):
    assert args[2] == "-" and "--reveal" in args
    for ref in json.load(sys.stdin):
        print(json.dumps(by_id[ref["id"]]))
elif (cmd, sub) == ("item", "create"):
    t = template()
    t["id"] = uuid.uuid4().hex[:26]
    items.append(t)
    save()
    print(json.dumps(t))
elif (cmd, sub) == ("item", "edit"):
    t = template()
    t["id"] = args[2]
    items[:] = [t if i["id"] == args[2] else i for i in items]
    save()
    print(json.dumps(t))
elif (cmd, sub) == ("item", "delete"):
    items[:] = [i for i in items if i["id"] != args[2]]
    save()
else:
    sys.exit(f"[ERROR] unknown command {cmd} {sub}")
