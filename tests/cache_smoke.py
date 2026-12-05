"""Run against an installed binary using isolated LMDB and synthetic keyring entries."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

binary = str(Path(sys.argv[1]).resolve())
account = "test-" + uuid.uuid4().hex
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    fake = root / "op"
    fake.write_text("""#!/usr/bin/env python3
from pathlib import Path
import sys
root = Path(__file__).parent
args = sys.argv[1:]
account = 'unscoped'
if args[:1] == ['--account']:
    account = args[1]
    args = args[2:]
with (root/'calls').open('a') as f:
    print(args[0], file=f)
def value(ref):
    return {'empty': '', 'multi': 'first\\r\\nsecond  \\n', 'account': account}.get(ref.split('/')[-1], ref)
if args[0] == 'read':
    if args[1] == '--no-newline':
        sys.stdout.buffer.write(value(args[2]).encode())
    else:  # upstream binary used by the optional migration check
        print(value(args[1]))
elif args[0] == 'inject':
    for line in sys.stdin.buffer:
        ref = line.decode().rstrip('\\n')
        sys.stdout.buffer.write(value(ref).encode()+b'\\n' if ref.startswith('op://') else line)
else:
    sys.exit(1)
""")
    fake.chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("OP_")}
    env.update(OP_FAST_COMMAND=str(fake), OP_FAST_STORE_DIR=str(root / "db"),
               OP_FAST_CONFIG=str(root / "config"), OP_ACCOUNT=account)
    def call(*args, data=None, more=None):
        return subprocess.run([binary, *args], input=data, capture_output=True,
                              env=env | (more or {}), check=True, timeout=15).stdout
    def calls():
        return (root / "calls").read_text().splitlines()
    ref = f"op://test/{account}/account"
    multi = "op://test/item/multi"
    empty = "op://test/item/empty"
    try:
        if len(sys.argv) > 2:
            legacy = subprocess.run([sys.argv[2], "read", "-n", ref], env=env,
                                    capture_output=True, check=True, timeout=15)
            assert legacy.stdout == b"unscoped"
            assert ref.encode() in call("store", "list")
            (root / "calls").write_text("")
        for _ in range(11):
            assert call("read", "-n", ref) == account.encode()
        assert calls() == ["read"]
        other = {"OP_ACCOUNT": account + "-other"}
        assert call("read", "-n", ref, more=other) == other["OP_ACCOUNT"].encode()
        call("store", "clear", ref)
        call("read", ref, more=other)
        assert len(calls()) == 2
        call("read", ref, more={"OP_FAST_DEFAULT_TTL": "1s"})
        time.sleep(1.1)
        call("read", ref)
        assert len(calls()) == 4
        template = f"{{{{ {multi} }}}}|{{{{ {empty} }}}}".encode()
        for _ in range(2):
            assert call("inject", data=template) == b"first\r\nsecond  \n|"
        assert calls()[4:] == ["inject"]
        assert call("read", "-n", multi) == b"first\r\nsecond  \n"
        call("store", "clear", multi)
        assert call("read", "-n", multi) == b"first\r\nsecond  \n"
        for _ in range(2):
            call("read", ref, more={"OP_FAST_DEFAULT_TTL": "0s"})
            call("read", ref + "?attribute=otp")
        assert len(calls()) == 10
        dotenv = root / "env"
        dotenv.write_text("VAULT=test\nPASSWORD=op://$VAULT/item/multi\n")
        code = "import os,sys; v=os.environ['PASSWORD'].encode();sys.stdout.buffer.write(v+b'!');sys.stderr.buffer.write(v+b'?')"
        result = subprocess.run([binary, "run", "--env-file", str(dotenv), "--", sys.executable, "-c", code],
                                env=env, capture_output=True, check=True, timeout=15)
        assert result.stdout == b"<concealed by 1Password>!"
        assert result.stderr == b"<concealed by 1Password>?"
        assert len(calls()) == 10
        # Both sets of auth credentials and an unpinned session bypass existing entries.
        for extra in ({"OP_SERVICE_ACCOUNT_TOKEN": "synthetic"}, {"OP_ACCOUNT": ""}):
            assert call("read", "-n", ref, more=extra) == b"unscoped"
        # A config-file pin also works when OP_ACCOUNT is absent.
        del env["OP_ACCOUNT"]
        (root / "config").write_text(f'account = "{account}"\n')
        assert call("read", "-n", ref) == account.encode()
        before = len(calls())
        for _ in range(2):
            call("read", ref + "?attr=otp")
        assert len(calls()) == before + 2
        for cmd, data in ((["read", multi], None), (["inject"], template)):
            destination = root / cmd[0]
            call(*cmd, "-o", str(destination), data=data)
            assert destination.stat().st_mode & 0o777 == 0o600
            destination.write_bytes(b"keep")
            refused = subprocess.run([binary, *cmd, "-o", str(destination)], env=env,
                                     input=data, capture_output=True, timeout=15)
            assert refused.returncode and destination.read_bytes() == b"keep"
            call(*cmd, "-o", str(destination), "--force", "--file-mode", "640", data=data)
            assert destination.stat().st_mode & 0o777 == 0o640
    finally:
        call("store", "clear")
    print("Cross-process cache, TTL, batch, account isolation and masking passed.")
