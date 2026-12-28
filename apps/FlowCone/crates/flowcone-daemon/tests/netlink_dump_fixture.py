"""Run from the repository root: unshare -Urn python3 crates/flowcone-daemon/tests/netlink_dump_fixture.py.

Creates interfaces only inside the caller's disposable netns. Requires iproute2.
Exercises multipart DUMP_INTR, then runs the otherwise ignored Rust fixture.
"""
import json, os, socket, struct, subprocess, tempfile

subprocess.run(['ip', 'link', 'add', 'fc-dump0', 'type', 'dummy'], check=True)
subprocess.run(['ip', 'link', 'set', 'fc-dump0', 'up'], check=True)
idx = socket.if_nametoindex('fc-dump0')
count = 1000
with tempfile.NamedTemporaryFile(mode='w') as script:
    for i in range(count):
        script.write('addr add 10.%d.%d.1/32 dev fc-dump0\n' % (i // 256, i % 256))
    script.flush()
    subprocess.run(['ip', '-batch', script.name], check=True)

def query(churn):
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    sock.settimeout(3)
    req = struct.pack('=IHHIIBBBBI', 24, 22, 0x301, 1, 0, 0, 0, 0, 0, idx)
    sock.send(req)
    needed, _, flags, _ = sock.recvmsg_into([bytearray(8192)], 0, socket.MSG_PEEK | socket.MSG_TRUNC)
    seen, done, intr, lengths, statuses = 0, False, False, [], []
    while not done:
        data = sock.recv(262144)
        lengths.append(len(data))
        off = 0
        while off + 16 <= len(data):
            size, kind, flags, seq, pid = struct.unpack_from('=IHHII', data, off)
            assert size >= 16 and off + size <= len(data) and seq == 1
            intr |= bool(flags & 0x10)
            if kind == 20 and data[off + 16] == socket.AF_INET and struct.unpack_from('=I', data, off + 20)[0] == idx:
                seen += 1
            if kind == 3:
                statuses.append(struct.unpack_from('=i', data, off + 16)[0])
                done = True
            if kind == 2:
                raise RuntimeError(data)
            off += (size + 3) & ~3
        if churn and len(lengths) == 1:
            subprocess.run(['ip', 'addr', 'del', '10.3.231.1/32', 'dev', 'fc-dump0'], check=True)
    return dict(peek_full_length=needed, datagram_lengths=lengths, addresses=seen, dump_intr=intr, done_status=statuses)

stable = query(False)
interrupted = query(True)
print(json.dumps(dict(kernel=os.uname().release, stable=stable, interrupted=interrupted)), flush=True)
assert stable['addresses'] == count
assert interrupted['dump_intr'], 'fixture did not reach a multipart address generation change'
# Restore fixture for the production Rust address query.
subprocess.run(['ip', 'addr', 'add', '10.3.231.1/32', 'dev', 'fc-dump0'], check=True)
env = dict(os.environ, FC_DUMP_IFINDEX=str(idx), FC_DUMP_ADDR_COUNT=str(count))
test = 'netlink::dump_tests::dump_live_many_addresses'
cmd = ['cargo', 'test', '--locked', '-p', 'flowcone-daemon', '--bin', 'flowcone',
       '--', '--exact', test, '--ignored']
inventory = subprocess.check_output([*cmd, '--list', '--format', 'terse'], text=True, env=env)
if f'{test}: test' not in inventory.splitlines():
    raise RuntimeError(f'missing ignored test: {test}')
subprocess.run([*cmd, '--nocapture'], check=True, env=env)
