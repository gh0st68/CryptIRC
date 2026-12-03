#!/usr/bin/env python3
"""Disposable startup admission regression; never point at a deployed store/socket.
Usage: python scripts/test-startup-admission.py WEB CORE [metadata|occupied|lock|real-core|normal|all]
All state/sockets/ports are created here; no inherited application environment is used.
"""
import contextlib, fcntl, hashlib, json, os, pathlib, socket, stat, struct
import re, subprocess, sys, tempfile, threading, time, urllib.request

WEB, CORE = map(lambda s: str(pathlib.Path(s).resolve()), sys.argv[1:3])
CASE = sys.argv[3] if len(sys.argv) > 3 else 'all'
# The version the binaries report (--version / -V), from this checkout's Cargo.toml.
VERSION = re.search(r'^version = "([^"]+)"', (pathlib.Path(__file__).resolve().parent.parent / 'Cargo.toml').read_text(), re.M).group(1).encode()
ROOT = pathlib.Path(tempfile.mkdtemp(prefix='cryptirc-startup-', dir=os.environ['TMPDIR']))

def env(data, port, ipc):
    return {'PATH':os.environ.get('PATH','/usr/bin:/bin'), 'HOME':str(ROOT),
            'TMPDIR':str(ROOT), 'RUST_LOG':'info', 'CRYPTIRC_DATA':str(data),
            'CRYPTIRC_PORT':str(port), 'CRYPTIRC_IPC_SOCK':str(ipc)}

def port_socket():
    s=socket.socket();s.bind(('127.0.0.1',0));s.listen();return s

def fresh_port():
    with contextlib.closing(port_socket()) as s:return s.getsockname()[1]

def seed(name):
    d=ROOT/name;d.mkdir(mode=0o755)
    for rel in ['avatar_remote/picture.png','e2e/u/trust.json','e2e/u/trust.json.corrupt',
                'e2e/u/trust.json.oversized','uploads/alice.json.tmp','vaults/marker']:
        p=d/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'disposable sentinel\n');p.chmod(0o644)
    return d

def snapshot(d):
    if not d.exists():return None
    out={}
    for p in [d,*sorted(d.rglob('*'))]:
        s=p.lstat();out[str(p.relative_to(d))]=(s.st_mode,s.st_size if p.is_file() else None,s.st_mtime_ns,s.st_ctime_ns,
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
    return out

class Recorder:
    def __init__(self,name):
        self.path=ROOT/(name+'.sock');self.sock=socket.socket(socket.AF_UNIX);self.sock.bind(str(self.path));self.sock.listen()
        self.sock.settimeout(.05);self.accepts=0;self.connections=[];self.stop=False
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def run(self):
        while not self.stop:
            try:s,_=self.sock.accept();self.connections.append(s);self.accepts+=1
            except socket.timeout:pass
            except OSError:break
    def close(self):
        self.stop=True;self.thread.join(timeout=1);self.sock.close()
        for s in self.connections:s.close()
    def __enter__(self):return self
    def __exit__(self,*a):self.close()

def invoke(args,e):
    p=subprocess.Popen([WEB,*args],env=e,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:out,err=p.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill();out,err=p.communicate();return -999,out,err
    return p.returncode,out,err

def unchanged(d,before,r):
    time.sleep(.08)
    assert snapshot(d)==before,'refused/metadata startup mutated disposable store'
    assert r.accepts==0,f'refused/metadata startup attached IPC {r.accepts} time(s)'

def metadata():
    for i,args in enumerate([['--version'],['-V'],['--help'],['-h'],['--bogus'],['positional'],['--version','extra']]):
        for present in [False,True]:
            d=seed(f'meta-{i}-{present}') if present else ROOT/f'absent-{i}'
            before=snapshot(d)
            with Recorder(f'meta-{i}-{present}') as r:
                e=env(d,fresh_port(),r.path);e['CRYPTIRC_VAULT_WRITE_FORMAT']='invalid';e['CRYPTIRC_PORT']='not-a-port';e['TOKIO_WORKER_THREADS']='not-a-number'
                rc,out,err=invoke(args,e)
                assert rc==(0 if i<4 else 2),(args,rc,err.decode(errors='replace'))
                assert (VERSION in out if i<2 else b'Usage:' in out if i<4 else bool(err)),args
                unchanged(d,before,r)
    print('ok metadata: native flags/unsupported arguments, absent and seeded store, invalid env bypassed')

def occupied():
    d=seed('occupied');before=snapshot(d)
    with Recorder('occupied') as r,contextlib.closing(port_socket()) as held:
        rc,_,err=invoke([],env(d,held.getsockname()[1],r.path));assert rc==1 and b'Address already in use' in err,(rc,err)
        unchanged(d,before,r)
    print('ok occupied: same-port refusal before mutations or IPC')

def lock():
    d=seed('locked');alias=ROOT/'alias';alias.symlink_to(d,target_is_directory=True)
    # Directory inode lock: no new lock artifact and aliases resolve to the same lock.
    with contextlib.ExitStack() as stack:
        fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY);stack.callback(os.close,fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for i,path in enumerate([d,alias]):
            before=snapshot(d)
            with Recorder('lock'+str(i)) as r:
                rc,_,err=invoke([],env(path,fresh_port(),r.path));assert rc==1 and b'data-directory lock' in err,(rc,err)
                unchanged(d,before,r)
    print('ok lock: different-port and symlink-alias refusal without mutation/IPC')

def send(s,value):
    b=json.dumps(value).encode();s.sendall(struct.pack('!I',len(b))+b)

def receive(s):
    def exact(n):
        b=b''
        while len(b)<n:
            part=s.recv(n-len(b));assert part,'existing original IPC client displaced (EOF)';b+=part
        return b
    return json.loads(exact(struct.unpack('!I',exact(4))[0]))

def attach(s):
    send(s,{'type':'attach','version':'disposable-original','build':'startup-test','features':[]})
    assert receive(s)['type']=='hello'
    assert receive(s)['type']=='attach_complete'

def real_core():
    core_data=ROOT/'core';core_data.mkdir();ipc=core_data/'ipc.sock'
    log=(ROOT/'core.log').open('wb');core=subprocess.Popen([CORE],env=env(core_data,fresh_port(),ipc),stdout=log,stderr=log)
    try:
        deadline=time.monotonic()+5
        while not ipc.exists():
            assert core.poll() is None,'disposable core exited';assert time.monotonic()<deadline,'core socket timeout';time.sleep(.02)
        with socket.socket(socket.AF_UNIX) as original,contextlib.closing(port_socket()) as held:
            original.settimeout(3);original.connect(str(ipc));attach(original)
            d=seed('real-core');before=snapshot(d)
            for args in [['--version'],['--help'],[]]:
                rc,_,err=invoke(args,env(d,held.getsockname()[1],ipc));assert rc==(0 if args else 1),(args,rc)
                if not args:assert b'Address already in use' in err,err
                assert snapshot(d)==before,'same-port candidate changed fixture'
                attach(original) # Same open stream, no reconnect: original remains attached.
            assert core.poll() is None
        print('ok real-core: existing original IPC stream round-trips across metadata and same-port refusals')
    finally:
        core.terminate();core.wait(timeout=5);log.close()

def normal():
    d=ROOT/'normal';port=fresh_port()
    with Recorder('normal') as r:
        e=env(d,port,r.path)
        for iteration in range(2):
            log=(ROOT/f'normal-{iteration}.log').open('wb');p=subprocess.Popen([WEB],env=e,stdout=log,stderr=log)
            try:
                deadline=time.monotonic()+8
                while True:
                    assert p.poll() is None,'normal startup exited'
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{port}/cryptirc/auth/status',timeout=.2) as response:
                            assert response.status==200;break
                    except (OSError,TimeoutError):
                        assert time.monotonic()<deadline,'normal startup timeout';time.sleep(.04)
                if iteration==0:
                    time.sleep(.7)
                    for rel in ['avatar_remote/primary-sentinel.png','e2e/synthetic/trust.json.corrupt','uploads/synthetic.json.tmp']:
                        marker=d/rel;marker.parent.mkdir(parents=True,exist_ok=True);marker.write_bytes(b'primary must retain this sentinel')
                    before=snapshot(d)
                    with Recorder('second') as second:
                        rc,_,err=invoke([],env(d,fresh_port(),second.path));assert rc==1 and b'data-directory lock' in err,(rc,err)
                        unchanged(d,before,second)
            finally:
                p.terminate();p.wait(timeout=5);log.close()
    print('ok normal: no-argument startup, real-primary different-port exclusion, SIGTERM releases lock/listener')

try:
    cases={'metadata':metadata,'occupied':occupied,'lock':lock,'real-core':real_core,'normal':normal}
    for name,fn in cases.items():
        if CASE in ('all',name):fn()
    print(json.dumps({'case':CASE,'passed':True,'web_sha256':hashlib.sha256(pathlib.Path(WEB).read_bytes()).hexdigest()}))
finally:
    import shutil
    shutil.rmtree(ROOT)
