"""Live separate-process mTLS witness, CLI enrollment, handoff and crash fencing.
Uses temporary keys and listeners. Two application directories model hosts; no
physical host/network failover is claimed. Requires openssl, Python, Node, Go.
"""
import os, pathlib, tempfile, subprocess, socket, ssl, urllib.request, time, secrets, json, shutil, signal
ROOT=pathlib.Path(__file__).resolve().parents[1]
def run(*a,**kw):return subprocess.run([str(x) for x in a],check=True,**kw)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def cert(dir,name,ca=None,client=False):
    crt=dir/(name+'.pem');key=dir/(name+'.key')
    if ca is None:
        run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name,'-keyout',key,'-out',crt,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    else:
        csr=dir/(name+'.csr');ext=dir/(name+'.ext');ext.write_text('subjectAltName=DNS:'+name+'\nextendedKeyUsage='+('clientAuth' if client else 'serverAuth')+'\nkeyUsage=digitalSignature\n')
        run('openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN='+name,'-keyout',key,'-out',csr,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        run('openssl','x509','-req','-in',csr,'-CA',ca[0],'-CAkey',ca[1],'-CAcreateserial','-days','1','-extfile',ext,'-out',crt,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    key.chmod(0o600);return crt,key
def writekey(path):path.write_text(secrets.token_urlsafe(32));path.chmod(0o600)
def wait(origin,ctx,proc):
    for _ in range(100):
        if proc.poll() is not None:raise RuntimeError('server exited '+str(proc.returncode))
        try:
            urllib.request.urlopen(origin,context=ctx,timeout=.5).close();return
        except urllib.error.HTTPError:return
        except OSError:time.sleep(.05)
    raise RuntimeError('startup timed out')
def stop(p,kill=False):
    if p and p.poll() is None:
        p.kill() if kill else p.terminate();p.wait(timeout=20)
with tempfile.TemporaryDirectory(prefix='emtp-witness-') as tmp:
    d=pathlib.Path(tmp);d.chmod(0o700);a=d/'a';b=d/'b';w=d/'w';a.mkdir(mode=0o700);b.mkdir(mode=0o700);w.mkdir(mode=0o700)
    exe=d/'emtp';ctl=d/'ctl';wit=d/'witness'
    for path,src in [(exe,'./cmd/emtp'),(ctl,'./cmd/emtpctl'),(wit,'./cmd/emtp-witness')]:run('go','build','-o',path,src,cwd=ROOT)
    ca=cert(d,'test-ca');wc=cert(w,'localhost',ca);nc=cert(a,'node.test',ca,True);ac=cert(d,'localhost');acl=w/'acl.json';acl.write_text(json.dumps({'node.test':['credentials','operations']}))
    wk=w/'key';ck=a/'key';ok=a/'opkey';writekey(wk);writekey(ck);writekey(ok)
    wp=port();sp=port();origin=f'https://localhost:{sp}';worigin=f'https://localhost:{wp}'
    wa=[str(wit),'-journal',str(w/'log'),'-key-file',str(wk)]
    run(*wa,'init');wproc=None;server=None
    def startw():
        p=subprocess.Popen(wa+['-addr',f'127.0.0.1:{wp}','-cert',str(wc[0]),'-key',str(wc[1]),'-client-ca',str(ca[0]),'-acl',str(acl),'serve'])
        try:
            for _ in range(100):
                if p.poll() is not None:raise RuntimeError('witness startup failed')
                try:
                    with socket.create_connection(('127.0.0.1',wp),timeout=.2):pass
                    return p
                except OSError:time.sleep(.05)
            raise RuntimeError('witness startup timed out')
        except BaseException:stop(p);raise
    def af(stream):return ['-checkpoint-url',worigin+'/v1/checkpoint','-checkpoint-ca',str(ca[0]),'-checkpoint-cert',str(nc[0]),'-checkpoint-key',str(nc[1]),'-checkpoint-stream',stream]
    def ct(direc,kind,stream):return [str(ctl),'-journal',str(direc/kind),'-key-file',str(ck if kind=='creds' else ok),*af(stream)]
    def start(direc):
        args=[str(exe),'-addr',f'127.0.0.1:{sp}','-origin',origin,'-cert',str(ac[0]),'-key',str(ac[1]),'-credential-journal',str(direc/'creds'),'-credential-key-file',str(ck),'-operation-journal',str(direc/'ops'),'-operation-key-file',str(ok),'-operation-checkpoint-stream','operations','-require-checkpoint',*af('credentials')]
        p=subprocess.Popen(args,stdout=subprocess.DEVNULL);wait(origin,ssl.create_default_context(cafile=str(ac[0])),p);return p
    try:
        wproc=startw();run(*ct(a,'creds','credentials'),'init');secret=subprocess.check_output(ct(a,'creds','credentials')+['-id','device','-principal','alice','issue'],text=True).strip();run(*ct(a,'ops','operations'),'init-operations')
        old=(a/'creds').read_bytes();server=start(a)
        # Test both the remote owner and real operation route using Node WebCrypto.
        env=os.environ.copy();env.update(EMTP_ORIGIN=origin,EMTP_CREDENTIAL_ID='device',EMTP_TEST_PEER_SECRET=secret,NODE_EXTRA_CA_CERTS=str(ac[0]),EMTP_TEST_OPERATION='1');run('node',ROOT/'tests/webcrypto.mjs',env=env)
        for name in ['creds','ops']:shutil.copyfile(a/name,b/name);(b/name).chmod(0o600)
        bad=subprocess.run(ct(b,'creds','credentials')+['-id','device','revoke'],capture_output=True);assert bad.returncode!=0,'second owner admitted'
        stop(server);server=None;server=start(b);run('node',ROOT/'tests/webcrypto.mjs',env=env);stop(server,kill=True);server=None
        # SIGKILL does not release ownership. Operator fences the previous owner.
        bad=subprocess.run(ct(b,'creds','credentials')+['-id','device','revoke'],capture_output=True);assert bad.returncode!=0,'crash ownership auto-cleared'
        stop(wproc);wproc=None
        for stream in ['credentials','operations']:
            out=subprocess.check_output(wa+['-stream',stream,'inspect'],text=True);owner=out.strip().split('owner=')[1];assert len(owner)==64
            run(*wa,'-stream',stream,'-owner',owner,'-confirm-externally-fenced','release-fenced')
        wproc=startw();run(*ct(b,'creds','credentials'),'-id','device','revoke');(a/'creds').write_bytes(old)
        bad=subprocess.run(ct(a,'creds','credentials')+['-id','device','revoke'],capture_output=True);assert bad.returncode!=0,'revoked snapshot admitted'
        print('PASS live mTLS witness, anchored CLI, two-directory handoff, SIGKILL fencing, revocation rollback rejection')
    finally:stop(server);stop(wproc)
