"""Runs Node 22 WebCrypto interoperability against a real Go HTTPS listener."""
import os,json,sys,pathlib,subprocess,tempfile,time,socket,ssl,urllib.request,secrets
root=pathlib.Path(__file__).resolve().parents[1]
if "--wasm" in sys.argv and "--pq" not in sys.argv: raise SystemExit("--wasm requires --pq")
with tempfile.TemporaryDirectory() as td:
    tmp=pathlib.Path(td);cert=tmp/'cert.pem';key=tmp/'key.pem';exe=tmp/'emtp'
    subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run(['go','build','-o',str(exe),'./cmd/emtp'],cwd=root,check=True)
    for mode in (('pq',) if '--pq' in sys.argv else ('classical','psk')):
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        origin=f'https://localhost:{port}';env=os.environ.copy();env.pop('EMTP_PSK',None);env.update(EMTP_ORIGIN=origin,NODE_EXTRA_CA_CERTS=str(cert))
        if mode=='psk':env['EMTP_PSK']=secrets.token_urlsafe(32)
        args=[str(exe),'-addr',f'127.0.0.1:{port}','-origin',origin,'-cert',str(cert),'-key',str(key)]
        if mode=='classical':args.append('-allow-classical')
        if mode=='pq':
            secret=secrets.token_urlsafe(32);creds=tmp/'credentials.json';creds.write_text(json.dumps([{'id':'device-a','principal':'account-a','secret':secret}]));creds.chmod(0o600);args.extend(['-credentials-file',str(creds),'-require-pq']);env.update(EMTP_TEST_PEER_SECRET=secret,EMTP_CREDENTIAL_ID='device-a',EMTP_TEST_PQ='1')
            if '--wasm' in sys.argv:env['EMTP_TEST_WASM']='1'
        proc=subprocess.Popen(args,env=env,stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:urllib.request.urlopen(origin,context=ssl.create_default_context(cafile=str(cert)),timeout=.5).close();break
                except OSError:time.sleep(.05)
            else:raise RuntimeError('server startup failed')
            subprocess.run(['node',str(root/'tests/webcrypto.mjs')],env=env,check=True,timeout=30)
        finally:proc.terminate();proc.wait(timeout=15)
