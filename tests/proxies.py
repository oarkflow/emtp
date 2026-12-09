"""Real TLS termination via Nginx and Apache -> loopback HTTP Go backend.
Run on Linux with nginx/apache2, openssl, Node 22+, Python 3 and Go installed.
No production certificate or existing service configuration is modified.
"""
import os,pathlib,subprocess,tempfile,time,socket,ssl,urllib.request,urllib.error,secrets,sys,json
root=pathlib.Path(__file__).resolve().parents[1]
def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
def run(args,**kw):return subprocess.run(args,check=True,**kw)
def status(url,ctx=None,headers=None,data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url,headers=headers or {},data=data),context=ctx,timeout=2) as res:return res.status
    except urllib.error.HTTPError as e:return e.code
def malformed_http(origin,ctx,port):
    # Isolated localhost listener only; verify rejection of ambiguous framing.
    for framing in (b'Content-Length: 2\r\nContent-Length: 3\r\n', b'Transfer-Encoding: invalid\r\n', b'Content-Length: 2\r\nTransfer-Encoding: chunked\r\n'):
        wire=(f'POST /emtp/hello HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nConnection: close\r\n'.encode()+framing+b'\r\n'+(b'2\r\n{}\r\n0\r\n\r\n' if b'chunked' in framing else b'{}'))
        with socket.create_connection(('127.0.0.1',port),timeout=3) as tcp:
            with ctx.wrap_socket(tcp,server_hostname='localhost') as tls:
                tls.settimeout(4);tls.sendall(wire);first=tls.recv(4096).split(b'\r\n',1)[0]
                assert first.startswith((b'HTTP/1.1 400',b'HTTP/1.1 501',b'HTTP/1.0 400')), ('ambiguous framing',first)
def wait(url,ctx,proc):
    for _ in range(120):
        if proc.poll() is not None:raise RuntimeError('process exited: '+str(proc.returncode))
        try:
            if status(url,ctx)==200:return
        except OSError:pass
        time.sleep(.05)
    raise RuntimeError('startup failed')
def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=12)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
with tempfile.TemporaryDirectory(prefix='emtp-proxy-') as td:
    tmp=pathlib.Path(td);tmp.chmod(0o755);cert=tmp/'cert.pem';key=tmp/'key.pem';exe=tmp/'emtp'
    run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    run(['go','build','-o',str(exe),'./cmd/emtp'],cwd=root)
    ctx=ssl.create_default_context(cafile=str(cert))
    # Dedicated client CA, valid and wrong-SAN client certificates.
    ca=tmp/'client-ca.pem';cak=tmp/'client-ca.key';ck=tmp/'proxy-client.key';cc=tmp/'proxy-client.pem';badk=tmp/'wrong-client.key';badc=tmp/'wrong-client.pem'
    run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=EMTP Test Proxy CA','-keyout',str(cak),'-out',str(ca)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for cname,cfile,kfile in [('proxy.test',cc,ck),('wrong.test',badc,badk)]:
        csr=tmp/(cname+'.csr');ext=tmp/(cname+'.ext');ext.write_text('subjectAltName=DNS:'+cname+'\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n')
        run(['openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN='+cname,'-keyout',str(kfile),'-out',str(csr)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        run(['openssl','x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(cak),'-CAcreateserial','-days','1','-extfile',str(ext),'-out',str(cfile)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    combined=tmp/'proxy-machine.pem';traditional=tmp/'proxy-client-traditional.key'
    run(['openssl','ec','-in',str(ck),'-out',str(traditional)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    combined.write_bytes(cc.read_bytes()+traditional.read_bytes());combined.chmod(0o600)
    for name in ('nginx','apache'):
        public,backend=port(),port();origin=f'https://localhost:{public}';token=secrets.token_urlsafe(32);psk=secrets.token_urlsafe(32)
        tokenfile=tmp/'token';tokenfile.write_text(token);tokenfile.chmod(0o600)
        env=os.environ.copy();env.pop('EMTP_PROXY_TOKEN',None);env.update(EMTP_ORIGIN=origin,NODE_EXTRA_CA_CERTS=str(cert),EMTP_PSK=psk)
        for mode, backend_tls, mtls in ([('peer',True,True)] if '--load' in sys.argv else [('pq',True,True)] if '--pq' in sys.argv else [('psk',False,False),('classical',False,False),('peer',False,False),('peer',True,False),('peer',True,True)]):
            e=env.copy();args=[str(exe),'-addr',f'127.0.0.1:{backend}','-origin',origin,'-ingress','proxy','-proxy-token-file',str(tokenfile)]
            if mode=='classical':e.pop('EMTP_PSK');args.append('-allow-classical')
            if mode in ('peer','pq'):
                e.pop('EMTP_PSK');e.update(EMTP_TEST_PEER_SECRET=psk,EMTP_CREDENTIAL_ID='device-a');creds=tmp/'credentials.json';creds.write_text(json.dumps([{'id':'device-a','principal':'account-a','secret':psk}]));creds.chmod(0o600);args.extend(['-credentials-file',str(creds)])
                if mode=='pq':args.append('-require-pq');e.update(EMTP_TEST_PQ='1',EMTP_TEST_WASM='1')
            if '--load' in sys.argv:args.extend(['-record-per-ip','12000'])
            if backend_tls:args.extend(['-cert',str(cert),'-key',str(key)])
            if mtls:args.extend(['-backend-client-ca',str(ca),'-backend-client-name','proxy.test'])
            go=subprocess.Popen(args,env=e,stdout=subprocess.DEVNULL);proxy=None
            try:
                conf=tmp/(name+'.conf');inc=tmp/(name+'-token.conf')
                if name=='nginx':
                    inc.write_text(f'proxy_set_header X-EMTP-Proxy-Token "{token}";\n');inc.chmod(0o600)
                    up=tmp/'up.inc';up.write_text((root/'deploy/nginx/emtp-upstream.inc').read_text().replace('127.0.0.1:8080',f'127.0.0.1:{backend}').replace('/etc/nginx/emtp-token.inc',str(inc)))
                    if backend_tls:
                        up.write_text(up.read_text().replace('proxy_pass http:', 'proxy_pass https:')+f'\nproxy_ssl_server_name on;\nproxy_ssl_name localhost;\nproxy_ssl_verify on;\nproxy_ssl_trusted_certificate {cert};\nproxy_ssl_protocols TLSv1.3;\n')
                    if mtls:up.write_text(up.read_text()+f'\nproxy_ssl_certificate {cc};\nproxy_ssl_certificate_key {ck};\n')
                    v=(root/'deploy/nginx/emtp.conf').read_text().replace('listen 443 ssl','listen 127.0.0.1:'+str(public)+' ssl').replace('secure.example.com','localhost').replace('/etc/emtp/tls/fullchain.pem',str(cert)).replace('/etc/emtp/tls/privkey.pem',str(key)).replace('/etc/nginx/emtp-upstream.inc',str(up))
                    conf.write_text(f'pid {tmp}/nginx.pid;\nerror_log {tmp}/nginx-error.log warn;\nworker_processes 1;\nevents {{worker_connections 128;}}\nhttp {{\n{v}\n}}\n')
                    run(['nginx','-t','-c',str(conf),'-p',str(tmp)])
                    proxy=subprocess.Popen(['nginx','-c',str(conf),'-p',str(tmp),'-g','daemon off;'])
                else:
                    inc.write_text(f'RequestHeader set X-EMTP-Proxy-Token "{token}"\n');inc.chmod(0o600)
                    v=(root/'deploy/apache/emtp.conf').read_text().replace('*:443',f'127.0.0.1:{public}').replace('secure.example.com','localhost').replace('/etc/emtp/tls/fullchain.pem',str(cert)).replace('/etc/emtp/tls/privkey.pem',str(key)).replace('/etc/apache2/emtp-token.conf',str(inc)).replace('127.0.0.1:8080',f'127.0.0.1:{backend}')
                    if backend_tls:
                        v=v.replace('http://127.0.0.1:', 'https://localhost:').replace('    ProxyRequests Off', f'    SSLProxyEngine On\n    SSLProxyVerify require\n    SSLProxyCheckPeerName On\n    SSLProxyCACertificateFile {cert}\n    SSLProxyProtocol -all +TLSv1.3\n    ProxyRequests Off')
                    if mtls:v=v.replace('    SSLProxyEngine On',f'    SSLProxyEngine On\n    SSLProxyMachineCertificateFile {combined}')
                    mods='mpm_event authz_core ssl socache_shmcb proxy proxy_http headers reqtimeout'.split()
                    conf.write_text(f'ServerRoot "{tmp}"\nPidFile "{tmp}/apache.pid"\nListen 127.0.0.1:{public}\nServerName localhost\nErrorLog "{tmp}/apache-error.log"\nLogLevel warn\n'+''.join(f'LoadModule {m}_module /usr/lib/apache2/modules/mod_{m}.so\n' for m in mods)+('User www-data\nGroup www-data\n' if os.geteuid()==0 else '')+v)
                    run(['apache2','-t','-f',str(conf)])
                    proxy=subprocess.Popen(['apache2','-f',str(conf),'-DFOREGROUND'])
                wait(origin,ctx,proxy)
                if '--load' in sys.argv:
                    print('LOAD '+name,flush=True);run(['node',str(root/'tests/load.mjs')],env=e,timeout=180);continue
                e['EMTP_SPOOF_PROXY_HEADERS']='1'
                run(['node',str(root/'tests/webcrypto.mjs')],env=e,timeout=30)
                headers={'Host':f'localhost:{public}','Origin':origin,'Content-Type':'application/json','X-Forwarded-Proto':'https','X-EMTP-Client-IP':'192.0.2.77'}
                backend_url=f'https://localhost:{backend}' if backend_tls else f'http://127.0.0.1:{backend}'
                backend_ctx=ctx if backend_tls else None
                if mtls:
                    for bad in (ctx,ssl.create_default_context(cafile=str(cert))):
                        if bad is not ctx:bad.load_cert_chain(str(badc),str(badk))
                        try:status(backend_url+'/',bad,headers)
                        except (OSError,ssl.SSLError):pass
                        else:raise AssertionError('missing/wrong client certificate accepted')
                    backend_ctx=ssl.create_default_context(cafile=str(cert));backend_ctx.load_cert_chain(str(cc),str(ck))
                assert status(backend_url+'/emtp/hello',ctx=backend_ctx,headers=headers,data=b'{}')==403,'direct backend bypass'
                assert status(backend_url+'/',ctx=backend_ctx,headers=headers)==403,'direct SDK bypass'
                headers['X-EMTP-Proxy-Token']='A'*43
                backend_url=f'https://localhost:{backend}' if backend_tls else f'http://127.0.0.1:{backend}'
                assert status(backend_url+'/emtp/hello',ctx=backend_ctx,headers=headers,data=b'{}')==403,'forged proxy token'
                assert status(origin+'/emtp/hello',ctx,{'Origin':'https://evil.test','Content-Type':'application/json'},b'{}')==403,'cross origin'
                assert status(origin+'/emtp/hello',ctx,{'Origin':origin,'Content-Type':'application/json'},b'x'*4097)==413,'oversize'
                malformed_http(origin,ctx,public)
                print(f"PASS {name} {mode} backend={'mTLS' if mtls else 'TLS' if backend_tls else 'HTTP'}: TLS edge, header overwrite, backend bypass rejected, origin and size checks",flush=True)
            except Exception:
                for log in tmp.glob('*error.log'):print(log.read_text()[-4000:],file=sys.stderr)
                raise
            finally:stop(proxy);stop(go)
