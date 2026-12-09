"""Real Chromium integration. Requires Python playwright + Chromium + openssl + Go.
Uses a temporary self-signed cert solely in the isolated test browser."""
import os, sys, json, pathlib, subprocess, tempfile, time, socket, ssl, urllib.request, secrets
from playwright.sync_api import sync_playwright
root=pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    tmp=pathlib.Path(tmp)
    subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(tmp/'key.pem'),'-out',str(tmp/'cert.pem')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    subprocess.run(['go','build','-o',str(tmp/'emtp'),'./cmd/emtp'],cwd=root,check=True)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    origin=f'https://localhost:{port}'
    for mode in (('pq',) if '--pq' in sys.argv else ('classical','psk')):
        secret=secrets.token_urlsafe(32) if mode!='classical' else ''
        env=os.environ.copy();env.pop('EMTP_PSK',None)
        if mode=='psk':env['EMTP_PSK']=secret
        args=[str(tmp/'emtp'),'-addr',f'127.0.0.1:{port}','-origin',origin,'-cert',str(tmp/'cert.pem'),'-key',str(tmp/'key.pem')]
        if not secret:args.append('-allow-classical')
        if mode=='pq':
            creds=tmp/'credentials.json';creds.write_text(json.dumps([{'id':'device-a','principal':'account-a','secret':secret}]));creds.chmod(0o600);args.extend(['-credentials-file',str(creds),'-require-pq'])
        proc=subprocess.Popen(args,env=env,stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen(origin,context=ssl._create_unverified_context(),timeout=.5).close();break
                except OSError:time.sleep(.05)
            else:raise RuntimeError('server startup failed')
            with sync_playwright() as p:
                kind=os.getenv('EMTP_BROWSER','chromium')
                if kind=='chromium':browser=p.chromium.launch(executable_path=os.getenv('CHROMIUM','/usr/bin/chromium'),headless=True,args=['--no-sandbox'])
                elif kind in ('firefox','webkit'):browser=getattr(p,kind).launch(headless=True)
                else:raise RuntimeError('unsupported browser test selection')
                ctx=browser.new_context(ignore_https_errors=True)
                page=ctx.new_page();page.goto(origin)
                if mode=='pq':page.locator('#credential').fill('device-a');page.locator('#pq').check()
                if secret:page.locator('#secret').fill(secret)
                else:page.locator('#classical').check()
                page.locator('#connect').click();page.wait_for_function("document.querySelector('#output').textContent==='Connected'")
                cookies=ctx.cookies();cookie=next(c for c in cookies if c['name']=='__Host-emtp');assert cookie['httpOnly'] and cookie['secure'] and cookie['sameSite']=='Strict'
                assert '__Host-emtp' not in page.evaluate('document.cookie')
                other=ctx.new_page();other.goto(origin)
                if mode=='pq':other.locator('#credential').fill('device-a');other.locator('#pq').check()
                if secret:other.locator('#secret').fill(secret)
                else:other.locator('#classical').check()
                other.locator('#connect').click();other.wait_for_function("document.querySelector('#output').textContent.includes('another tab')");other.close()
                for msg in ['Hello EMTP','नमस्ते नेपाल','second request']:
                    page.locator('#message').fill(msg);page.locator('#send').click();page.wait_for_function('(expected)=>document.querySelector("#output").textContent===expected',arg='200: '+msg)
                page.locator('#close').click();page.wait_for_function("document.querySelector('#output').textContent==='Disconnected'")
                assert not any(c['name']=='__Host-emtp' for c in ctx.cookies())
                if secret:
                    page.locator('#secret').fill(secrets.token_urlsafe(32));page.locator('#connect').click();page.wait_for_function("document.querySelector('#output').textContent.includes('EMTP rejected: 401')")
                browser.close()
            print(f'PASS {kind} {mode}: handshake, cookie flags, Unicode and repeated records, close'+(', wrong PSK rejected' if secret else ''))
        finally:
            proc.terminate();proc.wait(timeout=15)
