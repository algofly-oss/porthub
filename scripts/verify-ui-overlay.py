import gzip,hashlib,http.client,re,socket,sys,tarfile,urllib.parse
archive,endpoint=sys.argv[1:]
class UnixHTTP(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(15);self.sock.connect(endpoint)
def connection():
 if endpoint.startswith('https://'):
  u=urllib.parse.urlsplit(endpoint);return http.client.HTTPSConnection(u.hostname,u.port or 443,timeout=20)
 return UnixHTTP('localhost',timeout=15)
def get(path):
 bodies=[]
 for encoding in ['identity','gzip']:
  c=connection()
  try:
   c.request('GET',path,headers={'Accept-Encoding':encoding,'User-Agent':'PortHub-Verification/1.0'})
   r=c.getresponse();b=r.read();assert r.status==200,(path,r.status)
   if r.getheader('Content-Encoding')=='gzip':b=gzip.decompress(b)
   bodies.append(b)
  finally:c.close()
 assert bodies[0]==bodies[1],f'{path}: compressed asset is stale'
 return bodies[0]
with tarfile.open(archive) as t:
 members=[m for m in t.getmembers() if m.isfile()]
 assets=[];runtime=None;terminal=None
 home=next(m for m in members if m.name.removeprefix('./')=='home.html')
 page=get('/home')
 # Cloudflare adds its analytics script to public HTML after the origin response.
 if endpoint.startswith('https://'):
  page=re.sub(rb'<script[^>]*src="https://static\.cloudflareinsights\.com/beacon\.min\.js[^"]*"[^>]*></script>\n?',b'',page)
 assert page==t.extractfile(home).read(),'Home does not match the exported page'
 for m in members:
  if not (m.name.endswith('.js') or m.name.endswith('.css')):continue
  b=t.extractfile(m).read()
  if re.search(r'/webpack-[a-f0-9]+\.js$',m.name):runtime='/'+m.name.removeprefix('./');assets.append((runtime,b))
  elif m.name.endswith('.css'):assets.append(('/'+m.name.removeprefix('./'),b))
  elif b'application/x-porthub-tab' in b:terminal='/'+m.name.removeprefix('./');assets.append((terminal,b))
 assert runtime and terminal,'Expected terminal/runtime assets missing'
 assert runtime.encode() in get('/home'),'Home still references an older runtime'
 for path,expected in assets:
  assert hashlib.sha256(get(path)).digest()==hashlib.sha256(expected).digest(),path
  print('VERIFIED',path)
