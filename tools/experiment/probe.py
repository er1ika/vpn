import asyncio, base64, collections, os, socket, ssl, struct, sys, time, json, urllib.request
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
UA="Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/143.0 Safari/537.36"
def out(title, lines):
    text="\n".join(lines); parts=[]
    while text: 
        cut=text[:3600]; 
        if len(text)>3600: cut=cut[:cut.rfind("\n")]
        parts.append(cut); text=text[len(cut):].lstrip("\n")
    for i,p in enumerate(parts): print("::notice title=%s %d::%s"%(title,i,p.replace("%","%25").replace("\n","%0A")),flush=True)
def quiz(dc):
    while True:
        h=bytearray(os.urandom(64))
        if h[0] not in (0xef,0xee,0xdd,0x16) and h[4:8]!=b"\0"*4: break
    h[56:60]=b"\xef"*4; h[60:62]=struct.pack("<h",dc)
    e=Cipher(algorithms.AES(bytes(h[8:40])),modes.CTR(bytes(h[40:56]))).encryptor()
    r=bytes(h[8:56])[::-1]; d=Cipher(algorithms.AES(r[:32]),modes.CTR(r[32:])).decryptor()
    c=e.update(bytes(h)); head=bytes(h[:56])+c[56:]
    nonce=os.urandom(16)
    m=b"\0"*8+struct.pack("<qi",int(time.time())<<32,20)+struct.pack("<I",0xbe7e8ef1)+nonce
    return head, e.update(bytes([len(m)//4])+m), d, nonce
def frame(b):
    k=os.urandom(4); n=len(b); return bytes([0x82,0x80|n])+k+bytes(x^k[i&3] for i,x in enumerate(b))
def ctx(verify=True):
    c=ssl.create_default_context()
    if not verify: c.check_hostname=False; c.verify_mode=ssl.CERT_NONE
    return c
async def ws(ip,host,dc=0,tls=True,port=None,tries=1,sni=None,hosthdr=None):
    port=port or (443 if tls else 80); w=None
    try:
        t=time.time()
        r,w=await asyncio.wait_for(asyncio.open_connection(ip,port,ssl=ctx() if tls else None,server_hostname=(sni or host) if tls else None),6)
        codes=[]
        for _ in range(tries):
            w.write(("GET /apiws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: https://web.telegram.org\r\nUser-Agent: %s\r\n\r\n"%(hosthdr or host,base64.b64encode(os.urandom(16)).decode(),UA)).encode())
            h=(await asyncio.wait_for(r.readuntil(b"\r\n\r\n"),6)).decode("latin1"); code=h.split()[1]; codes.append(code)
            if code=="101": break
            low=h.lower()
            if "content-length:" in low: await r.readexactly(int(low.split("content-length:")[1].split()[0]))
            elif "chunked" in low: await asyncio.wait_for(r.readuntil(b"0\r\n\r\n"),6)
            if "connection: close" in low: break
        if codes[-1]!="101": return "/".join(codes)
        head,q,d,nonce=quiz(dc); w.write(frame(head)+frame(q))
        b=b""
        while len(b)<43: 
            x=await asyncio.wait_for(r.read(4096),6)
            if not x: return "/".join(codes)+" closed"
            b+=x
        p=d.update(b[2:]); ok=p[21:25]==b"\x63\x24\x16\x05" and p[25:41]==nonce
        return "/".join(codes)+(" OK" if ok else " BAD "+p[:8].hex())
    except Exception as e: return type(e).__name__+(" "+str(e)[:60] if "Cert" in type(e).__name__ or "SSL" in type(e).__name__ else "")
    finally:
        if w: w.close()
async def raw(ip,port,dc):
    try:
        r,w=await asyncio.wait_for(asyncio.open_connection(ip,port),5)
        head,q,d,nonce=quiz(dc); w.write(head+q); b=await asyncio.wait_for(r.read(4096),6); w.close()
        p=d.update(b); return "OK" if p[21:25]==b"\x63\x24\x16\x05" else "BAD %d"%len(b)
    except Exception as e: return type(e).__name__
async def fronts():
    L=[]
    T=[("149.154.174.100","kws1"),("149.154.174.200","zws1"),("149.154.175.209","pluto"),("149.154.174.100","kws3"),("149.154.174.200","zws3"),("149.154.175.209","aurora"),
       ("149.154.167.220","kws2"),("149.154.167.99","kws2"),("149.154.167.220","kws4"),("149.154.167.99","kws4"),("149.154.167.220","zws2"),("149.154.167.220","venus"),("149.154.167.220","zws4"),("149.154.167.220","vesta"),
       ("149.154.170.100","kws5"),("149.154.170.200","zws5"),("149.154.170.96","flora")]
    for ip,n in T:
        h=n+".web.telegram.org"; L.append(f"{ip} {n}: tls {await ws(ip,h)} | -1 {await ws(ip,n+'-1.web.telegram.org')} | :80 {await ws(ip,h,tls=False)}")
    for d in range(1,6): L.append(f"170.100 kws{d}: {await ws('149.154.170.100',f'kws{d}.web.telegram.org')} :80 {await ws('149.154.170.100',f'kws{d}.web.telegram.org',tls=False)}")
    for ip in "149.154.175.50 149.154.167.51 149.154.175.100 149.154.167.91 149.154.171.5 91.105.192.100 149.154.167.220 95.161.76.100 149.154.167.222 149.154.166.120".split():
        L.append(f"native {ip}: 443 {await raw(ip,443,0)} 5222 {await raw(ip,5222,0)} 80 {await raw(ip,80,0)} ws80 {await ws(ip,ip,tls=False)}")
    for n in ["kws1","kws2","kws3","kws4","kws5","zws1","zws5","web"]:
        h=(n+"." if n!="web" else "")+"web.telegram.org"; 
        for f in (socket.AF_INET,socket.AF_INET6):
            try: L.append(f"{h} {sorted({a[4][0] for a in socket.getaddrinfo(h,443,f)})}")
            except Exception as e: L.append(f"{h} {e}")
    out("fronts",L)
async def spares():
    names=[]
    for line in open(sys.argv[2]):
        n=line.strip()[:-4]; names.append("".join(chr(97+(ord(c)-97-len(n))%26) for c in n)+".co.uk") if n else None
    L=[]; good=None
    async def one(n):
        res=[]
        for tls in (True,False):
            a=await asyncio.gather(*[ws(f"kws{dc}.{n}",f"kws{dc}.{n}",dc,tls,tries=4) for dc in (1,2,3,4,5,203)])
            res.append(("tls " if tls else "http ")+", ".join(a))
        ips=sorted({a[4][0] for a in socket.getaddrinfo("kws2."+n,443,socket.AF_INET)}); return n[:4]+".. "+" ".join(ips)+"\n   "+"\n   ".join(res)
    for i in range(0,len(names),4): L+=await asyncio.gather(*[one(n) for n in names[i:i+4]],return_exceptions=True)
    out("spares",[str(x) for x in L])
    L=[]
    for ip in "104.16.0.1 104.16.132.229 104.17.10.10 104.18.20.20 104.19.30.30 104.20.5.5 104.21.40.40 104.24.7.7 104.26.3.3 104.27.9.9 172.64.80.1 172.66.40.40 172.67.50.50 188.114.96.1 188.114.97.3 188.114.98.224 188.114.99.224 162.159.128.233 162.159.36.1 141.101.90.1 190.93.240.1 198.41.200.10 108.162.192.1 173.245.48.10 103.21.244.10 197.234.240.5 131.0.72.5 1.1.1.1".split():
        a=[]
        for n in names[:3]: a.append(await ws(ip,"kws2."+n,2,True,tries=3)+" / "+await ws(ip,"kws2."+n,2,False,tries=3))
        L.append(ip+": "+"; ".join(a))
    out("cfips",L)
async def http(ip,host,path="/"):
    try:
        r,w=await asyncio.wait_for(asyncio.open_connection(ip,443,ssl=ctx(),server_hostname=host),6)
        w.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
        h=await asyncio.wait_for(r.read(600),8); w.close(); s=h.decode("latin1").split("\r\n"); loc=[x for x in s if x.lower().startswith("location")]
        return s[0].split()[1]+(" "+loc[0][:60] if loc else "")
    except Exception as e: return type(e).__name__+(" "+str(e)[-60:] if "Cert" in type(e).__name__ else "")
async def hosts():
    L=[]
    for line in open(sys.argv[3]):
        p=line.split()
        if len(p)<2 or p[0].startswith("#"): continue
        try: dns=sorted({a[4][0] for a in socket.getaddrinfo(p[1],443,socket.AF_INET)})
        except Exception as e: dns=["-"]
        L.append(f"{p[1]} hosts {p[0]}: {await http(p[0],p[1])} | dns {','.join(dns[:3])}: {await http(dns[0],p[1]) if dns[0]!='-' else ''}")
    out("hosts",L)
def doh(url,name):
    q=struct.pack(">HHHHHH",0,256,1,0,0,0)+b"".join(bytes([len(x)])+x.encode() for x in name.split("."))+b"\0\0\1\0\1"
    req=urllib.request.Request(url,data=q,headers={"content-type":"application/dns-message","accept":"application/dns-message","user-agent":UA})
    r=urllib.request.urlopen(req,timeout=8).read(); n=struct.unpack(">H",r[6:8])[0]; i=12+len(q)-12; a=[]
    for _ in range(n):
        while True:
            if r[i]>=192: i+=2; break
            if r[i]==0: i+=1; break
            i+=1+r[i]
        t,_,ttl,l=struct.unpack(">HHIH",r[i:i+10]); i+=10
        if t==1: a.append(socket.inet_ntoa(r[i:i+4]))
        i+=l
    return a
async def geo():
    prov=["https://dns.zapret.moe/dns-query","https://geohide.ru/dns-query","https://eu.geohide.ru/dns-query","https://us.geohide.ru/dns-query","https://dns.malw.link/dns-query","https://dns.comss.one/dns-query","https://dns.astronia.space/dns-query","https://dns.dagami.ru/dns-query","https://dns.google/dns-query"]
    names="chatgpt.com ab.chatgpt.com auth.openai.com claude.ai gemini.google.com aistudio.google.com notebooklm.google.com grok.com copilot.microsoft.com www.spotify.com api.spotify.com gql.twitch.tv www.notion.so www.deepl.com elevenlabs.io www.jetbrains.com www.canva.com soundcloud.com www.tiktok.com www.instagram.com x.com www.netflix.com discord.com www.intel.com web.archive.org".split()
    for u in prov:
        L=[]
        host=u.split("/")[2]
        try: L.append("ip "+",".join(sorted({a[4][0] for a in socket.getaddrinfo(host,443,socket.AF_INET)})))
        except Exception as e: L.append("ip "+str(e))
        async def one(n):
            try: a=await asyncio.to_thread(doh,u,n)
            except Exception as e: return n+": "+type(e).__name__+" "+str(e)[:50]
            return n+": "+",".join(a[:2])+" "+(await http(a[0],n) if a else "")
        L+=await asyncio.gather(*[one(n) for n in names]); out("geo "+host,L)
async def config():
    from telethon import TelegramClient, functions
    from telethon.sessions import MemorySession
    c=TelegramClient(MemorySession(),1,"0"*32); await c.connect(); r=await c(functions.help.GetConfigRequest())
    L=[f"dc{o.id} {o.ip_address}:{o.port} "+" ".join(k for k in ("ipv6","media_only","tcpo_only","cdn","static","this_port_only") if getattr(o,k))+(" secret %d %s"%(len(o.secret),o.secret[:1].hex()) if o.secret else "") for o in r.dc_options]
    out("config",L+["this_dc %d txt %s"%(r.this_dc,r.dc_txt_domain_name)])
    try:
        cdn=await c(functions.help.GetCdnConfigRequest()); out("cdn",[str(k.dc_id) for k in cdn.public_keys])
    except Exception as e: out("cdn",[repr(e)])
asyncio.run(globals()[sys.argv[1]]())
