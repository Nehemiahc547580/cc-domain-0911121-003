import argparse,hashlib,hmac,json,time,urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def headers(raw,secret,timestamp,key_id):
    signed=str(timestamp).encode()+b'.'+raw
    return {'Content-Type':'application/json','X-Key-Id':key_id,'X-Sent-At':str(timestamp),'X-Signature':hmac.new(secret,signed,hashlib.sha256).hexdigest()}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('url');p.add_argument('--key',required=True);p.add_argument('--key-id',default='demo');p.add_argument('--timestamp',type=int,default=int(time.time()));a=p.parse_args()
    raw=(ROOT/'fixtures/notification.json').read_bytes()
    request=urllib.request.Request(a.url,data=raw,headers=headers(raw,a.key.encode(),a.timestamp,a.key_id))
    with urllib.request.urlopen(request,timeout=10) as response:print(response.status,response.read().decode())
