import hashlib,hmac,json,sys,tempfile,threading,time,urllib.error,urllib.request
from pathlib import Path
from sender import ROOT,headers
sys.path.insert(0,str(ROOT))
from registry_bridge.feeds import notify
from registry_bridge.ledger import issuers
from registry_bridge.ledger.storage import Store
from registry_bridge.server import NotificationServer

raw=(ROOT/'fixtures/notification.json').read_bytes();secret=b'local-synthetic-secret'
h=headers(raw,secret,1700000000,'demo')
assert h['X-Signature']==hmac.new(secret,b'1700000000.'+raw,hashlib.sha256).hexdigest()
assert headers(raw+b' ',secret,1700000000,'demo')['X-Signature']!=h['X-Signature']
assert len(json.loads(raw)['events'])==4

def post(url,payload,timestamp):
    request=urllib.request.Request(url,data=payload,headers=headers(payload,secret,timestamp,'demo'))
    try:
        with urllib.request.urlopen(request,timeout=10) as response:
            return response.status,json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code,json.loads(exc.read().decode())

temp=tempfile.TemporaryDirectory();path=Path(temp.name)/'ledger.db'
store=Store(path,check_same_thread=False)
try:
    for name in ('north','south'):issuers.add(store,name,f'Synthetic {name.title()}')
    notify.add_key(store,'demo','exchange','local-synthetic-secret')
    server=NotificationServer(('127.0.0.1',0),store)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    base=f'http://127.0.0.1:{server.server_address[1]}'
    try:
        status,reply=post(base+'/notifications',raw,int(time.time()))
        assert status==200 and reply['ok'],reply
        result=reply['result']
        assert [item['status'] for item in result['items']]==['accepted','accepted','accepted','rejected']
        assert [item['disposition'] for item in result['items']]==['applied','applied','applied','rejected']
        with urllib.request.urlopen(base+'/receipts/exchange/notice-001',timeout=10) as response:
            receipt=json.loads(response.read().decode())['result']
        assert receipt['content_sha256']==result['content_sha256']
        assert receipt['items']==result['items']
        status,again=post(base+'/notifications',raw,int(time.time())+1)
        assert status==200 and again['result']['reused'] is True
        assert again['result']['content_sha256']==result['content_sha256']
        altered=json.loads(raw.decode())
        altered['events'][0]['payload']['title']='Altered synthetic title'
        other=json.dumps(altered,ensure_ascii=False).encode()
        status,conflict=post(base+'/notifications',other,int(time.time()))
        assert status==409 and conflict['error']['code']=='conflict'
        assert store.scalar('SELECT COUNT(*) FROM notification_requests')==1
        assert store.scalar('SELECT COUNT(*) FROM notification_request_conflicts')==1
    finally:
        server.shutdown();server.server_close();thread.join(timeout=5)
    store.close()
    store=Store(path)
    restored=notify.receipt(store,'exchange','notice-001')
    assert restored['items']==receipt['items']
    assert restored['content_sha256']==receipt['content_sha256']
finally:
    store.close();temp.cleanup()
print('通知发送格式、字节敏感签名、接收回执、补发复用、同号冲突与重启一致性检查通过')
