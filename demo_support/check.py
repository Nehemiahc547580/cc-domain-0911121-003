import hashlib,hmac,json
from sender import ROOT,headers
raw=(ROOT/'fixtures/notification.json').read_bytes();secret=b'local-synthetic-secret'
h=headers(raw,secret,1700000000,'demo')
assert h['X-Signature']==hmac.new(secret,b'1700000000.'+raw,hashlib.sha256).hexdigest()
assert headers(raw+b' ',secret,1700000000,'demo')['X-Signature']!=h['X-Signature']
assert len(json.loads(raw)['events'])==4
print('通知发送格式、字节敏感签名及混合事件样本检查通过')
