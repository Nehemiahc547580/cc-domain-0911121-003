# Registry Bridge 登记交换

这是一个可独立运行的本地业务项目。核心模块保留数据接收、领域规则、持久化记录及查询接口；演练数据均为合成资料，不需要真实账号或外部业务服务。

## 运行环境

Python 3.11 或更新版本，核心业务使用标准库与 SQLite。

Dockerfile 固定运行时版本。首次准备执行 docker build -t local-product .，之后以 docker run --rm --network none local-product 运行完整检查；所有 HTTP 演练只在容器内部回环地址通信。

## 开发与运行

业务测试：
    python -m unittest discover -s tests -v
编译或语法检查：
    python -m compileall -q registry_bridge demo_support
现有业务演示：
    python -m registry_bridge --db :memory: demo --fixture fixtures/demo.json
输入端演练检查：
    python demo_support/check.py
合并运行：
    sh demo_support/verify.sh

通知接收服务（HTTP 回环，请求落盘即返回回执）：
    python -m registry_bridge --db registry.sqlite3 serve --host 127.0.0.1 --port 8070 --window 300
通知回执查询（每条事件可查待前序、已生效或拒收原因）：
    python -m registry_bridge --db registry.sqlite3 call notification.receipt --json '{"source":"exchange","request_id":"notice-001"}'
通知密钥管理（key_id 绑定来源，轮换期最多两把有效钥匙，撤销立即生效）：
    notification.key_add / notification.key_revoke / notification.keys

输入协议、样本与故障开关见 demo_support/协议.md。输入端检查只证明本地来源的约定行为；业务演示展示当前已有功能。调用者可以在独立临时数据目录重复运行，原始样本不会被覆盖。
