# ftps_policy — 可在线轮换的 FTPS 双向认证策略

在 pyftpdlib 显式 FTPS 之上提供**按监听端点独立管理、可在原进程内原子
轮换**的双向 TLS 策略。每个端点拥有自己的服务端证书链、私钥和受信设备
证书签发机构；设备仍用原有 FTP 账号（USER/PASS）登录。轮换失败时旧策略
继续服务，同一进程里的其他端点完全不受影响。

本包只用 Python 标准库 `ssl` 实现非阻塞 TLS 层（不依赖 pyOpenSSL），
FTP 协议解释、被动模式、数据通道与事件循环全部复用工作区中的
`pyftpdlib` 源码（2.2.1）。

## 它保证什么

| 需求 | 实现位置 |
| --- | --- |
| 每个端点独立的证书链/私钥/受信设备 CA | `policy.PolicySpec` / `FtpsPolicy`，每代策略一个私有 `ssl.SSLContext` |
| 原进程内为指定端点换整套策略，并明确知道何时换好 | `PolicyRegistry.apply_spec()` 原子发布代际；HTTP `POST /endpoints/<id>/policy` 同步返回新 generation 与指纹 |
| 证书/私钥不匹配、信任材料无效 → 报告失败、旧策略继续 | 先构建并校验新 context（`load_cert_chain` 校验密钥匹配，`load_verify_locations` 校验 CA），成功后才换引用；失败抛 `PolicyError` / HTTP 422，活动代际不变 |
| 同进程另一端点保持自己的策略 | 一个 `PolicyStation` 共享一个 pyftpdlib `IOLoop`，挂多个 `PolicyFTPServer`，registry 按 endpoint id 分槽 |
| 换证完成后才发 `AUTH TLS` 的连接用新策略（含先收到欢迎、后发 AUTH 的连接） | `PolicyControlHandler.ftp_AUTH` 在处理 AUTH 的当下从 registry 取**当前已提交**策略；连接对象不缓存旧的类级 context |
| 新策略不再信任的设备不能用旧 TLS 会话恢复信息登录 | 每代策略新建 `SSLContext`（独立 OpenSSL 会话缓存）并设置 `OP_NO_TICKET`；轮换后旧会话票据/ID 无法在新 context 恢复，必走完整 mTLS 握手与新 CA 校验 |
| 换证前已认证的旧控制连接完成在途上传，并在同一控制连接上新开受保护数据连接取件 | 控制连接在 AUTH 时把所选 `FtpsPolicy` 固定到 `self._tls_policy`；`PolicyDataHandler` 一律使用该固定代际的 context，不读端点当前策略 |
| 只信任旧服务端证书的合法旧会话继续工作 | 旧控制连接的新数据连接仍由旧策略 context 出示旧证书链；客户端信任旧 CA/钉旧证书即可 |
| 数据连接必须属于该控制连接已认证设备；同 CA 的另一设备不能代传/代取 | 控制 TLS 握手后记录设备证书 SHA-256；每个数据 TLS 握手后比对证书指纹，不一致回 `522` 并关闭数据通道 |
| 数据认证失败时已有文件原样保留，合法设备可在原控制连接重试 | STOR 的目标文件**延迟到数据 TLS 握手 + 指纹绑定都通过后才打开/截断**；失败路径不触碰目标文件，控制连接保持可用，`522` 作为该传输的失败应答 |
| 被动模式显式 FTPS、两端字节一致、进程不重启 | 验收脚本 `tests/test_acceptance.py` 以独立子进程启动双端点，覆盖全部上述场景并逐字节/ SHA-256 核对 |

## 目录

```
ftps_policy/
  policy.py     PolicySpec / FtpsPolicy（校验+SSLContext）/ PolicyRegistry（代际原子轮换）
  tls_mixin.py  基于标准库 ssl 的非阻塞握手与 send/recv 混入
  handlers.py   PolicyControlHandler / PolicyDataHandler（AUTH 选策略、设备指纹绑定、
                STOR 延迟打开、522 失败语义）
  admin.py      本地管理 HTTP（Bearer token）：状态 / 轮换 / 预校验
  station.py    PolicyStation：单进程多端点、共享 IOLoop、配置加载、CLI main()
  certlab.py    用 openssl CLI 生成 CA/服务端/设备证书与指纹工具（测试与运维用）
  server.py     `python -m ftps_policy.server` 入口
  examples/     make_demo_pki.py（演示 PKI + 配置生成）、station.json
  tests/
    _run_station.py        python -I 下的可信启动垫片
    test_acceptance.py     76 项端到端验收（独立进程 + 双端点 + 真实证书）
```

## 快速开始

```bash
# 1) 生成演示 PKI（A 端点有 old/new 两代，B 端点独立；需要 openssl）
python3 /workspace/ftps_policy/examples/make_demo_pki.py

# 2) 启动双端点站（A:21211 旧策略，B:21212 自己的策略；管理口 8091）
cd /workspace
python3 -m ftps_policy.server --config ftps_policy/examples/station.generated.json
```

客户端（Python 标准库 `ftplib`，mTLS）：

```python
import ssl, io, ftplib

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.load_verify_locations(cafile="ftps_policy/examples/pki/a-old/ca-srv.crt")  # 信任服务端 CA
ctx.load_cert_chain(".../a-old/dev-a1.crt", ".../a-old/dev-a1.key")           # 设备证书

ftp = ftplib.FTP_TLS(context=ctx, timeout=30)
ftp.connect("127.0.0.1", 21211)
ftp.login("device-a", "pw-a")   # 既有 FTP 账号；AUTH TLS 在 login 内完成
ftp.prot_p()                    # PBSZ 0 + PROT P：数据连接也走 TLS
ftp.voidcmd("TYPE I")
ftp.storbinary("STOR board.bin", open("board.bin", "rb"))
data = b""
ftp.retrbinary("RETR board.bin", lambda chunk: globals().__setitem__("data", data + chunk))
```

## 配置文件

```json
{
  "admin": {"host": "127.0.0.1", "port": 8091, "token": "change-me"},
  "endpoints": [
    {
      "id": "ep-a",
      "host": "127.0.0.1",
      "port": 21211,
      "root": "/srv/ep-a",
      "users": [{"name": "device-a", "password": "pw-a", "perm": "elradfmwMT"}],
      "passive_lo": 32000,
      "passive_hi": 32063,
      "require_control_tls": true,
      "require_data_tls": true,
      "policy": {
        "cert_chain": "/etc/ftps/ep-a/server-chain.pem",
        "private_key": "/etc/ftps/ep-a/server.key",
        "trusted_ca": "/etc/ftps/ep-a/dev-ca.pem",
        "require_client_cert": true,
        "min_tls_version": "TLSv1_2"
      }
    },
    { "id": "ep-b", "...": "另一个完全独立的端点" }
  ]
}
```

策略材料也支持内联 PEM（`cert_chain_pem` / `private_key_pem` /
`trusted_ca_pem`），路径相对于配置文件目录解析。初始策略在进程启动时
强校验，失败则站点直接报错退出（不会半启动）。

## 在线轮换（不重启进程）

HTTP 管理口（Bearer token）：

```bash
# 预校验，不切换
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8091/endpoints/ep-a/policy/validate \
  -d '{"cert_chain":"/new/server-chain.pem","private_key":"/new/server.key",
       "trusted_ca":"/new/dev-ca.pem"}'

# 正式轮换：成功返回 200 + 新 generation；材料无效返回 422，旧策略不动
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8091/endpoints/ep-a/policy \
  -d '{"cert_chain":"/new/server-chain.pem","private_key":"/new/server.key",
       "trusted_ca":"/new/dev-ca-new.pem"}'
# -> {"ok": true, "endpoint": "ep-a", "generation": 2, "previous_generation": 1,
#     "server_cert_fingerprint_sha256": "...", "trusted_ca_fingerprints_sha256": [...]}

curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8091/endpoints/ep-a
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8091/endpoints
```

不匹配的证书/私钥或坏 CA 一律 `422 {"ok": false, "error": "...",
"active_generation": 1}`。`GET /health` 无需 token，供进程探活。

进程内 API（测试或嵌入更大的运维程序时）：

```python
from ftps_policy import PolicyStation, PolicySpec

station = PolicyStation(config_dict, config_dir="/etc/ftps")
station.start_in_thread()          # 或 station.serve_forever() 占主线程

result = station.registry.apply_spec("ep-a", PolicySpec(
    endpoint_id="ep-a",
    cert_chain="/new/server-chain.pem",
    private_key="/new/server.key",
    trusted_ca="/new/dev-ca-new.pem",
))
print(result.generation, result.server_cert_fingerprint)
# 需要阻塞等待某代际生效：
station.registry.wait_for_generation("ep-a", 2, timeout=10)
```

轮换只替换 registry 中的引用；正在服务的连接各自持有旧 `FtpsPolicy`
对象（及其 context），因此旧会话直到关闭都不受影响。

## 运行验收

```bash
cd /workspace/ftps_policy/tests
python3 -I test_acceptance.py
```

套件自动用 openssl 生成两套独立 PKI（A 含 old/new 两代设备 CA 与同 CA
双设备证书、外来 CA；B 独立），在临时目录写配置并以**独立 OS 子进程**
启动双端点站，然后：

1. 两端旧策略基线上传/取件逐字节比对，证书指纹互不相同；
2. B 上同 CA 第二设备对同一控制连接做 rogue STOR/RETR → 522 绑定失败，
   受害文件不变，外来 CA 数据连接 TLS 失败，合法设备同控制连接重试成功；
3. A/B 后台持续循环传输（A 用换证前建立的旧会话），轮换期间零失败；
4. 两次失败注入（新证书配旧私钥 → `KEY_VALUES_MISMATCH`；坏 CA PEM）
   均被拒、generation 不变、新 AUTH 仍拿旧证书；
5. 换证前收到 220 但未 AUTH 的连接在提交后 AUTH：新设备拿到新证书并
   完成登录传输；旧设备证书（新 CA 不再信任）与旧会话恢复材料均被拒；
6. 3 MiB 慢上传在轮换进行中跨越切换，完成后在**同一旧控制连接**上新开
   数据连接取回，字节与 SHA-256 一致；
7. 新会话按新策略登录传输；B 全程 gen=1、证书不变；
8. 磁盘文件长度/SHA-256、双端点存储隔离、进程始终存活、日志无
   traceback。

预期输出结尾：`ALL ACCEPTANCE CHECKS PASSED (76 checks)`。

## 设计说明与边界

* **为什么数据连接要做证书指纹绑定**：被动模式下数据端口由服务端通告，
  同 CA 签发的另一台设备若能连上该端口并完成 mTLS，TLS 层只证明它是
  同一 CA 下的合法设备，不能证明它属于该控制会话；指纹比对把数据通道
  钉死在控制通道实际认证的那张设备证书上。
* **为什么 STOR 要延迟打开文件**：pyftpdlib 原生流程在收到 STOR 时就以
  `wb` 打开目标（立即截断），而数据 TLS 握手在其后才完成；若数据认证
  失败，原文件已被截断。本实现把打开动作移到数据 TLS 建立且绑定校验通过
  之后，失败时目标文件完全不被触碰。
* **会话恢复**：FTP 的控制与每条数据连接是独立 TLS 握手。本实现让每个
  策略代际使用独立 context 并禁用 ticket，使信任范围收紧后旧恢复信息
  无法绕过新 CA；同一代际内的数据连接即便发生恢复，服务端仍会校验并
  比对设备证书指纹。
* **线程模型**：所有 FTP 协议处理在 pyftpdlib 单一 I/O 线程；管理 HTTP
  在独立线程，只做「构建新策略（可失败）+ 原子发布引用」。不要在
  handler 里做阻塞操作。
* 依赖：Python 3.8+（开发与验收在 3.11 + OpenSSL 3.0 验证）、工作区中的
  pyftpdlib（3.11 下使用标准库 asyncore/asynchat；3.12+ 需按 pyftpdlib
  要求安装 `pyasynchat`/`pyasyncore`）；生成测试证书需要 `openssl` CLI。
