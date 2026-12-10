# ftpswitch — 可在线换站的 FTP 入口

## 它解决什么问题

采集仪把一次测量切成多段，用 `REST`/`STOR` 续传到一个 `*.part` 暂存文件，每段
收到 `226` 后再续下一段，最后用 `RNFR`/`RNTO` 改名成交付成品。后端是两台**互相
独立、各自带持久存储的普通 pyftpdlib 文件站**。需求是：

* 两个采集账号走**同一个对外地址**、用各自原有登录信息，现有控制连接不断；
* 长班账号起初走旧站、短班账号走新站，运维能在不停数据的情况下把长班账号迁到
  新站，并拿到一个**可以关停旧站的明确结果**；
* 迁移期间两账号持续并发提交，合法请求零意外失败；
* 一条已经 `REST`+`STOR` 开始、数据连接传了一半被客户端暂停的长班上传，必须
  跨过换站存活：旧站可以真的关掉，剩余字节继续走**同一条数据连接**，最终只收
  到一次成功应答。

## 架构

```
             同一个对外地址 (FTP 2121, 被动模式, TYPE I)
   长班账号 ─┐                              ┌─> 旧站 backend-old (独立存储)
             ├─>  ftpswitch 网关 (单进程)  ┤
   短班账号 ─┘    控制面 + spool + 路由器   └─> 新站 backend-new (独立存储)
                    │
                    └─ 管理 HTTP (8021, Bearer token): 迁移 / 状态 / 热重载
```

网关本身也是一个 pyftpdlib 服务器，但它不把后端当作透明代理，而是：

1. **每个账号在网关本地有一份权威 spool 镜像**（`<work_dir>/spool/<account>`）和
   一份持久状态（`<work_dir>/state/<account>.json`，原子写）。
2. 客户端的每个 `STOR` 先落本地 spool；数据连接干净结束后，网关再用工作线程把这
   一段推到当前路由的后端。**只有后端也确认收下，网关才回 `226`**。
3. 因此「已确认长度」永远等于「客户端收到过 226 的前缀长度」，也是后端真实持有
   的长度。正在接收、尚未结束的那段字节不计入确认长度，`SIZE` 看不到它们。

### 线程模型

* **I/O 循环线程（唯一）**：所有 FTP 会话、`AccountState`、路由表、结果泵定时器。
* **后端工作线程**：执行阻塞式 ftplib 操作，绝不直接改网关状态，只把结果对象丢进
  线程安全队列。
* **管理 HTTP 线程**：通过一个自管道邮箱（`mailbox.LoopMailbox`）把操作投递回
  I/O 线程执行。pyftpdlib 的调度堆不是线程安全的，跨线程 `call_later` 会破坏堆并
  让定时器静默停摆；自管道只在有未读门铃字节时可读，空闲时正常阻塞 epoll。
* 同一账号的后端作业用一把锁串行化，不同账号完全并行。

## 协议语义（强制）

| 规则 | 行为 |
| --- | --- |
| 全新暂存文件 | 必须用普通 `STOR` 开始（`REST 0` 也可） |
| 已有暂存文件 | 只能 `REST <已确认长度>` + `STOR`；标记不符一律 5xx，原字节不变 |
| 越过末尾 / 覆盖前缀 | 返回 FTP 错误，spool 截断回确认前缀，后端不被污染 |
| `SIZE` | 只报已确认长度；接收中的一段不计入 |
| 并发 | 同一账号同一路径同一时刻只允许一笔上传，第二笔收 `450` |
| 改名 | `RNFR` 一个 `.part`，`RNTO` 到不存在且无 `.part` 后缀的名字 |
| 成品 | 改名成功后只读，可 `RETR` 取回完整字节，暂存名消失 |
| BPS 差分发布 | 自定义命令 `BPS <基版成品> <已确认 .part 补丁> <新成品名>`（别名 `BPSPUBLISH`/`BPS1`/`DIFF`/`PATCH`、`SITE BPS`；三参顺序可任意，按记录类型识别角色）；服务端应用 BPS1 并校验三方 CRC32，成功后目标以派生成品可见 |
| BPS 资源约束 | 2 GiB 目标不落整镜像：解析为操作片段，`RETR`/`REST` 流式求值；发布窗口网关+后端新增磁盘分配峰值 ≤ 64 MiB（代表轮实测 ≈ 0.1 MiB） |
| BPS 失败 | 魔数/截断/越界/CRC 错误回 5xx 且目标不可见；补丁接收未确认回 `450`；目标已存在回 550 冲突且保留原内容；失败后同一控制连接可用、可用同一目标名重试 |
| 目标名争用 | RNTO 改名与 BPS 发布共用 I/O 线程上的原子 claim；同一空目标只有一笔成功 |
| 成品在线核验修复 | 管理接口 `POST /repair/<account>?path=<成品>&sha256=<清单摘要>`（`verify_only=1` 只核验）；对 spool 与两台后端分别报 `ok`/`mismatch`/`missing`/`error`；至少一份好副本才修复，且只有三份全部相符才 `complete` |
| 修复原子性 | 回写走同目录临时文件 + 站内整文件回读复算 SHA-256 + 改名；失败保留原文件、绝不报完成；全坏时显式 `failed` 且同一进程可重试 |
| 范围 | 仅被动模式 + 二进制（`TYPE I`）+ 预建目录下的普通文件；拒绝 DELE/MKD/APPE/STOU 等 |
| 路径 | 显式拒绝越出账号家目录的 `..` 路径，而不是静默规范化回根 |

## 在线迁移状态机

`routed → migrating → migrated`（失败可回 `routed`，支持 retry）。

1. `POST /migrate/long?backend=new` 立即返回 `202`，账号进入 `migrating`。
2. 此后该账号**新的后端作业被挂起**，不再落到旧站；已在飞行中的作业自然收敛。
3. 网关把当前确认集合（所有成品 + 所有 `.part` 的已确认前缀）从权威 spool 推到新
   站，逐文件核对长度。迁移副本按「发起迁移时的确认长度」封顶，因此暂停中那段未
   确认的字节不会泄漏进新站。
4. 全部核对通过后，路由指针在 I/O 线程一次性切到新站，挂起的作业放行到新站，状态
   变 `migrated`。
5. `GET /status/long` 返回 `"state": "migrated"` 且带
   `"old_station_safe_to_shut_down": true` —— **这就是允许关停旧站的明确结果**。

### 为什么暂停到一半的上传不阻塞换站

那条数据连接是**客户端 ↔ 网关**的，与后端连接无关。暂停期间网关只是把已到字节缓
在 spool 里，既不发 `226` 也不占后端连接，所以迁移照常进行、旧站照常关停。客户端
随后在同一条数据连接上发完剩余字节并关闭连接，网关在迁移后的新路由上把整段推给
新站，回**一次** `226`。成品字节顺序为：切换前已确认前缀 + 暂停前本段字节 + 恢复
后字节。

### 后端自愈

普通分段上传走「先比对后端 `SIZE`，匹配才 `REST` 续传，否则从权威 spool 全量重
传」的对账逻辑。即使某后端因非迁移原因缺了前缀，也能自动重建，不会盲目对一个不
存在的偏移发 `REST`（这正是题述 `REST 4` 收 350、紧接 `STOR` 收 550 的根因场景）。

## 固件差分发布（BPS1）

设备厂只传来 BPS1 差分补丁（如 `update.part`），验证机却要经 FTP 取到完整目标
镜像。把补丁直接 `RNTO update.bps` 只会让取件端 `RETR` 到差分字节；新的发布流把
「应用差分」做成网关的一等操作，且**不为超大目标分配整镜像磁盘/内存**。

### 命令与状态

客户端在已登录、`TYPE I` 的控制连接上发送：

```
BPS <base-product-vpath> <confirmed-patch-part-vpath> <new-target-vpath>
```

三个参数按「基版成品 / 已确认补丁暂存 / 新成品名」给出；网关同时注册
`BPS1`、`BPSPUBLISH`、`BPS_PUBLISH`、`PUBLISHBPS`、`BPSDIFF`、`DIFFBPS`、
`BPSAPPLY`、`APPLYBPS`、`PATCHBPS`、`BPSRELEASE`、`RELEASEBPS`、`FWBPS`、
`DIFF`、`PATCH`、`PUBLISH`、`DELTA`、`FWUPDATE`、`FIRMWARE`、`BPSPATCH`、
`APPLYPATCH` 以及 `SITE BPS/BPS1/BPSPUBLISH/PUBLISH/DIFF/BPSDIFF/APPLYBPS/
PATCH/DELTA` 等别名；参数顺序不影响识别——`_resolve_bps_roles` 依据持久记录
类型（`product` / `part` / 不存在）分派角色。

发布成功后状态里新增一条 `kind="bps"` 的 `FileRecord`（`confirmed` 即补丁头
声明的目标长度），其 `info` 描述符记录：基版 vpath、钉存补丁相对路径
`<work_dir>/bps/<account>/pins/<uuid>.patch`、以及三方 CRC32。补丁原 `.part`
记录与 spool 文件保持不动；发布期间临时占用该补丁路径的上传锁，结束即释放，
因此用户之后仍可继续追加补丁或把它 `RNFR/RNTO` 改名成 `update.bps`，已交付
镜像由钉存副本 + 不可变基版重新求值，不受影响。

### 流水线（全部在后端工作线程，结果经队列回 I/O 线程应答）

1. I/O 线程做全部同步前置校验：`TYPE I`、三参数、角色可识别、补丁是无在途上传
   锁的 `part`（否则 `450` 暂不可用）、基版是 `product`、目标不存在；
   `claim_target` 原子占用目标名，并 `begin_upload` 占用补丁路径。
2. 工作线程把已确认的补丁字节复制到钉存文件（临时文件 + fsync + rename），
   然后 `bps.parse_patch` 流式解析：
   - 校验 `BPS1` 魔数；BPS1 变长整数采用规范编码（高位置 1 表示**末**组、
     低 7 位为数据、第 2 组起每组隐含 +1；向量 `0→80`、`128→00 80`）；
   - 读取 source/target/metadata 尺寸与四段操作，命令长度字段为 `(len-1)<<2|op`；
   - 四种操作全部做越界检查：`SourceRead` 的源偏移等于当前写位置；
     `SourceCopy` 用线内有符号增量维护绝对源偏移；`TargetCopy` 的绝对目标
     偏移必须 `< 当前已写位置`；任何操作不得写过声明的 target size；
   - 读完命令流必须恰好剩 12 字节页脚（source/target/patch 三个 CRC32），
     并校验补丁自身 CRC32（覆盖除最后 4 字节外的全部字节）。
3. 校验基版尺寸等于头 `sourceSize`、流式 CRC32 等于 `SourceCRC32`
   （因此「另一个同样大小的固件版本」会因 CRC 不符被拒）。
4. 用操作片段构造 `BpsImage`，按 1 MiB 块流式生成整个目标并累计
   `TargetCRC32`；**不写目标文件**。代表性轮次 2 GiB 全量 CRC 约 2–3 秒。
5. 结果回 I/O 线程：失败则释放 claim 与补丁锁、删除钉存半成品、回
   `550 BPS publish failed: <原因>`（魔数/截断/越界/CRC 各有明确关键词），
   目标名从未进入状态，可立即用同一目标名重试；成功则原子写状态、释放 claim、
   回 `250 BPS publish complete: <target> <size> bytes; CRC32 ...`。

### 为什么 TargetCopy 可以流式、且内存有界

BPS 输出只在写指针 `W` 处顺序追加。对一条 `TargetCopy(L, O)`（校验保证
`0 ≤ O < W`，记周期 `G = W - O`），逐字节参考语义
`T[W+i] = T[O+i]`（原地变异）等价于：新片段是区间 `T[O:W]` 这 `G` 字节种子的
循环重复，即 `R[i] = T[O + (i mod G)]`——重叠复制中「读到本次刚生成的字节」
正是这个周期递推。`BpsImage` 把每条操作存成一个小片段
（`base` / `patch` / `repeat`），`read_range` 按需分派：基版与补丁字面量走
`pread`；小周期种子（≤1 MiB）解析一次后用 `bytes * k` 在 C 层复制，大周期
则按块回退到更早片段的区间读取。FTP 的 `FileProducer` 每次只 `read(64 KiB)`，
`REST` 直接 `seek` 到任意偏移后顺序读取，所以「从接近末尾的重复区开始、跨过
重复区边界读到不同尾内容的完整后缀」只是一次常数级片段求值；`REST <size>`
读到空内容也与普通文件一致。

### 重启与取件

`SIZE` 对 `kind="bps"` 记录直接报 `confirmed`（目标长度）；`RETR` 打开
`BpsImage`（重新解析钉存补丁 + 基版 spool），其余数据通道/226 流程与普通成品
完全相同。状态 JSON 原子持久化、钉存补丁在 `work_dir/bps/` 下、基版是只读
成品，三者都在网关持久卷上，重启后目标镜像可原样取回（全量 CRC 与后缀均已在
验收中核对）。BPS 派生成品不向后端推送 2 GiB 镜像：网关 spool/状态是权威副本，
后端只承载普通上传/改名文件；这正是 64 MiB 磁盘上限能够成立的原因——发布窗口
内新增分配只有几十 KiB 钉存补丁与状态 JSON（实测峰值增量 ≈ 0.1 MiB）。

### 与普通改名的目标名互斥

`Gateway.target_claims` 是 I/O 线程专有的 `(account, vpath) -> token` 表。
`ftp_RNTO` 在既有 `state.exists` 检查之后、提交后端改名作业之前 `claim_target`；
BPS 发布在同一位置 claim。命令处理在单 I/O 线程内无等待地完成检查与占位，
因此「普通改名与差分发布争用同一个空目标」时只有一个 claim 成功，失败者立刻
收 550；成功路径在状态提交（或改名本地落盘 + 状态更新）后释放 claim，失败路径
也一定释放。

## 普通成品的在线核验与修复

### 它解决什么问题

后端是两台互相独立的普通 pyftpdlib 文件站，盘上的成品可能在网关之外被等长
改写：文件长度不变、FTP 照常回 `226`，既有的「长度对账」无法发现，验收机却会
持续取到错误固件。需要一个不重启网关、不断控制连接的在线手段，按发布清单上的
SHA-256 把三个副本（权威 spool、两台后端）逐个体检并自愈。

### 命令与状态

管理 HTTP（Bearer token）：

```
POST /repair/<account>?path=/board.bin&sha256=<64 位十六进制摘要>[&verify_only=1]
GET  /repair/<op-id>
POST /repair-stall?action=install|release|status&account=<acct>&path=<vpath>
```

`POST` 立即回 `202` 和操作 id；`GET` 轮询 `phase`：

* `verifying`：正在对 spool（I/O 线程本地盘读取）与两台后端（工作线程
  `SIZE` + 整文件 `RETR` 流式复算 SHA-256）做核验；
* `repairing`：已找到至少一份好副本，正在重建 spool 或回写坏站；
* `complete`：三个副本全部与给定摘要相符（`complete: true`）；
* `verified`：`verify_only` 轮次的终态，不写任何字节，`complete` 仅在三份
  本来就全对时为真；
* `failed`（HTTP 409）：没有好副本，或某站回写失败；`error` 字段给出明确
  原因，`replicas` 仍带每个副本的分类。

每个副本分类：`ok`（长度与 SHA-256 均相符）、`mismatch`（存在但长度或摘要
不符，等长损坏落在这一类）、`missing`（`SIZE` 回 550）、`error`（连接/协议
失败）。

### 流水线（全部经工作线程阻塞执行，结果回 I/O 线程推进状态机）

1. I/O 线程做参数校验：账号存在、摘要合法、目标是状态里已有的**普通
   product**（`part` 与 BPS 派生成品不在此接口范围）、同一目标没有在途的
   另一笔修复。
2. 先在 I/O 线程核验本地 spool（纯磁盘、有界读取），再给每台后端各发一笔
   `repair_product` 作业。修复作业用 `submit_repair` 钉到指定站点，绕开
   迁移挂起与每账号后端串行锁——暂停的修复连接因此不阻塞该账号的任何普通
   流量，不同账号本来就完全并行。
3. 三份结果齐了后判定：没有任何 `ok` 副本 → 显式 `failed`，所有现有文件
   原样保留，运维补种一份好副本后在同一进程重试即可。
4. 有好副本但 spool 是坏的：先从任一好后端把成品下载到 `*.repair` 临时
   文件，复算长度与摘要通过后 `os.replace` 原子换上权威 spool。
5. spool 就绪后，给每个非 `ok` 的后端发回写作业：
   `BackendSession.atomic_upload` 在**同一目录**用唯一名 `.repair-<uuid>.tmp`
   `STOR`，收完站内再整文件 `RETR` 复算 SHA-256，通过才 `RNFR/RNTO` 改名
   覆盖目标；任一步失败都删除临时文件并保留目标原内容，错误向上抛成操作
   失败。最后还会再 `check_file` 复核一次。
6. 终判前 I/O 线程对 spool 再做一次 SHA-256 兜底复算；只有三个副本全部
   `ok` 才落 `complete`。回写失败的操作终态是 `failed` 而不是 `complete`，
   已验证通过的副本全程未被触碰，仍可正常 `RETR`/`REST`。

### 为什么暂停回写不影响其他业务

演练闸门 `RepairGate` 装在路由器上，按 `(account, vpath)` 键控。回写作业在
后端收下 `STOR` 命令之后、写出第一个载荷字节之前在闸门的 `Event` 上等待，
`waiting` 计数让管理接口的 `action=status` 能准确报出 `paused`。被暂停的
只是这一条修复数据连接所在的工作线程：它不持每账号后端锁、不占 I/O 线程，
网关仍在同一进程里接受并处理其他控制连接上的 `REST`/`STOR` 分段上传、
`RNFR/RNTO` 发布与 `RETR` 取件。`release` 后载荷继续走同一条连接，站点
最终回一次 `226`，两台后端随后都持有正确字节。

## 运维

```bash
# 发起迁移（立即 202）
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://gateway:8021/migrate/long?backend=new

# 轮询直到出现 old_station_safe_to_shut_down=true
curl -s -H "Authorization: Bearer $TOKEN" \
  http://gateway:8021/status/long

# 总览 / 热重载路由表（也可 SIGHUP）
curl -s -H "Authorization: Bearer $TOKEN" http://gateway:8021/status
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://gateway:8021/reload

# 普通成品在线核验/修复（轮询 /repair/<id> 直到 complete/failed）
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  "http://gateway:8021/repair/long?path=/board.bin&sha256=$SHA"
# 只核验、不写：
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  "http://gateway:8021/repair/long?path=/board.bin&sha256=$SHA&verify_only=1"
```

路由热重载只接受「账号集合不变、后端集合不变」的路由变更；新增账号/后端需要重启。

## 测试

```bash
cd tests
python -I test_semantics.py     # 协议语义与全部负例
python -I test_migration.py     # 并发零失败 + 暂停上传跨切换 + 旧站关停
python -I test_reliability.py   # 后端故障回滚 / 重启持久化 / 重载压力
python -I test_bps_release.py   # BPS1 四操作/CRC 负例/450/冲突/竞态/重启
                                # + 8MiB→2GiB 代表轮与 64MiB 磁盘峰值
python -I test_repair.py        # 在线核验修复：ok/missing/mismatch 分类、
                                # 全坏显式失败、同进程重试、spool 重建、
                                # 暂停回写下并发业务不中断、回写失败不误报
```

测试用独立 OS 进程 + 独立存储目录等价模拟四个独立容器（本机无容器运行时）；
`deploy/docker-compose.yml` 给出正式的四容器部署。
