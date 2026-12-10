# ftpswitch

在两台**独立的普通 pyftpdlib 文件站**之前提供一个可按采集账号**在线换站**的
FTP 入口。采集仪始终连同一个对外地址、用原有账号登录；运维可在数据持续上传期间
把指定账号从旧站迁到新站，并在拿到明确结果后关停旧站。

## 目录

```
ftpswitch/
  config.py         配置加载（仅路由表支持热重载）
  state.py          每账号持久状态：确认前缀 / 成品，原子写
  backend.py        工作线程用的阻塞式后端 FTP 客户端（含前缀对账自愈、
                    SHA-256 核验与原子修复回写）
  router.py         路由表、迁移状态机（routed→migrating→migrated）、作业泵
  repair.py         普通成品的在线核验与修复（spool + 两台文件站三方对账）
  bps.py            BPS1 差分解析/校验与流式虚拟目标镜像（四种操作、CRC32）
  mailbox.py        跨线程投递到 I/O 循环的自管道（避免破坏调度堆）
  dtp.py            数据通道：226 延迟到后端确认之后
  handler.py        FTP 协议解释器：REST/STOR/SIZE/RNFR/RNTO/RETR/BPS 发布语义
  ingest.py         启动时把当前后端的确认文件拉进权威 spool
  admin.py          本地管理 HTTP：迁移 / 状态 / 热重载 / 在线核验修复
  server.py         网关进程入口
  backend_server.py 普通后端文件站进程入口
tests/              语义、迁移、韧性、BPS 发布、在线核验修复五套验收
                    （独立进程+独立存储）
deploy/             四容器 Dockerfile / docker-compose.yml / 示例配置
docs/ARCHITECTURE.md 设计与运维说明
```

## 核心机制

* 网关本地的 **spool 是权威副本**；每段先落本地，后端确认后才回 `226`，所以
  「已确认长度」始终等于后端真实持有的前缀长度。
* 迁移时挂起该账号的新后端作业，把确认集合复制到新站并逐文件核对，路由指针一次
  性切换，再放行挂起作业。完成后 `GET /status/<account>` 带
  `old_station_safe_to_shut_down: true`。
* 暂停到一半的数据连接是客户端到网关的，不占后端连接，因此不阻塞换站；旧站关停
  后剩余字节仍走同一条数据连接，最终只有一次成功应答。

## 固件差分发布（BPS1）

设备厂传来的 `update.part` 是 BPS1 差分而不是完整镜像；直接 `RNTO update.bps`
只会把差分文件改名成「成品」，取件端 `RETR` 拿到的仍是补丁。网关新增一条 FTP
发布命令（主拼写 `BPS`，另注册 `BPSPUBLISH`/`BPS1`/`DIFF`/`PATCH` 等别名，
也支持 `SITE BPS`）：

```
BPS <同一账号下的普通固件成品> <已确认上传的 *.part 补丁> <预建目录内的新成品名>
```

参数顺序也可任意，网关按持久记录的类型（product / part / 不存在）识别三个角色。

* 服务端在工作线程中解析 BPS1，完整实现 `SourceRead / TargetRead /
  SourceCopy / TargetCopy` 四种操作；`TargetCopy` 按「前向重叠复制」逐字节
  语义处理，可以读到本次操作刚生成的字节（RLE/重叠重复）。
* 依次校验补丁自身 CRC32、基版尺寸与 CRC32、生成镜像 CRC32；魔数错误、截断、
  复制越界、校验失败一律回明确的 5xx，目标名不出现、原内容不动，控制连接继续
  可用，可换匹配基版或重传完整补丁后用同一目标名重试。
* 补丁仍留在原 `.part` 名下，发布时把已确认的补丁字节钉存一份到
  `<work_dir>/bps/<account>/pins/`；之后补丁可继续追加或 `RNFR/RNTO` 改名，
  已交付镜像保持原样。
* 生成的目标（代表性输入为 8 MiB 基版生成 2 GiB 目标）**不落整镜像**：状态里
  只存一条 `kind="bps"` 的派生记录（目标长度 + 基版/钉存补丁引用 + CRC），
  `SIZE` 报目标长度，`RETR`/`REST` 由 `bps.py` 按操作片段流式求值，
  任意偏移续读（含 `REST <size>` 读空）都只有有界缓冲；重启后凭状态与钉存
  补丁原样取回。发布窗口内网关与后端新增磁盘分配峰值远低于 64 MiB。
* 目标名用 I/O 线程上的原子 claim 与普通 `RNFR/RNTO` 改名共用：两者争用同一
  个空目标时只有一笔成功，失败者收 550。补丁仍在接收/后端确认窗口内时发布回
  `450` 暂不可用；目标名已有成品时回 550 冲突并保留原内容。

## 普通成品的在线核验与修复

文件站仍能取回「原版」`board.bin`，但经网关取到的副本有一段字节不同、长度
却一样，FTP 还正常回 `226`——这类等长损坏单靠长度对账发现不了。运维用采集
账号、成品路径和发布清单上的 SHA-256 触发一次在线核验/修复（管理 HTTP，
全程不重启进程、不断控制连接）：

```
POST /repair/<account>?path=/board.bin&sha256=<清单上的 64 位十六进制摘要>
     （加 &verify_only=1 只核验、不写任何字节）
GET  /repair/<op-id>          # 轮询 phase：verifying/repairing/complete/
                              # verified/failed（failed 回 HTTP 409）
```

网关分别核验**权威 spool、网关侧两台后端文件站**三个副本，逐个报告
`ok` / `mismatch`（长度或 SHA-256 不符，含等长损坏）/ `missing` /
`error`（站点不可达）。

* 至少一份副本与给定摘要相符才会修复；这份好副本先在需要时重建权威 spool，
  再把每个坏站经「同目录临时文件 STOR → 站内整文件回读复算 SHA-256 →
  RNFR/RNTO 原子改名」覆盖，现有文件要么完整、要么被整体替换，绝不会出现
  写了一半的成品。
* 只有**两台后端与 spool 都与给定校验值相符**才报告 `complete`；三份都不
  通过时回明确的 `failed`，已有文件原样保留，可在同一进程内用同样参数重试。
* 回写失败绝不报修复完成：已核验通过的副本（spool、另一台站）仍可正常
  `RETR`（含 `REST` 续读），坏站原文件不动，站点恢复后重试即可收尾。
* 修复作业绕开每账号后端串行锁、独立成线程；现场演练可用
  `POST /repair-stall?action=install&account=<acct>&path=<vpath>` 让修复
  数据连接在站点收下 `STOR` 之后、发出任何载荷字节之前暂停（`action=status`
  可查 `paused`，`action=release` 放行）。暂停期间该账号其他连接上的合法
  分段上传、成品发布与取件照常完成；放行后两台站都持有正确字节，网关与
  原有控制连接保持在线。

## 运行测试

```bash
cd tests
python -I test_semantics.py     # 协议语义与负例（含 REST4→350、STOR→550）
python -I test_migration.py     # 并发零失败 + 暂停上传跨切换 + 旧站关停
python -I test_reliability.py   # 后端故障回滚 / 重启持久化 / 重载压力
python -I test_bps_release.py   # BPS1 四操作/负例/竞态/重启 + 8MiB→2GiB、64MiB 磁盘上限
python -I test_repair.py        # 在线核验修复：三方对账/全坏显式失败/同进程重试/
                                # 暂停回写下业务不中断/回写失败不误报完成
```

容器部署见 `deploy/docker-compose.yml`，设计细节见 `docs/ARCHITECTURE.md`。
