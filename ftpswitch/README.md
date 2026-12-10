# ftpswitch

在两台**独立的普通 pyftpdlib 文件站**之前提供一个可按采集账号**在线换站**的
FTP 入口。采集仪始终连同一个对外地址、用原有账号登录；运维可在数据持续上传期间
把指定账号从旧站迁到新站，并在拿到明确结果后关停旧站。

## 目录

```
ftpswitch/
  config.py         配置加载（仅路由表支持热重载）
  state.py          每账号持久状态：确认前缀 / 成品，原子写
  backend.py        工作线程用的阻塞式后端 FTP 客户端（含前缀对账自愈）
  router.py         路由表、迁移状态机（routed→migrating→migrated）、作业泵
  mailbox.py        跨线程投递到 I/O 循环的自管道（避免破坏调度堆）
  dtp.py            数据通道：226 延迟到后端确认之后
  handler.py        FTP 协议解释器：REST/STOR/SIZE/RNFR/RNTO/RETR 语义
  ingest.py         启动时把当前后端的确认文件拉进权威 spool
  admin.py          本地管理 HTTP：迁移 / 状态 / 热重载
  server.py         网关进程入口
  backend_server.py 普通后端文件站进程入口
tests/              语义、迁移、韧性三套验收（独立进程+独立存储）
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

## 运行测试

```bash
cd tests
python -I test_semantics.py     # 协议语义与负例（含 REST4→350、STOR→550）
python -I test_migration.py     # 并发零失败 + 暂停上传跨切换 + 旧站关停
python -I test_reliability.py   # 后端故障回滚 / 重启持久化 / 重载压力
```

容器部署见 `deploy/docker-compose.yml`，设计细节见 `docs/ARCHITECTURE.md`。
