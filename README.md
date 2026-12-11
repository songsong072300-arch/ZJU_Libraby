# 浙江大学图书馆抢座脚本

基于纯 Python HTTP 请求 (`requests`) 实现的浙大图书馆空间预约抢座脚本，针对 `https://booking.lib.zju.edu.cn` 接口与浙大统一身份认证（ZJU CAS）流程开发。支持 **多区域优先级队列（默认优先 主馆-二层-二层北 -> 主馆-二层-二层南）**、**定时准点开抢**、**捡漏轮询** 以及 **已有座位时安全检测/可选换座**。

## 文件说明

- [grab_seat.py](grab_seat.py)：主命令行程序，支持多区域优先级抢座、`schedule` / `snipe` / `auto` 模式、已有预约检测与 `--replace-existing` 换座。
- [lib_client.py](lib_client.py)：HTTP 客户端，封装 ZJU CAS 登录、服务器时钟同步、配置解密、空间列表查询 (`/reserve/index/list`)、座位查询/预约提交 (`/api/Seat/*`) 及取消预约 (`/api/Space/cancel`)。
- [crypto_utils.py](crypto_utils.py)：纯 Python 实现，无需额外加密依赖包：
  - `AES-128-CBC + PKCS7`：匹配前端 `/api/Seat/confirm` 的 `aesjson` 加密与 `/api/index/config` 解密。
  - `RSAUtils`：匹配 `zjuam.zju.edu.cn` 登录表单的密码倒序分段 RSA 加密。
- [config.example.json](config.example.json)：配置文件模板。

## 快速开始

### 1. 运行环境说明

系统自带的 `/usr/bin/python3` 已预装 `requests` 且 SSL 正常；如果你当前终端默认 `python3` 指向缺少 `ssl` 模块的 Conda 环境，请使用 `/usr/bin/python3` 运行本脚本（或直接执行 `./grab_seat.py`）：

```bash
/usr/bin/python3 -m pip install -r requirements.txt  # 若需手动安装 requests
```

### 2. 配置认证信息

将模板复制为本地配置 `config.json`（已在 `.gitignore` 中忽略，请勿泄露给他人）：

```bash
cp config.example.json config.json
```

支持以下三种方式认证（任选其一）：

1. **方式一：直接提供浏览器 Token（最推荐，无验证码风险）**
   - 在浏览器登录 `https://booking.lib.zju.edu.cn/h5/` 后，按 `F12` 打开开发者工具 Console 执行：
     ```js
     sessionStorage.getItem("token")
     ```
   - 将返回的 Token 填入 `config.json` 的 `"token"` 字段，或通过 `--token` / 环境变量 `ZJU_LIB_TOKEN` 传入。

2. **方式二：本地配置学号与密码（自动走 CAS 认证并缓存 Token）**
   - 在 `config.json` 中填写 `username` 和 `password`，或通过环境变量传入：
     ```bash
     export ZJU_USERNAME="你的学号"
     export ZJU_PASSWORD="你的密码"
     ```
   - 也可不写进文件，运行脚本时由终端交互输入（密码输入不回显）。
   - 若 CAS 触发图形验证码，脚本不会自动破解验证码，请改用方式一。

## 常用命令

### 查看空间列表、空闲座位与我的预约

```bash
# 查看图书馆所有区域 ID、名称与实时空余座位数
/usr/bin/python3 grab_seat.py --list-areas

# 查看优先区域（默认 主馆-二层-二层北、主馆-二层-二层南）的可预约日期与空闲座位
/usr/bin/python3 grab_seat.py --list-seats

# 也可自定义查看指定区域列表（支持写 2层北 或 二层北，会自动匹配）
/usr/bin/python3 grab_seat.py --areas "2层北,二层南,三层东" --list-seats

# 查看当前已有的座位预约（含预约 ID 与是否可取消）
/usr/bin/python3 grab_seat.py --my-seats
```

### 演练模式（强烈建议先执行一次，已有座位时也可安全测试）

即使你当前已经持有当天的一个座位，使用 `--dry-run` 也不会提交或取消任何预约，只会验证认证、区域名称解析、选座优先级与加密报文生成：

```bash
/usr/bin/python3 grab_seat.py --mode snipe --areas "2层北,二层南" --date today --dry-run
```

### 模式一：多区域优先 + 定时准点开抢 (`schedule`)

默认优先 **主馆-二层-二层北**，无可用座位时自动顺延尝试 **主馆-二层-二层南**：

```bash
# 明天早上 07:00:00 准点抢明日座位（优先 2层北 -> 2层南）
/usr/bin/python3 grab_seat.py --mode schedule --areas "2层北,二层南" --date tomorrow --open-time 07:00:00

# 若 2层北 和 2层南 都没抢到，再允许用主馆其他空余区域兜底（--any-area）
/usr/bin/python3 grab_seat.py --mode schedule --areas "2层北,二层南" --any-area --premises 主馆 --date tomorrow --open-time 07:00:00
```

> 说明：在 `schedule` 模式下，如果传入 `HH:MM:SS`（如 `07:00:00`）且当前时间已过今天的该时刻，脚本会自动顺延到明天 `07:00:00`。

### 模式二：捡漏轮询 (`snipe`)

```bash
# 按优先级持续捡漏 2层北 -> 2层南（每 1.5 秒检查一次）
/usr/bin/python3 grab_seat.py --mode snipe --areas "2层北,二层南" --date today --interval 1.5
```

### 模式三：已有其他座位（含已签到“使用中”）时，蹲守换到「2层北 / 2层南」（`--replace-existing`）

由于图书馆规则**每人同一天只能保留一个座位**，当你已经先在别的区域（例如三层东/三层南）占了座，默认情况下脚本会提示已有预约并安全退出，避免无效重复提交。

如果你希望在当前有座（无论是**未签到的可取消预约 `oksign=1`**，还是**已签到的使用中座位 `status=2`**）的情况下，持续蹲守更高优先级区域（例如想从三层东/二层南换到 `2层北` 或 `2层南`），可显式加上 `--replace-existing`：

```bash
/usr/bin/python3 grab_seat.py --mode snipe --areas "2层北,二层南" --date today --replace-existing
```

- 启动时脚本会预先解析并缓存你**当前原座位的 `seat_id` 与 `segment_id`**，并自动识别你当前所在区域：如果你已在 `二层南`，只会蹲守更高优先级的 `2层北`；如果你在其他区域，则会同时蹲守 `2层北` 和 `2层南`。
- 一旦目标区域出现空座，脚本会果断释放当前座位（未签到调用 `/api/Space/cancel`，使用中调用 `/api/Space/checkout` 签退），并立即提交新座位预约。
- **失败自动回退机制**：如果释放后提交新座位失败（例如刚好被别人抢走），脚本会立即尝试拿回原来的座位，并更新缓存状态（注意：若在“使用中”状态签退后又拿回原座，新生成的预约会是待签到状态，若继续坐原座记得重新扫码签到）。
- ⚠️ 注意：释放原座、抢占新座与回退原座均为独立请求，极端并发下仍存在极短时间窗口两者都被他人抢走的风险，因此该选项默认关闭，请按需开启。

### 模式四：组合模式 (`auto`)

若指定的 `--open-time` 尚未到来（如 `--open-time "2026-12-06 07:00:00"`），先准点倒计时开抢；若开抢瞬时未成功或已过开放时间，自动转为捡漏轮询：

```bash
/usr/bin/python3 grab_seat.py --mode auto --areas "2层北,二层南" --date 2026-12-06 --open-time "2026-12-06 07:00:00" --any-area --premises 主馆
```
