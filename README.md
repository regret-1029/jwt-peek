# jwt-peek

本地解码 JWT：header 的 `alg`/`typ`/`kid`、payload 全部 claims、
`iat`/`nbf`/`exp` 换算成人类时间并判断过期 / 未生效 / 永不过期，
再顺手标出 `alg=none`、没有 `exp`、签名段为空、时间戳写成毫秒
这类坑。不用再把生产 token 粘进在线解码网站——token 不出本机。

Zero-dependency Node CLI (>= 18). No install, no network.

> **重要：jwt-peek 不验签，也验不了（它没有密钥）。**
> 它打印的 header/payload 任何人都能伪造，只能回答「这个 token
> 声称什么、现在在不在它的有效窗口内」，不能回答「这个 token
> 是不是真的」。绝不要拿解码结果做鉴权判断。另外 payload 只是
> 编码不是加密，拿到 token 的人都能读里面的内容。

## 为什么需要它

接口报 401 时，第一反应是把 token 贴到 jwt.io 看一眼——但那等于
把凭据交给第三方网站，生产 token 尤其不该这么干。本地一条命令
就能看清：是不是过期了、是不是 `nbf` 还没到、签发方是不是把
`exp` 写成了毫秒（于是「过期时间」跑到公元五万年）、有效期是不是
长得离谱（泄露一次用一年）。`--check` 还能挂进 CI，检查仓库里
的测试 fixture / 服务 token 还能不能用，过期直接拦截。

适合：排查 401/403、核对第三方签发的 token 内容、CI 里守
fixture token 有效期、给 AI Agent 当 Skill 用（见 `SKILL.md`）。

## 用法

```bash
node bin/jwt-peek.js [--json] [--check] [--now ISO|EPOCH] [token ...]
echo "$TOKEN" | node bin/jwt-peek.js [--json] [--check]
```

- 输入随便贴：裸 token、`Bearer <token>`、整行
  `Authorization: Bearer ...`、带引号或中途换行的都认。
  不给参数（或给 `-`）就从 stdin 读，一行一个 token，可多个。
- 默认输出 Markdown：状态行、alg/typ/kid、签名段有无与字节数、
  iat/nbf/exp 的 ISO 时间 + 相对时间（「in 30m」「2d 3h ago」）、
  有效期长度、警告列表，然后是 header 与 payload 的 JSON。
- 状态四种：`VALID`（还剩多久）、`EXPIRED`（过期多久）、
  `NOT YET VALID`（nbf 还没到）、`NO EXPIRY`（没有可用的 exp）。
- `--now 2026-01-01T00:30:00Z`（或 epoch 秒）把「现在」钉住，
  让过期判断可复现，默认用当前时间。
- `--json` 机器可读输出（状态、时间 claims 的 ISO 时刻、警告、
  header、payload；`signatureVerified` 恒为 `false`，不装）。
- `--check`：任一 token 过期或未生效时 exit 1（CI 门禁）。
  不加 `--check` 时过期 token 正常解码、exit 0。
- 退出码：0 正常，1 `--check` 发现过期/未生效，
  2 用法错误或 token 格式不对（不是 3 段、非 base64url、
  解出来不是 JSON 对象等，报错会说明原因）。

### 警告项

- `alg-none`：`alg` 是 `none`，token 没签名——服务端若接受它就是漏洞。
- `empty-signature` / `none-with-signature`：alg 与签名段对不上。
- `missing-alg` / `missing-typ` / `odd-typ`：header 字段缺失或异常。
- `no-exp`：没有 `exp`，这个 token 永不过期。
- `exp-before-iat` / `nbf-after-exp`：时间窗口本身就不成立。
- `iat-in-future`：签发时间在未来（时钟漂移或伪造/预览 token）。
- `long-lived`：有效期超过 30 天，泄露风险大。
- `ms-timestamp`：`iat`/`exp` 写成了毫秒而非秒（按毫秒读来显示，
  并明确警告）；`bad-time-claim`：时间字段根本不是数字。

## 示例

`examples/sample.jwt` 是演示 token（HS256，密钥
`demo-secret-do-not-use`，有效期 2026-01-01 00:00–01:00 UTC）。
把「现在」钉在窗口中间看：

```bash
node bin/jwt-peek.js --now 2026-01-01T00:30:00Z "$(cat examples/sample.jwt)"
```

```markdown
## JWT

- status: **VALID for another 30m** (signature NOT verified)
- header: alg HS256 · typ JWT · kid demo-key-1
- signature: present, 32 byte(s) decoded (not verified)
- iat (issued at): 2026-01-01T00:00:00.000Z (30m ago)
- nbf (not before): 2026-01-01T00:00:00.000Z (30m ago)
- exp (expires): 2026-01-01T01:00:00.000Z (in 30m)
- lifetime (exp - iat): 1h

### Header
...
### Payload
...
```

`examples/expired.jwt` 早已过期，配合 `--check` 直接 exit 1：

```bash
node bin/jwt-peek.js --check "$(cat examples/expired.jwt)"; echo "exit=$?"
# - status: **EXPIRED ... ago** (signature NOT verified)
# exit=1
```

从 stdin 读、JSON 输出：

```bash
echo "Authorization: Bearer $(cat examples/sample.jwt)" \
  | node bin/jwt-peek.js --json --now 1767227400
```

## 测试

```bash
npm test   # node --test，18 个测试
```

覆盖：header/payload 解码与 Unicode claims、valid/expired
（含 exp 恰等于现在）/not-yet-valid/no-expiry 四种状态、
alg=none 与空签名、毫秒时间戳、exp 早于 iat、超长有效期、
未来 iat、非数字时间字段、Bearer/引号/换行粘贴清理、
各种畸形 token 报错、CLI 的 Markdown/JSON/stdin/退出码。

## License

MIT
