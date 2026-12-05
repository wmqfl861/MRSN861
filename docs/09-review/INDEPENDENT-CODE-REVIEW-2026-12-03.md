# MRSN 代码审核：feature/route-a-foundation（3430f07）

> **状态：** 独立代码审核意见，尚未被采纳。第 8 节的 3 个问题由仓库所有者答复。
>
> **审核对象：** 分支 `feature/route-a-foundation`，提交 `3430f07`（草稿 PR #1）。**审核日期：** 2026-12-03。
>
> **对照依据：** `docs/02-architecture`、`docs/04-interfaces`、`docs/05-planning` 里的蓝图和计划。上一份审核是 [`../07-review/PLAN-REVIEW-2026-12-03.md`](../07-review/PLAN-REVIEW-2026-12-03.md)。
>
> **证据：** [`evidence-2026-12-03/`](evidence-2026-12-03/README.md)，每一项都可以重跑。

## 结论

这批代码可以作为地基继续用，但要先修 6 个问题，其中 3 个会让策略结果出错或让拒绝规则失效。

审核对象是分支 `feature/route-a-foundation` 的提交 `3430f07`（草稿 PR #1）：15 个 Go 文件、1112 行，6 个包加 1 个命令行工具。

| 判断 | 依据 |
| --- | --- |
| 方向对 | 路线 A 的薄层思路落实了：不执行防火墙变更、默认 fail-closed、令牌只存哈希、出口必须在批准名单里 |
| 策略引擎有 3 个 P0 | 蓝图的第 1 个测试向量不通过；拒绝规则可被两种地址写法绕过；调用方少传协议或端口时，带谓词的拒绝规则不生效 |
| NetBird 适配器有 1 个 P0 | setup key 的 ID 类型与服务端不符，创建成功却报错，留下可用密钥 |
| 入网有 1 个 P0 | 只凭令牌和公钥就能完成入网，不验证私钥 |
| 防火墙计划有 1 个 P0 | 模型与架构 §9 不一致，在 Linux 上照做有锁死风险；目前不执行，没有现实危害 |
| CI 绿灯含金量不足 | 格式检查那一步不会因格式问题失败；15 个文件里 14 个没有格式化，最长一行 511 个字符 |
| 进度与计划的顺序相反 | 计划排第一的 Phase 0 还没开始，已写的是 M1 到 M3 里的纯逻辑部分 |

另有 13 个 P1 和 6 个 P2，见第 3 到 5 节。建议的顺序：先格式化代码并修好 CI，再修 6 个 P0，同时起一个固定版本的 NetBird 实验实例来验证适配器，然后才继续加功能。

我做了什么：通读全部代码，跑了项目自带的检查，另写了 28 个复现用例、4 个包的修复原型和一组 nftables 实验。没做什么：没有连真实的 NetBird 实例，没有在 Windows 上执行，没有碰真实主机。细节见第 7 节。

## 1. 必须先修的 6 个问题（P0）

级别约定：P0 是继续在这段代码上开发之前必须修的；P1 是模块互相接起来、或接上真实 NetBird 之前要修的；P2 是改进。每一条都有复现用例，见第 7 节。

### CR-01 策略：缺少“作用域默认”这一层，蓝图向量 1 不通过

- 位置：`internal/policy/policy.go:124-147`（`Evaluate`），`:58`（全局 `default` 不允许出口）。
- 蓝图：ROUTING-AND-EGRESS §4 的第 2、3 步和第 1 个测试向量。
- 现象：地区 HK 有规则 `*.example.com → US`，设备 hk-07 有默认出口 `any → SG`。访问 `api.example.com` 得到 SG，蓝图要求 US。
- 原因：`any` 规则被当成设备作用域里的普通目的地规则，于是压过所有更宽作用域的目的地规则。策略里只有一个全局 `default`，没有按作用域的默认出口。
- 影响：只要给设备或组配了默认出口，地区和全局的目的地规则就全部失效。这是 M3 的核心语义。
- 修复：分两层求值。先在目的地规则（精确域名、后缀、CIDR）里按“作用域，再具体度”选；都不命中时，在 `any` 规则里取最窄的作用域；最后才是全局 `default`。代码见 3.1。
- 蓝图要补一句：`any` 规则就是该作用域的默认出口。
- 验收：把 §4 的 4 个向量写成表驱动测试。现有 9 个策略测试只覆盖了向量 3 和求值期的向量 4。

### CR-02 策略：CIDR 规则可以被等价的地址写法绕过

- 位置：`internal/policy/policy.go:168`。
- 现象：拒绝 `10.0.0.0/8` 时，`10.1.2.3` 得到 deny，`::ffff:10.1.2.3` 得到 direct。拒绝 `fe80::/10` 时，`fe80::1` 得到 deny，`fe80::1%eth0` 得到 direct。
- 原因：`netip.ParseAddr` 接受这两种写法，而 `Prefix.Contains` 对 IPv4 映射地址和带 zone 的地址一律返回 false。
- 影响：`::ffff:10.1.2.3` 和 `10.1.2.3` 是同一个目的地。拒绝规则漏掉之后回落到全局 `default`，示例策略里是 direct。
- 修复：匹配前统一 `Unmap()`；带 zone 的地址直接报错。

### CR-03 策略：目的地没有统一的前置校验，带协议或端口的规则会漏判

- 位置：`internal/policy/policy.go:158-159`、`:163-168`。
- 现象一：拒绝 `0.0.0.0/0` 的 tcp/22 时，目的地写全得到 deny；只给端口不给协议，或只给协议不给端口，得到 direct。
- 现象二：域名和 IP 都没有的空目的地，会被 `any` 规则路由出去。
- 现象三：同一个畸形域名，上下文里有域名规则时报错，没有时得到 direct。
- 原因：合法性检查散在每条规则的匹配里，命中哪些规则决定了查不查。
- 影响：调用方少传一个字段，带谓词的拒绝规则就不生效；`eval` 命令也会给出误导的 direct。
- 修复：`Evaluate` 入口先做一次归一化。域名和 IP 至少有一个；域名规范化；IP 按 CR-02 处理；协议只收 tcp 和 udp；策略里只要有规则带协议或端口，调用方就必须同时给出两者，否则报错。

### CR-04 NetBird：setup key 的 ID 类型写错，创建成功却报错，并留下可用密钥

- 位置：`internal/netbird/client.go:79`（`ID int64`）、`:115`、`:118-121`。
- 依据：NetBird 服务端的 Go 类型是 `Id string`，API 文档把 `keyId` 标为 string。文档示例把值印成了不带引号的 `2531583362`，容易被当成整数。来源见第 7 节。
- 现象：服务端返回 `"id":"2531583362"` 时，`CreateOneOffSetupKey` 报 `cannot unmarshal string into Go struct field SetupKey.id of type int64`。此时密钥已经创建，调用方拿不到 ID，也没有清理。
- 影响：入网编排一接真实 NetBird 就失败。每失败一次，服务端多一把有效期至少 24 小时、带自动分组的一次性密钥。出错时的返回值里还带着明文密钥。
- 修复：ID 用字符串类型，解码时同时接受带引号和不带引号两种写法，代码见 3.3。创建时把入网请求 ID 写进密钥名称，解码失败就按名称查出并删除。出错时返回零值。
- 说明：我没有连真实实例，结论来自官方文档和公开的服务端类型。兼容两种写法之后，哪一方的写法是对的都不影响正确性。

### CR-05 入网：消费令牌时不验证设备是否持有私钥

- 位置：`internal/enrollment/enrollment.go:68-74`；`docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md` 的 E-02。
- 现象：只凭令牌和设备公钥就能把请求消费掉，并写入任意的设备 ID 和 peer ID。复现结果是 `status=CONSUMED device=attacker-device peer=attacker-peer`。
- 分析：公钥不是秘密，审批时本来就要展示它的指纹。E-02 写的“偷到令牌也绑不了另一把公钥”成立，但它不等于“只有持有私钥的设备才能完成入网”。
- 影响：消费成功的一方会拿到后续步骤的产物，也就是 setup key。
- 修复：请求里保存公钥本身，定为 Ed25519。`Consume` 要求设备对“请求 ID 加令牌哈希”签名并验证，代码见 3.2。peer ID 不由调用方自报，由 MRSN 在 NetBird 一侧观察得到，见 CR-10。E-02 的结论改成和实现一致的表述。
- 边界：NetBird 的 peer 对象不暴露 WireGuard 公钥。MRSN 的设备密钥和 NetBird 的 peer 只能靠流程绑定：一次性 setup key 只交给通过签名校验的设备。

### CR-06 防火墙：迁移计划的模型和架构 §9 不一致

- 位置：`internal/firewall/plan.go:60`、`:73-78`；`docs/08-implementation/FIREWALL-PLANNER.md` 的 Transaction plan。
- 现象：计划是“在 MRSN 自己的表里加 ALLOW 规则，再禁用别人已有的公网放行规则”，Linux 和 Windows 共用一个模型。第一条规则不限协议和端口，放行覆盖网来的全部流量。计划里没有任何 DROP，也只有入站方向。主机上没有可供禁用的显式规则时，直接拒绝出计划。
- 实测：我在网络命名空间里用 nftables 验证了 Linux 上的语义，结果见下表。

| 步骤 | 规则集 | 端口是否可连 |
| --- | --- | --- |
| 1 | 没有防火墙 | 可连 |
| 2 | 已有的表放行该端口；`mrsn_guard` 表优先级更早，丢弃不是从覆盖网接口来的流量 | 被拦 |
| 3 | 删除 `mrsn_guard` 表 | 恢复可连，已有规则原样未动 |
| 4 | `mrsn_guard` 表里 accept；另一张表默认丢弃，且没有放行规则 | 被拦 |
| 5 | 同步骤 2，但把测试接口指定为覆盖网接口 | 可连 |

- 结论一：步骤 4 说明，MRSN 表里的 accept 给不了访问权，别的表丢了就是丢了。计划里的 ALLOW 规则在 Linux 上不起作用。
- 结论二：真正关端口的动作是禁用别人的规则。这和 ARCHITECTURE §9 的“不改写已有防火墙状态”相悖，也覆盖不了“没开主机防火墙、SSH 直接对公网开放”的主机。
- 结论三：在默认丢弃的主机上（例如启用了 UFW），禁用那条放行规则之后，除非另有规则放行覆盖网接口，覆盖网上的 SSH 也会一起断，只能等回滚。
- 修复：按平台分两个模型，见 3.5。步骤 2、3、5 说明，只新增一张表就能做到“覆盖网放行、其余丢弃、删表即回滚”。
- 现状：这个包今天不执行任何变更，没有现实危害。但不要在现有模型上做执行器。

## 2. 与蓝图和计划的对照

代码做的是 M1 到 M3 里不碰网络的那部分逻辑；计划排在最前面的 Phase 0 还没有开始。

| 计划或蓝图条目 | 现状 | 差距 |
| --- | --- | --- |
| Phase 0 和 G0：主机清单、固定版本的实验环境、跨区实测、控制台恢复演练 | 未开始，文档如实写着 NOT RUN 和 PENDING | 适配器的类型错误（CR-04）正是这一步能提前发现的 |
| 工作流 A：适配器能力验证，CONTROL-API §2 列了 11 个操作 | 只有 6 个方法：列 peer、列组、建组、建和删 setup key、删 peer | 缺版本和能力探测、访问策略、网络资源、路由 peer、组成员管理；没有一个操作对真实实例测过 |
| 工作流 B：策略编译器，ROUTING §4 | 否决优先、作用域顺序、具体度、通配不含根域都已实现 | 第 3 步的作用域默认缺失（CR-01）；校验期不报冲突（CR-07）；策略没有版本哈希 |
| 工作流 C：防火墙安全与回滚，ARCHITECTURE §9 和 M2 | 只有不执行的计划生成器 | 模型与 §9 不一致（CR-06）；执行器和独立的回滚定时器未做 |
| 工作流 D：入网、清单、审计、CLI，CONTROL-API §3 和 §6 | 入网状态机和存储接口；CLI 只有 validate 和 eval | 没有清单、审计和编排；`doctor`、`enrollment`、`plan/apply`、`audit export` 命令未做 |
| 工作流 E：跨区实验 | 没有 | 全部 |
| 出口选择，ROUTING §6 到 §8 | 四种模式、默认 fail-closed、IPv6 必须显式声明 | 没有滞回和最短驻留（CR-12）；不校验源设备（CR-13）；策略文件里没有 failure mode 和 IPv6 mode，接不上选择器（CR-09） |
| 合规边界，ROUTING §10 | 文档里写了 | 示例策略里的 `mainland-ai-via-us` 与它相悖（CR-18） |

先写逻辑、后做 Phase 0，这个顺序可以理解：真实主机要由你提供。但适配器不必等主机，起一个固定版本的实验实例就能验证。NetBird 文档提供了[不经界面完成首次设置并拿到 API 令牌](https://docs.netbird.io/selfhosted/automated-setup)的办法，适合自动化搭建；它在 v0.84.1 上是否可用，需要实际试一次。

## 3. 逐包审核

每个包先说值得保留的做法，再列问题。P0 的细节在第 1 节，这里只列编号和修复代码。证据目录指 `docs/09-review/evidence-2026-12-03/`。

### 3.1 internal/policy 和 cmd/mrsn-policy-check

值得保留：否决优先、通配不含根域、域名规范化、出口必须在 `approved_gateways` 里、JSON 严格解码（未知字段和多余内容都报错）。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-01、CR-02、CR-03 | P0 | 见第 1 节 | 见第 1 节 | 下面的代码 |
| CR-07 | P1 | `policy.go:51-82`、`:140-144` | 同作用域、同匹配条件、不同出口的两条规则能通过 `validate`，输出 policy valid，到求值时才报冲突。蓝图 §4 第 4 步要求在校验期失败 | 编译时做静态冲突检查，补丁里有 `checkStaticConflicts`。不同组之间的冲突要有设备清单才能查，见 CR-08 |
| CR-08 | P1 | `policy.go:94-102`、`:148-156`；`examples/policy.json:15` | 作用域 ID 不校验：指向不存在的地区的拒绝规则能编译，但永远不命中。示例用策略类名 `MAINLAND_CHINA`，注册表里的地区代码是 `CN-MAINLAND`，两套词汇对不上。`internal/regions` 没有被任何包引用 | `Compile` 接收一个清单接口，提供地区、组、设备和已批准的出口，遇到未知 ID 报错。定下地区作用域引用地区代码还是策略类 |
| CR-09 | P1 | `policy.go:17`、`:28` | 动作里只有一个出口，没有主备、failure mode 和 IPv6 mode，接不上出口选择器。“已批准的出口”有三处互不相干的定义：策略的 `approved_gateways`、入网的 `ApprovedRoles`、选择器的 `Candidate.Approved` | 动作里加主备、`failure_mode` 和 `ipv6_mode`。已批准的出口只认一个来源，即入网时批准的 EGRESS 角色 |
| CR-17 | P1 | `cmd/mrsn-policy-check/main.go:18-32` | JSON 里的重复键被静默接受，后写的生效。先写 `"default":deny` 再写 `"default":direct`，结果是 direct；规则里的 `effect` 同理，deny 会被后写的 allow 盖掉 | 解码前先扫一遍重复键，原型在证据目录 |
| CR-18 | P1 | `examples/policy.json:13-17` | 示例规则 `mainland-ai-via-us` 把内地地区访问某类域名的流量指向美国出口。ROUTING §10 写明，出口不应设计成规避地域资格或访问限制的机制。示例的形态与这一条相悖，会误导后续开发 | 换成中性的示例，例如访问自有服务。跨境出口规则加一个必填字段，引用所有者的合规确认记录 |
| CR-23 | P2 | `policy.go:117-118` | `*.com` 这种覆盖整个顶级域的后缀规则能通过 | 至少给出警告，或要求后缀不少于两级 |

CR-18 只指出示例与蓝图自己的条文不一致。具体业务是否合规由你判断，我不是律师。

CR-01 到 CR-03 的修复核心是下面两个函数，替换现有的 `Evaluate`：

```go
// 入口先归一化一次，结果不再取决于命中了哪些规则
func (c *Compiled) normalizeDestination(d Destination) (Destination, netip.Addr, error) {
    var ip netip.Addr
    if d.Domain == "" && d.IP == "" {
        return d, ip, fmt.Errorf("destination needs a domain or an IP")
    }
    if d.Domain != "" {
        v, err := normalizeDomain(d.Domain)
        if err != nil {
            return d, ip, err
        }
        d.Domain = v
    }
    if d.IP != "" {
        a, err := netip.ParseAddr(d.IP)
        if err != nil || a.Zone() != "" {
            return d, ip, fmt.Errorf("invalid destination IP %q", d.IP)
        }
        ip = a.Unmap() // ::ffff:10.1.2.3 与 10.1.2.3 命中同样的规则
    }
    d.Protocol = strings.ToLower(d.Protocol)
    if d.Protocol != "" && d.Protocol != "tcp" && d.Protocol != "udp" {
        return d, ip, fmt.Errorf("destination protocol must be tcp or udp")
    }
    if c.usesL4 && (d.Protocol == "" || d.Port == 0) {
        return d, ip, fmt.Errorf("destination needs protocol and port: this policy has protocol/port predicates")
    }
    return d, ip, nil
}

// 求值顺序与 ROUTING-AND-EGRESS §4 一致
func (c *Compiled) Evaluate(ctx Context, d Destination) (Decision, error) {
    d, ip, err := c.normalizeDestination(d)
    if err != nil {
        return Decision{}, err
    }
    var rules, defaults []compiledRule
    for _, r := range c.rules {
        if !scopeMatches(r.Scope, ctx) || !matches(r, d, ip) {
            continue
        }
        if r.Effect == "deny" { // 第 1 步：任何命中的拒绝都是否决
            return Decision{Action: Action{Kind: "deny"}, RuleIDs: []string{r.ID}, Reason: "security deny rule", ScopeKind: r.Scope.Kind}, nil
        }
        if r.Match.Kind == "any" {
            defaults = append(defaults, r)
        } else {
            rules = append(rules, r)
        }
    }
    if len(rules) > 0 { // 第 2 步：目的地规则，先作用域，再具体度
        return pick(rules, "destination rule: narrowest scope, then most specific match")
    }
    if len(defaults) > 0 { // 第 3 步：作用域默认，取最窄的
        return pick(defaults, "scoped default: narrowest scope")
    }
    return Decision{Action: c.policy.Default, Reason: "policy default"}, nil
}
```

`pick` 就是原来的排序加同级冲突判断。证据目录里有两份内容相同的完整补丁：`_fix/policy-fix.patch` 针对未格式化的 `3430f07`，`_fix/policy-fix-after-gofmt.patch` 针对全量 `gofmt` 之后的代码。两份都验证过：可以 `git apply`，应用后 `go vet` 和 `go test -race ./...` 全部通过。补丁之后的行为：

- 向量 1 通过：`api.example.com` 走 US，其他流量走 SG。
- `::ffff:10.1.2.3` 被拒绝；带 zone 的地址、缺协议或端口、空目的地都报错。
- 同作用域的静态冲突在编译期报错。补丁已经把项目自己的 `TestEqualPrecedenceConflict` 改成断言编译期错误，并新增一个测试文件，覆盖 §4 的向量、作用域默认、跨组冲突和目的地归一化。
- 还没解决：未知的作用域 ID 仍能编译，这要等清单层。带协议或端口的 `any` 规则在补丁里也算作用域默认，需要你们定一下并补一个测试向量。

### 3.2 internal/enrollment

值得保留：令牌只存 SHA-256 哈希、常数时间比较、用 CAS 保证只消费一次并有并发测试、批准的角色必须是申请角色的子集、时间由调用方传入。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-05 | P0 | 见第 1 节 | 见第 1 节 | 下面的代码 |
| CR-10 | P1 | `enrollment.go:24`、`:25-33`、`:69` | 状态机和 NetBird 的实际流程对不上。`Consume` 要求传入 peer ID，可 peer 要等设备用 setup key 注册之后才存在。过期的请求永远停在 APPROVED。没有记录审批人，而 DATA-MODEL 要求记录。setup key 的有效期最短 24 小时，MRSN 的令牌最长才 24 小时 | 状态改为 PENDING、APPROVED、PROVISIONING、ACTIVE 四步，另有 REJECTED、EXPIRED、REVOKED。每一步幂等、可重入。peer 注册后立刻删除 setup key；过期、拒绝、撤销时一并清理 NetBird 一侧 |
| CR-16 | P1 | `sqlite_store.go:22-29`、`:37`、`:57` | 模块里没有 SQLite 驱动，唯一的测试只检查了空连接，这些 SQL 从未被 Go 执行过。时间戳格式会去掉尾部的零，文本顺序不等于时间顺序：`12:00:00Z` 排在 `12:00:00.5Z` 之后。主键冲突时返回普通错误，而 `MemoryStore` 返回 `ErrConflict`。`id` 列允许 NULL。CAS 语句会改写 `token_hash` 和 `expires_at` | 选定驱动，在 CI 里对真实数据库跑并发消费测试。时间戳用定宽格式或整数。`id` 加 NOT NULL。CAS 只更新状态和内容 |

设备签名的校验（CR-05）：

```go
// 设备对这段内容签名。它绑定了请求和令牌；Consume 只能成功一次，签名挪不到别的请求上
func consumeMessage(requestID string, tokenHash [32]byte) []byte {
    return []byte("mrsn-enroll-v1\x00" + requestID + "\x00" + hex.EncodeToString(tokenHash[:]))
}

// Consume 里缺的就是这一步。请求里要保存 Ed25519 公钥本身（32 字节），不能只存指纹
func verifyPossession(pub ed25519.PublicKey, requestID string, tokenHash [32]byte, sig []byte) bool {
    return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, consumeMessage(requestID, tokenHash), sig)
}
```

怎么把入网请求和 NetBird 的 peer 对上（CR-10）：建议每个请求建一个专用的隔离组，setup key 的 `auto_groups` 只填这个组。设备注册之后，组里出现的那个 peer 就是它。MRSN 记下 peer ID，核对无误后再把它移进正式的组。

隔离组不被任何策略引用，所以 peer 在移组之前没有任何访问权，前提是 Default 策略已经删除（CR-19）。NetBird 的审计事件里还有 `setupkey.peer.add`，可以作为第二种办法。两种办法都没有在真实实例上验证过，这是工作流 A 的一项。

### 3.3 internal/netbird

值得保留：只接受 https、拒绝跨源重定向（令牌不会被带到别的主机）、响应大小有上限、所有调用带 context、有效期范围与 API 一致。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-04 | P0 | 见第 1 节 | 见第 1 节 | 下面的代码 |
| CR-14 | P1 | `client.go:123-124`、`:129` | 路径先转义、再拼进 `URL.Path`，于是被二次转义：`peer id` 发出去是 `peer%2520id`。校验只排除了空串和 `/`，`..` 能通过，请求会发往 `/api/peers/..` | ID 用严格的字符集校验，只收字母、数字、`-` 和 `_`，通过后直接拼接，不再转义 |
| CR-19 | P1 | 适配器里没有对应的方法 | NetBird 会自动创建一条 Default 策略，用 All 组做源和目的，允许所有 peer 互通。它在，默认拒绝就不成立 | 适配器补上策略的读取和删除。`mrsn substrate doctor` 检查四项：版本等于固定版本、Default 策略不存在、All 组没有被任何策略引用、没有残留的 setup key |
| CR-20 | P2 | `client.go:20-25`、`:39-40`、`:54-63`、`:137` | 用 `%+v` 打印客户端会带出 API 令牌。调用方传入的 HTTP 客户端没设超时时，不会补默认值。`Peer` 结构缺少 `groups` 字段，`ipv6` 这个字段名没有对固定版本核对过。`resp.Body.Close()` 的错误未处理 | 给 `Client` 实现 `String` 和 `GoString`。超时为 0 时补 15 秒。字段对照固定版本的 OpenAPI 规范 |

CR-04 和 CR-14 的修复：

```go
// setup key 的 ID：服务端类型是字符串，文档示例印成了数字，两种都收
type SetupKeyID string

func (s *SetupKeyID) UnmarshalJSON(b []byte) error {
    b = bytes.TrimSpace(b)
    if len(b) > 0 && b[0] == '"' {
        var v string
        if err := json.Unmarshal(b, &v); err != nil {
            return err
        }
        *s = SetupKeyID(v)
        return nil
    }
    var n json.Number
    if err := json.Unmarshal(b, &n); err != nil {
        return err
    }
    *s = SetupKeyID(n.String())
    return nil
}

var resourceID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// 只接受普通标识符，".."、"/"、"?"、"%" 进不了 URL，也就不需要转义
func resourcePath(collection, id string) (string, error) {
    if !resourceID.MatchString(id) {
        return "", fmt.Errorf("%w: invalid %s ID", ErrInvalidConfig, collection)
    }
    return "/api/" + collection + "/" + id, nil
}
```

### 3.4 internal/egress

值得保留：默认 fail-closed、fail-open 必须显式允许、IPv6 被阻止时 fail-open 也绕不过去、非法的遥测值不参与排序、同分时按 ID 排序，结果是确定的。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-11 | P1 | `selector.go:35-46`、`:93`、`:105-112` | 候选没有“测量时间”。从未测量过的候选，延迟是 0，会赢过所有测过的候选 | 候选带上测量时间。没有测量、或测量已过期的候选不参与自动选择 |
| CR-12 | P1 | `selector.go:105-112` | 选择是无状态的。延迟只有 0.1 毫秒的抖动时，10 次求值换了 9 次出口。ROUTING §7 要求滞回和最短驻留 | 请求里带上当前出口和选定时间。新出口至少快 20 毫秒且快 20% 才切换，切换后至少停留 30 秒；当前出口不合格时立即切换。原型在证据目录 |
| CR-13 | P1 | `selector.go:47-59`、`:103`、`:118` | `AllowedDestinations` 里的 `*` 让出口接受任何目的地。FIXED 模式下主出口的 ID 写错不报错，静默走备用，原因还写成“主出口不合格”。请求里没有源设备，ROUTING §6 的“源已授权”和“无环路”无从检查 | 去掉 `*`，或要求单独批准。主出口和备用出口的 ID 必须都在候选里，否则报错。请求加上源设备，候选等于源设备时排除 |

### 3.5 internal/firewall

值得保留：不生成任何命令、`ApplyEnabled` 恒为 false、覆盖网连通和控制台恢复都验证过才出计划、回滚窗口限制在 2 到 30 分钟。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-06 | P0 | 见第 1 节 | 见第 1 节 | 下面的两个模型 |
| CR-22 | P2 | `plan.go:24-25`、`:46`、`:63-65`、`:73` | `rollback_after` 序列化成纳秒数，5 分钟是 `3e+11`。两个“已验证”标志只是布尔值，没有验证时间和证据。只给 IPv4 网段也能出计划，而文档写的是双栈都要给。第 73 行的赋值没有用 | 用秒数或 `5m` 这样的字符串。标志换成带时间和操作者的记录，并设有效期。检查两个地址族都在 |

Linux 的模型：只新增一张 MRSN 自己的表，不动任何已有规则，回滚就是删掉这张表。

```nft
table inet mrsn_guard {
  set overlay4 { type ipv4_addr; flags interval; elements = { 100.96.0.0/16 } }
  set overlay6 { type ipv6_addr; flags interval; elements = { fd00:1234::/64 } }
  set mgmt_tcp { type inet_service; elements = { 22, 3389 } }

  chain input {
    type filter hook input priority -10; policy accept;
    ct state established,related accept
    iifname "wt0" ip saddr @overlay4 tcp dport @mgmt_tcp accept
    iifname "wt0" ip6 saddr @overlay6 tcp dport @mgmt_tcp accept
    tcp dport @mgmt_tcp drop
  }
}
```

这张表通过了语法检查，并在命名空间里验证过三点：来源在覆盖网段内且从指定接口进入时可连；来源不在网段内时被拦；删表后恢复。几点说明：

- 表里的 accept 只表示“本表不拦”，放行与否仍由主机原有的防火墙决定。所以原有规则一条都不用动，也不需要知道它们的 ID。
- `established` 那一行的用意是不切断已经建立的公网会话，管理员可以留着它验证覆盖网登录，再决定是否回滚。这一点依赖连接跟踪，我没有实测，要在金丝雀主机上确认。
- Docker 发布的端口走 forward 路径，而且 DNAT 之后端口已经被改写，要按连接的原始目的端口匹配，也就是 `ct original proto-dst`。这部分我只做了语法检查。

Windows 的模型：Defender 防火墙默认阻止入站，放行规则是例外，而阻止规则优先于放行规则。所以不能用“阻止全部，再放行覆盖网”的写法。现有的“禁用确切的公网规则，新增限定范围的放行规则”是对的，但要去掉不限协议和端口的第一条，并把放行规则限定到覆盖网接口和覆盖网段。我没有在 Windows 上执行过。

### 3.6 internal/regions

值得保留：地区代码和策略类分开、别名不能有歧义、未知字段报错。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-21 | P2 | `registry.go:27`、`:53-68` | 注册表用普通 map，没有锁。`Add` 和 `Resolve` 并发时，竞态检测器报 DATA RACE。`configs/regions.json` 没有被任何 Go 代码加载 | 去掉运行时的 `Add`，注册表加载之后只读；新增地区走配置文件和策略版本。加一个加载 `configs/regions.json` 的测试 |

## 4. 优化建议

这些不是缺陷，是让后面的开发更省事的调整，按收益排序。

1. **先定出口选择在哪一层执行。** NetBird 从 v0.82.0 起自带这套逻辑：同一条路由的多个路由 peer，在 metric 和连接类型相同时取延迟最低的；延迟至少改善 20 毫秒且 20% 才切换，切换后 30 秒内不再因延迟切换，故障切换不受这个限制。固定的 v0.84.1 晚于这个版本。所以 CIDR 路由的主备和就近选择可以交给 NetBird，MRSN 只下发 metric；`internal/egress` 只留给 MRSN 自己转发的路径，也就是域名代理选上游。这样能少写、少测一个容易出错的部件，需要在实验实例上确认。
2. **加一个清单层，作为唯一的事实来源。** 现在 6 个包之间没有任何相互引用，只有命令行工具引用了 policy。把设备、组、地区、已批准的角色放在一处，策略编译、出口候选、入网批准都从它读。CR-08 和 CR-09 会一起解决，不同组之间的冲突也能在校验期查出来。
3. **适配器对照固定版本的 OpenAPI 规范。** NetBird 服务端的 API 类型是从 OpenAPI 规范生成的，手写结构体容易出 CR-04 这样的错。两种做法都可以：从 v0.84.1 的规范生成类型后提交进仓库；或者保留手写，用实验实例录下的真实响应做回放测试。两种都不增加运行时依赖。
4. **给策略加版本哈希。** DATA-MODEL 要求策略版本不可变并带内容哈希，现在的决策输出里没有。把规范化后的策略算 SHA-256，写进每个 `Decision`，审计时才知道一个决策出自哪一版策略。
5. **给错误分类。** `internal/policy` 的错误都是纯字符串。定义几个可判断的错误，区分输入非法、策略冲突和未知引用，命令行工具用不同的退出码。
6. **代码写成常规的 Go 风格。** 现在一行里有多条语句，`gofmt` 之后行数从 1112 变成 2193。格式化之后审查和 diff 才看得清，这也是下一轮审核的前提。

## 5. 测试与 CI

项目自带的检查全部通过，但覆盖面还撑不起“已验证”的说法。

| 包 | 测试函数 | 语句覆盖率 | 最该补的测试 |
| --- | --- | --- | --- |
| policy | 9 | 74.5% | §4 的 4 个向量；地址的等价写法；缺协议或端口；静态冲突 |
| enrollment | 12 | 61.7% | 签名校验；过期之后的状态；真实 SQLite 上的并发消费 |
| netbird | 5 | 62.6% | 真实响应的回放；ID 的两种写法；创建后失败时的清理 |
| egress | 9 | 75.4% | 未测量的候选；抖动下不换出口；主出口 ID 写错 |
| firewall | 8 | 90.5% | 生成的规则集在网络命名空间里端到端验证 |
| regions | 8 | 81.0% | 加载 `configs/regions.json`；示例里的地区 ID 能解析 |
| cmd/mrsn-policy-check | 0 | 0% | 用示例文件跑 validate 和 eval，比对输出 |

证据目录里的 28 个复现用例可以作为回归测试的起点：其中 22 个断言的是期望行为，修复后应当通过。有 2 个要按最终的修法调整断言：带 zone 的地址和缺协议端口这两种情况，补丁选择报错，而不是返回 deny。防火墙的用例要随新模型重写。

| 编号 | 级别 | 位置 | 现象 | 修复 |
| --- | --- | --- | --- | --- |
| CR-15 | P1 | `.github/workflows/go.yml:18` | 这一步用 `gofmt -w` 在 CI 的工作目录里把文件改掉，只有语法错误才会失败。15 个 Go 文件里 14 个没有格式化。实现审查文档的第 140 和 251 行把它记成了“gofmt 通过” | 改成检查，见下面的片段。先单独提交一次全量格式化 |
| CR-24 | P2 | `go.mod:3`、`go.yml:11-16` | Go 1.23 已经不在支持期：Go 只维护最新的两个大版本，现在是 1.26 和 1.27。Action 按标签引用，而标签可以被改写。只在 Ubuntu 上跑，而目标系统包括 Windows 11 | 升到受支持的版本，CI 用 `go-version-file: go.mod`。Action 固定到提交哈希。加 `windows-latest`。加 `staticcheck` 和 `govulncheck` |
| CR-25 | P2 | `docs/09-review/IMPLEMENTATION-REVIEW-2026-12-03.md` | 文档是一段段追加的，早期的结论没有随代码更新，读者分不清哪句还成立。它如实标注了“独立审核待做”，这一点做得对 | 改成一张当前状态表，每条结论带提交号；历史放到文末 |

CI 里的格式检查和示例求值可以这样写：

```yaml
      - name: gofmt
        run: |
          out="$(gofmt -l .)"
          if [ -n "$out" ]; then echo "$out"; exit 1; fi
      - run: go vet ./...
      - run: go test -race -count=1 ./...
      - run: go run ./cmd/mrsn-policy-check validate examples/policy.json
      - run: go run ./cmd/mrsn-policy-check eval examples/policy.json examples/context.json examples/destination.json
```

## 6. 建议的修复顺序

P0 修完之前不要新增包。每一步单独提交，提交说明里写上对应的 CR 编号，下一轮审核可以逐条核对。

1. 全量 `gofmt`，并把 CI 的格式步骤改成检查（CR-15）。这一步不改逻辑，单独一个提交。
2. 策略引擎：CR-01、CR-02、CR-03、CR-07，连同 §4 的 4 个向量测试。格式化之后，用针对 gofmt 后代码的那份补丁，测试已包含在内。
3. NetBird 客户端：CR-04、CR-14、CR-20。同时起一个固定 v0.84.1 的实验实例，录下真实响应做回放测试。
4. 入网：CR-05、CR-10。隔离组的办法要先在第 3 步的实例上验证。
5. 防火墙计划：按 3.5 重写模型（CR-06、CR-22）。只做计划，不做执行器。
6. 清单层和策略 schema（CR-08、CR-09），然后是出口选择（CR-11 到 CR-13）。出口选择动手之前，先按第 4 节第 1 条定下执行层。
7. 其余的 P1 和 P2：CR-16 到 CR-19、CR-21、CR-23 到 CR-25。

Phase 0 的真实主机测试仍然是整个项目最大的未知数。它需要你提供主机，可以和上面的步骤并行。

## 7. 验证记录

所有结论都在提交 `3430f07` 的干净副本上复现过。证据文件和这份报告在同一个分支里，位于 `docs/09-review/evidence-2026-12-03/`，其中的 README 写了每一项怎么重跑。

| 做了什么 | 结果 |
| --- | --- |
| 项目自带的检查：`go build`、`go vet`、`go test -race -cover`、两个命令行示例 | 全部通过；覆盖率见第 5 节 |
| `gofmt -l .` | 15 个文件列出 14 个；格式化后 1112 行变成 2193 行；39 行超过 200 个字符 |
| Windows 交叉编译和 `go vet` | 通过 |
| `golangci-lint` 2.5.0 | 4 个小问题：`client.go:137`、`plan.go:73`，以及两处可以化简的条件 |
| 28 个复现用例 | 22 个以断言失败证实了缺陷，6 个记录了当前行为 |
| 策略修复补丁 | 结果见 3.1 |
| 其余修复原型，共 7 个测试 | 全部通过 |
| nftables 实验，共 8 步 | 结果见第 1 节的表和 3.5 |
| SQLite 语句，用 Python 的 sqlite3 模块执行 | 建表和 CAS 语句可用；重复主键、NULL 主键、时间戳排序这三个问题得到确认 |
| GitHub | 草稿 PR #1；分支头的两次 CI 运行都是成功状态 |

没有验证的部分：

- 没有连真实的 NetBird 实例。适配器的结论来自官方文档和服务端公开的 Go 类型（v0.36.6 的页面），固定的 v0.84.1 上的行为要在实验实例上确认。
- 没有用 Go 的 SQLite 驱动执行过存储层。
- 没有在 Windows 上执行任何东西，只做了交叉编译。
- nftables 实验在网络命名空间的环回接口上进行，没有真实的覆盖网接口，也没有实测 forward 路径。
- 本地用的是 Go 1.24.7，CI 用的是 1.23.x。

来源：

- [NetBird API：Setup Keys](https://docs.netbird.io/api/resources/setup-keys)
- [NetBird 服务端 API 类型，v0.36.6](https://beta.pkg.go.dev/github.com/netbirdio/netbird@v0.36.6/management/server/http/api)
- [NetBird：Understanding Groups and Access Policies](https://docs.netbird.io/manage/access-control)
- [NetBird：How Routing Peers Work](https://docs.netbird.io/manage/networks/how-routing-peers-work)
- [NetBird：Automated setup with a Personal Access Token](https://docs.netbird.io/selfhosted/automated-setup)
- [Go Release History](https://go.dev/doc/devel/release)
- [Microsoft Learn：Windows Firewall rules](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules)

## 8. 待所有者确认的 3 个问题

这 3 个问题在原文档里以评论的形式留给了所有者，评论不随导出进入本文件，所以列在这里。答复之前，前两个按推荐做法实现，并在提交说明里注明；第 3 个要引入模块的第一个第三方依赖，等答复。

- [ ] **`any` 规则的语义（CR-01）。** 推荐：`any` 规则就是该作用域的默认出口，补丁按这个做。备选：另加一个独立的默认字段，`any` 保持普通目的地规则。
- [ ] **地区作用域引用什么（CR-08）。** 推荐：引用地区代码（`HK`、`US`、`MY`、`CN-MAINLAND`），与蓝图向量里的写法一致；需要按策略类写规则时，再加一个独立的作用域类型。备选：直接引用策略类。
- [ ] **SQLite 驱动（CR-16）。** 推荐：纯 Go 驱动，交叉编译到 Windows 不需要 cgo。备选：cgo 驱动；或者 V1 先不落库。
