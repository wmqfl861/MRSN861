# 独立代码审核的证据（2026-12-03）

对应报告：[`../INDEPENDENT-CODE-REVIEW-2026-12-03.md`](../INDEPENDENT-CODE-REVIEW-2026-12-03.md)。
审核对象：分支 `feature/route-a-foundation`，提交 `3430f07`。

这里的每一项都可以重跑。`_repro` 和 `_fix` 两个目录名以下划线开头，`go build ./...`、`go vet ./...`、`go test ./...` 不会扫到它们，放在仓库里不影响构建和 CI。其中的 Go 文件都已 `gofmt`。

我的环境：Linux amd64，Go 1.24.7，nftables 1.0.9，SQLite 3.53.1（Python 的 sqlite3 模块）。

## 1. 复现用例（28 个）

在 `3430f07` 的干净检出里执行：

```sh
cp -r docs/09-review/evidence-2026-12-03/_repro/internal .
go test -race -count=1 -run TestReview -v ./...
rm internal/*/zz_review_test.go
```

预期：22 个 FAIL，6 个 PASS。FAIL 的用例断言的是期望行为，失败信息里写着实际现象；PASS 的用例只把当前行为打印出来。我这里的完整输出在 [`repro-output-3430f07.txt`](repro-output-3430f07.txt)。

| 包 | 用例 | 编号 | 在 3430f07 上 |
| --- | --- | --- | --- |
| policy | `TestReview_Vector1_RegionDestinationRuleVsDeviceDefault` | CR-01 | FAIL |
| policy | `TestReview_ScopedEgressDefaultIsNotExpressible` | CR-01 | PASS（记录） |
| policy | `TestReview_IPv4MappedIPv6BypassesCIDRDeny` | CR-02 | FAIL |
| policy | `TestReview_ZonedIPv6BypassesCIDRDeny` | CR-02 | FAIL |
| policy | `TestReview_DenyWithProtocolPredicateSkippedWhenCallerOmitsProtocol` | CR-03 | FAIL |
| policy | `TestReview_EmptyDestinationGetsARoute` | CR-03 | FAIL |
| policy | `TestReview_MalformedDomainOnlyRejectedIfADomainRuleIsInScope` | CR-03 | FAIL |
| policy | `TestReview_CompileAcceptsStaticallyConflictingRules` | CR-07 | FAIL |
| policy | `TestReview_UnknownScopeIDIsSilentlyInert` | CR-08 | FAIL |
| policy | `TestReview_TLDWideSuffixAccepted` | CR-23 | PASS（记录） |
| netbird | `TestReview_SetupKeyStringIDLeavesOrphanKey` | CR-04 | FAIL |
| netbird | `TestReview_PeerIDWithSpecialCharsIsDoubleEncoded` | CR-14 | FAIL |
| netbird | `TestReview_TokenPrintedByFormatting` | CR-20 | FAIL |
| netbird | `TestReview_InjectedClientWithoutTimeoutIsKeptAsIs` | CR-20 | FAIL |
| enrollment | `TestReview_ConsumeNeedsNoProofOfPossession` | CR-05 | FAIL |
| enrollment | `TestReview_ApprovedRequestNeverLeavesApprovedAfterExpiry` | CR-10 | FAIL |
| enrollment | `TestReview_WhoApprovedIsNotRecorded` | CR-10 | PASS（记录） |
| enrollment | `TestReview_TimestampTextDoesNotSortChronologically` | CR-16 | FAIL |
| egress | `TestReview_UnmeasuredCandidateWinsAutomaticSelection` | CR-11 | FAIL |
| egress | `TestReview_SelectionFlapsOnNoise` | CR-12 | FAIL |
| egress | `TestReview_FixedModeTypoInPrimaryIsSilent` | CR-13 | FAIL |
| egress | `TestReview_WildcardAllowlistAcceptsAnyDestination` | CR-13 | FAIL |
| egress | `TestReview_SelfEgressCannotBeDetected` | CR-13 | PASS（记录） |
| firewall | `TestReview_PlanAsReviewersSeeIt` | CR-06、CR-22 | FAIL |
| firewall | `TestReview_IPv4OnlyOverlayAccepted` | CR-22 | PASS（记录） |
| firewall | `TestReview_LinuxAndWindowsGetTheSameModel` | CR-06 | PASS（记录） |
| regions | `TestReview_ExampleRegionIDsDoNotResolve` | CR-08 | FAIL |
| regions | `TestReview_RegistryIsNotSafeForConcurrentUse` | CR-21 | FAIL（DATA RACE） |

修复之后，这些用例可以作为回归测试的起点。有两个要按最终的修法调整断言：`TestReview_ZonedIPv6BypassesCIDRDeny` 和 `TestReview_DenyWithProtocolPredicateSkippedWhenCallerOmitsProtocol` 断言的是返回 deny，而下面的补丁选择报错。防火墙的用例要随新模型重写。

## 2. 策略修复补丁（CR-01、CR-02、CR-03、CR-07）

两份补丁内容相同，只是针对的基线不同：

- `_fix/policy-fix.patch`：针对未格式化的 `3430f07`。
- `_fix/policy-fix-after-gofmt.patch`：针对执行过 `gofmt -w .` 的 `3430f07`。

```sh
git apply --check docs/09-review/evidence-2026-12-03/_fix/policy-fix-after-gofmt.patch
git apply docs/09-review/evidence-2026-12-03/_fix/policy-fix-after-gofmt.patch
go vet ./... && go test -race -count=1 ./...
```

补丁做了四件事：

1. `internal/policy/policy.go`：`Compiled` 增加 `usesL4` 字段；`Compile` 在规则带协议或端口时置位，并在返回前调用 `checkStaticConflicts`；删除旧的 `Evaluate` 和 `matches`。
2. 新文件 `internal/policy/policy_eval.go`：`normalizeDestination`、新的 `Evaluate`、`pick`、`matches`、`checkStaticConflicts`。
3. 新文件 `internal/policy/policy_vectors_test.go`：蓝图 §4 的测试向量、作用域默认、跨组冲突、目的地归一化。
4. `internal/policy/policy_test.go`：`TestEqualPrecedenceConflict` 改为断言编译期报错。

两份补丁都在干净副本上验证过：能应用，`go vet` 和 `go test -race ./...` 全部通过。如果因为格式化工具版本不同而对不上上下文，两个新文件可以从补丁里原样取出，其余两处按上面的说明手工修改。

补丁没有解决的：未知的作用域 ID 仍能编译（CR-08，要等清单层）；带协议或端口的 `any` 规则被当作作用域默认，这一点需要在蓝图里定下来。

## 3. 其余修复原型（7 个测试）

```sh
cp -r docs/09-review/evidence-2026-12-03/_fix/internal .
go test -count=1 -run 'TestFix_' -v ./...
rm internal/*/zz_fix_test.go
```

这些是写在测试文件里的原型，用来说明修法并证明它能工作，不是成品代码：

| 文件 | 内容 | 编号 |
| --- | --- | --- |
| `_fix/internal/netbird/zz_fix_test.go` | `SetupKeyID`（同时接受字符串和数字）、`resourcePath`（严格的 ID 校验）、`Client.String` | CR-04、CR-14、CR-20 |
| `_fix/internal/enrollment/zz_fix_test.go` | Ed25519 私钥持有证明；定宽时间戳 | CR-05、CR-16 |
| `_fix/internal/egress/zz_fix_test.go` | 滞回、最短驻留、测量有效期 | CR-11、CR-12 |
| `_fix/internal/policy/zz_fix_test.go` | JSON 重复键检测 | CR-17 |

注意：netbird 的原型给 `Client` 定义了 `String`，所以把 `_repro` 和 `_fix` 同时放进去时，`TestReview_TokenPrintedByFormatting` 会变成通过。

## 4. nftables 实验（CR-06）

需要 root、`nft` 和 `python3`。脚本在独立的网络命名空间里运行，不改动主机的防火墙：

```sh
cd docs/09-review/evidence-2026-12-03/nft
sudo unshare -n sh probe.sh
```

预期输出见 [`nft/output.txt`](nft/output.txt)。命名空间里没有真实的覆盖网接口，第 5 到 7 步把环回接口当作“覆盖网接口”来走放行路径。`proposed.nft` 是报告 3.5 里建议的表；`forward-syntax-check.nft` 只做了语法检查。

## 5. SQLite 语句检查（CR-16）

```sh
python3 docs/09-review/evidence-2026-12-03/sqlite/sqlite_check.py
```

它执行的是 `sqlite_store.go` 里的原始 SQL 文本，用的是 Python 自带的 SQLite，不是 Go 驱动。

## 6. 命令行用例（CR-07、CR-17）

```sh
C=docs/09-review/evidence-2026-12-03/cases
go run ./cmd/mrsn-policy-check validate $C/conflict.json   # 3430f07 上输出 policy valid
go run ./cmd/mrsn-policy-check validate $C/dupkey.json     # 3430f07 上输出 policy valid
go run ./cmd/mrsn-policy-check eval $C/dupkey.json $C/ctx.json $C/dest.json   # 得到 direct
```

## 没有验证的部分

没有连真实的 NetBird 实例；没有用 Go 的 SQLite 驱动；没有在 Windows 上执行；nftables 只在环回接口上测过，forward 路径没有实测。
