# varwof-types

> AIC、能力声明、主体标识、委托授权等核心共享类型定义库（含 AIC-JWT 的 DA claim set `da.ver=3`）

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/varwof/types)](https://pkg.go.dev/github.com/varwof/types)

> ⚠️ **预览版** — 不可用于生产环境。API 和功能可能在正式发布前发生变更。

[English](README.md)

## 什么是 varwof-types？

为 varwof PKI 套件提供核心共享类型定义：AIC、Capability、PrincipalUid、DelegationAuthorization、PrincipalAuthorization 等。基于 Go 标准库，并使用 Cloudflare CIRCL 提供 ML-DSA（FIPS 204）支持；被 core、gateway-core、register 等所有模块引用。

## PQC 支持

- **X.509 AIC**：支持纯 ML-DSA-44/65/87（RFC 9881）与 Composite ML-DSA（RFC 10073；实现 18 种中的 16 种，两种 brainpool 组合 fail-closed）。证书/CSR 创建、证书链验证以及 PKCS#8/PEM 密钥辅助函数均覆盖 PQC 密钥。
- **AIC-JWT**：支持 ML-DSA JOSE 算法（`ML-DSA-44`、`ML-DSA-65`、`ML-DSA-87`；RFC 9964）与 `AKP` JWK 密钥。本版未启用 Composite JOSE 算法。默认强制执行 `cnf` proof-of-possession；显式无约束 bearer 模式为 `VerifyOptions.AllowUnconstrainedBearer`。
- **部署策略**：`AlgorithmPolicy{RequirePQC: true}` 会 fail-closed 拒绝 classical-only 签名。`ValidateAICPolicy` 检查 DelegationAuthorization 签名，`ValidateCertificatePolicy` 检查证书外层签名与 subject key，`ValidateAICPolicyWithCertificates` 检查整条授权路径；`aicjwt.VerifyOptions.RequirePQC` 对外层 JWT 与 DA JWT 应用同一策略。
- **密钥绑定哈希**：默认 SHA-256；`PrincipalUid.hashAlgo` 支持 SHA-384、SHA-512、SHA3-256、SHA3-384、SHA3-512。X.509 `AgentKeyBinding` 仅允许 SHA-256，且必须显式编码 SHA-256；省略或其他算法一律拒绝。
- **委托深度**：本版仅支持单跳委托（`chainDepth = 0`）。`ValidateDelegationDepthControl` 拒绝 `chainDepth > 0`；多跳链不在本版范围内，应使用 [ASOR](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/)。

## 快速开始

```go
import pki "github.com/varwof/types"

aic, err := pki.ParseAIC(cert)
err = pki.ValidateAIC(aic)
matched := pki.MatchCapability("acme/mysql-v1:query:users", "acme/mysql-v1:query:*")
```

## 安装

```bash
go get github.com/varwof/types@v0.8.0
```

## 核心类型

| 类型 | 说明 |
|------|------|
| `AIC` | Agent Identity Certificate 扩展结构 |
| `Capability` | 能力声明（schemeId + capabilityId） |
| `PrincipalUid` | 主体标识（SPKI 公钥哈希） |
| `DelegationAuthorization` | 委托授权签名；DA 版本 2 在 `DelegationAuthTBS` 中携带由主体签名的 `AgentKeyBinding`（agent SPKI 哈希绑定）——v1 必须缺席、v2 必须携带且显式 SHA-256，新签发一律 v2 |
| `AgentKeyBinding` | DA v2 的 agent 密钥绑定：`keyHash` = SHA-256(agent SPKI DER)，`hashAlgo` 必须存在且为 SHA-256 |
| `DelegationDepthControl` | AIC 委托深度控制；本版仅接受 `chainDepth = 0` |
| `SupervisionEvent` | 统一监督事件（事前/事中/事后：consent/denied/step_up/approval/break_glass/override） |
| `PrincipalAuthorization` | 主体授权策略 |

### 委托授权（DA）版本

两个载体对同一委托授权谱系使用不同的版本号（AIC-JWT -03 §5.4）：

| 载体 | 当前 | 旧版 | agent 密钥绑定 |
|---|---|---|---|
| X.509 AIC（`DelegationAuthTBS.version`） | v2 | v1 | `AgentKeyBinding`：`keyHash` = SHA-256(agent SPKI DER)，`hashAlgo` 必须存在且为 SHA-256；v2 必须携带，v1 必须缺席 |
| AIC-JWT（`da.ver`） | 3 | 2 | `agent_key_binding`：`{hash_alg, key_hash}`，`hash_alg = "sha-256"`，`key_hash` = base64url(SHA-256(SPKI DER))；`da.ver=3` 必须携带，`da.ver=2` 必须缺席 |

对应关系：X.509 AIC DA v1 <-> JWT `da.ver=2`；X.509 AIC DA v2 <-> JWT
`da.ver=3`。新签发的委托在两个载体都使用当前版本，其它版本值一律拒绝。

types 是 varwof 生态的**类型基础层**。本项目是 [Open Invention Network](https://openinventionnetwork.com/) 成员。

## 链接

| | |
|---|---|
| 主页 | https://varwof.com |
| 社区 | https://varwof.org |
| IETF 草案 | [draft-wei-aic-identity-cert](https://datatracker.ietf.org/doc/draft-wei-aic-identity-cert/) |
| AIC X.509（文档副本） | [draft-wei-aic-identity-cert-03.md](docs/draft-wei-aic-identity-cert-03.md)（另有 `.xml` / `.txt` / `.html`） |
| AIC-JWT（文档副本） | [draft-wei-aic-jwt-03.md](docs/draft-wei-aic-jwt-03.md)（另有 `.xml` / `.txt` / `.html`） |
| 许可证 | Apache-2.0 |
| 成员 | [Open Invention Network](https://openinventionnetwork.com/) |

## 社区

问题、反馈与移植状态：[AIC Discussions](https://github.com/varwof/aic-jwt/discussions)
