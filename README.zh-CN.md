# CoSVeil 2.1 (CodeSyncVeil)

> **100% 离线、双向可逆的企业代码库脱敏与 AI 变更精准回填工具（Rust 单二进制 CLI）。**

[English](README.md) | [简体中文](README.zh-CN.md) | [可运行示例](examples/README.md) | [安全边界](SECURITY.md) | [参与贡献](CONTRIBUTING.md)

**CoSVeil（`cosveil`）** 让代码和提问使用同一套脱敏名称。原始仓库保管可逆映射，本地**影子工作区**保管 Git 基线，只有不含 Git 且通过审计的**交付副本**才考虑对外分享。把返回的改动放回影子工作区，即可用原名预览差异、确认后回填。支持 Java、Go、Python 和共享的 Protobuf 契约，以及配套的清单、SQL 和配置文件。网页对话返回的 unified diff 可以直接交给 `ingest` 预览，两边都不会改动，全程不连接模型。

---

## 定位与安全边界

CoSVeil 定位为企业研发流程中的 **本地隐私脱敏层 / 纵深防御工具（Privacy Layer / Defense-in-Depth）**，请结合以下安全边界合理使用：

- **CoSVeil 解决的问题：**
  - 确定性可逆遮蔽硬编码密钥、API Key、AWS Key、JWT、PEM 私钥、JDBC/DSN 密码、RFC 1918 内网 IP、`.internal`/`.corp` 内网域名、员工邮箱与本地绝对路径。
  - 消除源码、目录路径、包名、类名、SQL 表名/字段、MyBatis XML、Maven `pom.xml`、`go.mod` 与 YAML 配置中的公司名、产品名和业务领域专有名词。
  - 按策略清除或替换中文/非 ASCII 内部业务注释，防止业务规则通过注释外泄。
  - 严格隔离映射元数据：`.cosveil/`（配置、映射库 `vault.json` 与影子基线状态 `shadow-state.json`）**仅存在于原始仓库**，永不写入影子工作区。
- **诚实的合规边界：**
  - CoSVeil 是技术防泄密增强手段，不能替代公司信息安全审批、数据分级制度或合规协议；将任何代码（即便已脱敏）交由外部云端模型处理前，仍应遵守企业安全规范。
  - 标识符与文本脱敏无法隐藏高度独特的核心算法数学结构本身。
  - **已审计文本 vs. 原样保留的不可读二进制（Opaque Binary）：** UTF-8 与 UTF-16（LE/BE）文本及配置文件会被完整解码、脱敏并扫描审计；无法解码的二进制文件（如 `.png`、`.jar`、`.pdf`）在导出时原样保留但**不视为已安全审查**，`cosveil audit` 默认将其拦截为 `opaque_binary`（退出码 `2`），除非已排除或通过 `--allow-opaque-ext` 显式放行。
  - **对外交付的范围：** 影子工作区的 `.git/` 仅保存在本地，供回填时比对基线。审计会检查工作文件（包括被 Git 忽略的文件）、链接，以及引用和 reflog 可达的提交历史，但不能证明整个 `.git/`（例如配置、钩子和不可达对象）可安全分享。请使用 `cosveil handoff`，仅在实际待交付副本通过审计后发布不含 `.git/` 的目录；将返回的修改复制回本地影子工作区，再执行回填。
  - 在 `cosveil restore --apply` 回填后，请始终审阅 `--dry-run` 差异并在原始仓库执行完整的编译与自动化测试。
- **默认离线：** CoSVeil 本身不发起网络请求，也不上报遥测。语法解析器与词典内嵌在一个 Rust 可执行文件中；Git 使用空模板并禁用钩子与过滤器。映射状态保存在原始仓库的 `.cosveil/` 中。若显式选用外部加密程序，其联网权限和明文处理方式须由使用方另行控制。

---

## CoSVeil 与其他方案怎么选

- **VS Code 沙箱扩展。** [Repo Cloak](https://github.com/shaznishiraz/repo-cloak-vs-code) 同样支持选择文件、在独立工作区脱敏并回写修改。想在编辑器里点选、拉取和推回文件，可以选它；需要在终端或脚本里处理 Java、Go 或 Python 依赖骨架，并审计无 Git 的交付副本，则更适合 CoSVeil。
- **面向代码片段的 LLM 隐私网关。** CoSVeil 让聊天和影子文件使用同一套名称：Java 类型、文件名和 MyBatis 引用可以一起改名；用 `cosveil prompt` 在本地转换提问与回答，返回的代码改动仍有原始基线可供回填。它不代理模型流量。
- **单文件 Python AST 脚本。** 只想调整一个文件或一条命名规则时，小脚本更好改。改动跨越多个文件时，CoSVeil 额外维护私有逆向映射、记录基线并在回填前检查冲突。选择完整导出的算法，其逻辑在两种方案下都仍然可见。

## 工作流程

```mermaid
flowchart LR
    Orig["原始企业仓库（仅此处保存 .cosveil/ 映射库与状态）"]
    Init["1. cosveil init：扫描密钥与业务词根，写入 .gitignore"]
    Export["2. cosveil export --out shadow：L1/L2/L3 脱敏 + 干净基线提交"]
    Shadow["影子工作区（不含 .cosveil/，不含原始 Git 历史）"]
    Audit["3. cosveil audit shadow：离线隐私与未知词门禁（退出码 0 / 2）"]
    AI["AI 编程助手：修复 Bug、新增函数/结构体/文件"]
    Restore["4. cosveil restore --from shadow：--dry-run 预览 -> --apply 精准回填"]

    Orig --> Init --> Export --> Shadow
    Shadow --> Audit
    Audit -->|"handoff：暂存、审计、发布无 Git 副本"| AI --> Restore --> Orig
    AI -->|"网页回复：unified diff"| Ingest["cosveil ingest：验证补丁、预览、按需回填"] --> Orig
```

---

## 三级脱敏模式（`--level`）

| 级别 | 脱敏范围 | 默认注释策略（`comment_policy = "auto"`） | 适用场景 |
| :--- | :--- | :--- | :--- |
| `l1` | 仅对敏感凭据与基础设施做确定性可逆遮蔽：密钥/密码/AWS/JWT/私钥（`COSVEIL_*_NNNNNN`）、内网 IP（映射为 RFC 5737 测试网段 `198.51.100.x` 等）、内网域名（`svc-*.example.test`）、邮箱（`user*@example.invalid`）与本地路径。 | `keep`（保留注释） | 已获企业授权的模型环境，仅需隔离密码、密钥与内网拓扑。 |
| `l2` *（默认）* | 包含 `l1` + 严格 1 对 1 **双射词根同构映射**：跨代码、包路径、文件名、Protobuf、SQL、YAML、XML 与 `go.mod` 一致替换业务词根，完整保持大小写风格、缩写词边界、单复数形态、Go 导出可见性与 Java 类文件名同步。 | `redact_non_ascii`（将含中文/非 ASCII 的注释替换为安全 ASCII 占位符） | 日常使用外部 AI 工具协助排查 Bug、重构与开发新功能。 |
| `l3` | 包含 `l2`，再跨文件映射 Java、Go 和 Python 的类型、函数或方法、字段和自有包或模块变量，并混淆局部符号、剥离注释。 | `strip`（清除注释） | 即使专有代码用普通英文命名，也能隐藏定义名称。 |

L3 先索引原始仓库中符合导出规则的定义与引用，再改写各文件；即使只导出部分文件，映射仍使用仓库级索引。例如 Java 的 `SpreadQuote` 改为 `CvType123456` 后，文件名、构造函数、导入和 MyBatis 类型属性同步变更。Go 根据导出可见性使用大写或小写开头的 `CvType`、`CvFn`、`CvFld`、`CvVar`；符合条件的局部符号仍使用 `CvSym` / `cvSym`。回填也支持 AI 新建的源文件和文件名，包括 Java `META-INF/services/<接口全名>` 文件名中最后一个点号后的类型名。

不能确定接收者类型的成员、外部接口约定、JavaBean/MyBatis 绑定，以及已有的包名或标签词干映射，不会被强制换成整词代号。Java 子类可继承父类方法来实现外部接口，Go 结构体也可通过嵌入类型实现接口；识别到外部约定时，L3 会保留这些方法名。隐式 JDK 注解（如 `@Deprecated`）不会因项目内存在同名类型而被改名。Go 的显式序列化标签与代码字段名分别处理。审计仍会检查未映射的词和凭据；涉及反射、代码生成或导出范围之外的依赖时，请在实际项目中编译并测试。

---

## Java、Go 和 Python 的语言支持与回填保证

- **Java（`.java`，基于 `tree-sitter-java` AST）：**
  - 五层强同步：目录与 `.java` 文件名、`package` 与内部 `import`、主 `public class`/`interface`/`enum`/`record` 与构造函数、MyBatis XML（`namespace`/`resultType`/`parameterType`）、Maven `pom.xml`（`groupId`/`artifactId`）。
  - 自动保护 JDK 与主流生态（`java.*`、`javax.*`、`jakarta.*`、`org.springframework.*`、`org.apache.ibatis.*`、`org.slf4j.*`、`lombok.*` 以及自定义 `protected_imports`）。
- **Go（`.go`、`go.mod`，基于 `tree-sitter-go` AST）：**
  - **导出可见性不变量：** 导出标识符（大写开头，如 `PayrollLedger`）与非导出标识符（小写开头，如 `payrollCache`）在 L2/L3 导出与回填双向严格保持首字母大小写语义。
  - 同步小写 `package` 声明、结构体标签（`json:"..." db:"..."`）、反引号原生 SQL 字符串以及 `go.mod` 内部模块路径；自动保护 Go 标准库、常见公开第三方模块以及可执行 Go 编译器指令（`//go:build`、`// +build`、`//go:embed`、`//go:generate` 等在 L3 `strip` 下同样完整保留）。
- **Protobuf（`.proto`）：** 包名、Java/Go 生成选项、本地导入路径和文件名与服务源码使用同一套词干。例如，`payroll.proto`、`payroll_pb2`、`PayrollEntry` 和 Java 的 `getPayrollCode()` 在 L2/L3 保持对应；L3 不另给生成接口分配不相干的符号。保留 `google/protobuf/`、`google/api/`、`validate/validate.proto` 导入。以契约为入口的切片会跟随本地导入，`--deps skeleton` 保留依赖的字段编号与 RPC 签名，去掉注释。若切片只选择客户端源码，请用第二个 `--only` 明确加入需要评审的契约。导出不需要安装 protoc 或先生成代码。

- **Python（`.py`、`.pyi`）：** 绝对和相对导入与包路径同步；保留 `__init__.py`、`__main__.py`、私有名称的前导下划线以及双下划线协议。L3 识别自有类型、函数、字段和模块变量，也能同步 `patch("package.service.method")` 等静态引用；属性访问无法确认归属时不猜测。f-string 的文字和插值表达式分别处理。
  - 从 `pyproject.toml`（含 Poetry）、`requirements*.txt`、`setup.cfg` 和 `setup.py` 的字面量元数据识别项目名和依赖。工具不导入项目、不执行安装脚本，也不安装包；动态构造的导入和属性名仍需检查。
- **大小写、缩写词与单复数形态保真：**
  - 精准往返 `PascalCase`、`camelCase`、`snake_case`、`SCREAMING_SNAKE_CASE`、`kebab-case`，正确识别缩写边界（`PayrollID`、`HTTPPayrollClient`、`getPayrollURL`、`XMLPayrollParser`、`isPayrollOK`）与单复数变化（`payroll`/`payrolls`、`subsidiary`/`subsidiaries`、`bonus`/`bonuses`）。
- **多格式配置同步与二进制门禁：**
  - 同步处理 `.sql`、`.yml`/`.yaml`、`.xml`、`.properties`、`.json`、`.toml`、`.md`、`.env`、`go.mod`（支持 UTF-8 与 UTF-16 LE/BE 编码文件）；导出阶段按 fail-closed 严格执行 `.gitignore`（含字符类 `[0-9]`/`[!a-z]`），不可读二进制文件导出时原样保留，并在 `cosveil audit` 中默认按 `opaque_binary` 阻断，需排除或通过 `--allow-opaque-ext` 显式放行。
- **严格双射与冲突拦截：**
  - `.cosveil/vault.json` 内所有命名空间强制 1 对 1 双射（`forward.len() == reverse.len()`），基于 HMAC-SHA256 确定性生成映射；自动规避仓库已有标识符、英文/编程词、语言关键字与标准库冲突，并在 `config.toml` 出现重复映射或非法碰撞时立即报错拦截。
- **精准 `git diff` 回填与 AI 新造符号还原：**
  - 捕获影子工作区自基线提交以来的全部改动（无论已提交还是未提交、新增未追踪文件、重命名或删除）。
  - **支持还原 AI 新造标识符与新文件**（如 AI 在影子仓编写了 `validateVelrikBatch` 或新建 `VelrikAuditHelper.java`，回填时自动还原为 `validatePayrollBatch` 与 `PayrollAuditHelper.java`）。
  - 回填前校验原始文件 SHA-256，检测到本地并发修改冲突时安全中止、不产生半成品污染；采用块级手术式合并，未修改的代码行、原始中文业务注释、换行符（CRLF/LF）与原始 Git 提交历史保持 100% 原样。

---

## 本地编译安装

需要 Rust 工具链 **MSRV `1.64.0`**（`rust-version = "1.64"`，Edition 2021，Linux CI 配置了锁定版本的检查与测试）、C 编译器（用于编译 `tree-sitter`）以及 `git`。测试使用 Go 1.17+ 和带 `javac` 的 JDK 离线编译多文件示例，并用带 SQLite 3.25+ 的 Python 3 执行导出的 SQL。运行 CoSVeil 本身不需要这些测试工具。

```bash
# 在仓库根目录执行：
cargo build --release --locked
```

编译完成后，离线单文件位于 `target/release/cosveil`（Windows 为 `target\release\cosveil.exe`）。

---

正式标签发布包含 Linux x64、macOS arm64/x64 和 Windows x64 的无调试符号可执行文件，以及 `SHA256SUMS.txt`。请先校验压缩包；本地开发构建不等于经过路径检查的发布产物。发布工具链固定为 Rust 1.85.1，兼容性仍用 1.64.0 检查。所有平台都会从压缩包中读回可执行文件，拒绝构建目录和用户目录路径，即使它们来自预编译标准库。Windows 还会拒绝 PDB、CodeView 和网络 DLL 标记。

## 原生桌面伴侣（可选）

将校验过的 **`cosveil-gui`** 与 **`cosveil`** 放在同一目录（Windows 下均为 `.exe`），并确保本机装有 Git。两个程序分别打包；只用 CLI 不需要安装图形库。

```sh
cosveil gui ./my-enterprise-repo
# 非标准安装位置：指定受信任的绝对路径，而非 ./cosveil-gui。
cosveil-gui --repo ./my-enterprise-repo --cli /opt/cosveil/bin/cosveil
```

标题栏显示 *Uninitialized* 时先点 **Init repo**。**Export & slice** 默认完整导出；勾选文件后进入切片模式。即使刷新后最后一个选中文件消失，也不会自动扩大范围：请重新选择文件，或明确点击 **Switch to full export**。**Handoff gate** 先审计影子，再独立审计并发布不含 Git 的交付副本。**Prompt studio** 在本地翻译提问或回复，不调用模型。**Changes** 可预览粘贴或拖入的补丁，也可预览影子工作区的改动；先核对原始侧差异与冲突，再确认回填。更改 **force** 后须重新预览。相对目标路径以所选仓库为起点，例如 `../my-shadow`。

界面只通过本机子进程管道调用 CLI，不启动 localhost 服务、WebView 或浏览器，不发送遥测。**Session credentials** 绑定当前仓库的目录身份；即使路径相同，替换目录也会使会话失效。界面只通过子进程环境将凭据传给 CLI，不写入文件、参数或日志。清除时会擦除界面持有的缓冲区，但不保证擦除创建进程时或操作系统中的临时副本。外部映射库应使用受信任的离线提供程序；JSON 数组中的参数会成为**提供程序的命令行参数**，不要在其中填写密钥。中文显示使用已安装的系统字体。原文片段默认隐藏；提示词、还原的回复、剪贴板与回填差异均应当作私密内容。

脚本可用 `cosveil restore --repo ORIGINAL --from SHADOW --dry-run --json` 读取 `applied`、`baseline_commit`、`plan_digest`、`operations`（操作类型、两侧路径及统一差异）和 `conflicts`。核对后保留相同输入与 force 设置，改用 `--apply --expect-plan <plan_digest>`。即使二进制文件的差异说明相同，只要实际字节不同，CLI 也会在写入前拒绝。`ingest` 支持同一机制；原有文本输出及不带摘要的 CLI 回填仍然可用。

## 快速上手

**不用拿真实项目试。** 准备好 Git 和 v2.1 可执行文件后，在本仓库根目录任选一条：

```powershell
.\examples\run-demo.ps1
```

```sh
sh examples/run-demo.sh
```

两条命令都会将三个 **100% 虚构**的夜班泊位服务复制到新建的临时目录：Spring/MyBatis 任务、Go JSON 服务和带 Protobuf 契约的 FastAPI 服务。你会看到 `MooringPolicy` 在 L3 代码和提问中变成同一别名，在交付目录**旁边**可以打开 `audit.html`。最后用 `ingest` 预览并应用模拟网页回复的补丁：仅把泊位上限从 24 改为 36，原始中文注释不变，映射库仍以密文保存。[查看示例、离线运行原服务或指定已解压的 CLI](examples/README.md)。

### 用在自己的仓库

```bash
# 1. 在原始私有仓库初始化 CoSVeil
#    生成 .cosveil/config.toml 与 .cosveil/vault.json，并自动将 .cosveil/ 追加至 .gitignore
cosveil init ./my-enterprise-repo

# 2. 导出脱敏后的影子工作区（默认级别：l2）
cosveil export ./my-enterprise-repo --out ../my-shadow-repo

# 3. 审计工作文件和可达 Git 历史。影子工作区本身留在本地。
cosveil audit ../my-shadow-repo --vault ./my-enterprise-repo/.cosveil/vault.json --config ./my-enterprise-repo/.cosveil/config.toml
# 退出码 0 = 通过（无阻断项）；退出码 2 = 检出疑似泄露或未映射业务词

# 4. 只交付已通过审计的无 Git 副本；返回的编辑放回本地影子工作区。
cosveil handoff --repo ./my-enterprise-repo --from ../my-shadow-repo --out ../my-handoff
cosveil audit ../my-handoff --vault ./my-enterprise-repo/.cosveil/vault.json --config ./my-enterprise-repo/.cosveil/config.toml --html ../audit.html
cosveil status ./my-enterprise-repo

# 5. 预览逆向映射回填 diff（默认即 dry-run，不改动原始仓库）
cosveil restore ./my-enterprise-repo --from ../my-shadow-repo --dry-run

# 6. 确认无误后正式回填至原始仓库
cosveil restore ./my-enterprise-repo --from ../my-shadow-repo --apply
```

---

## CLI 命令参考

完整的互斥形式见[架构文档中的 v2.1 命令速查](docs/ARCHITECTURE.md#5-v21-command-and-distribution-contracts)。用 `cosveil --version` 确认已安装的版本；`cosveil --help` 和 `cosveil <命令> --help` 可列出它实际接受的参数。

### `cosveil init [path]`
扫描仓库，发现 L1 敏感信息与业务领域词根，创建或增量更新 `.cosveil/config.toml` 与 `.cosveil/vault.json`，并幂等写入 `.cosveil/` 到 `.gitignore`。

| 参数 | 说明 |
| :--- | :--- |
| `[path]` | 原始仓库根目录路径（默认 `.`）。 |
| `--force` | 强制覆盖重建已有的 `.cosveil/config.toml`、`vault.json` 与 `shadow-state.json`。 |
| `--json` | 以 JSON 格式输出初始化结果摘要。 |

### 将映射库加密保存在磁盘上

`init` 默认仍创建明文 `.cosveil/vault.json`。要加密其中的凭据和反向映射，请使用强口令。口令文件应放在原始仓库、影子和交付目录之外：

```sh
cosveil vault lock --repo . --passphrase-file ../private/vault.pass
cosveil vault status --repo . --json
```

内置格式与 v1.3 相同，使用 RustCrypto 的 PBKDF2-HMAC-SHA256（200,000 轮）和 ChaCha20-Poly1305。锁定后，让密码管理器通过环境变量 `COSVEIL_PASSPHRASE` 为需要映射库的命令提供同一口令。读取只在内存中解密，保存时生成新的盐和 nonce。`vault status` 无需口令即可识别文件格式，但不验证认证标签。

只有需要在**磁盘上恢复明文**时才执行 `cosveil vault unlock --repo . --passphrase-file ../private/vault.pass`。锁定和解锁也接受 `--passphrase-env NAME`，默认读取 `COSVEIL_PASSPHRASE`。口令文件只去掉末尾的一个 LF 或 CRLF，两端空格保留。口令错误或认证失败不会更改文件；没有找回口令的功能。加密不会擦除旧副本，也不保护源码、配置或影子状态文件。加密后的映射库仍不应交付给他人。

#### 改用团队已有的加密工具

如果团队已有 [age](https://github.com/FiloSottile/age/blob/main/doc/age.1.ronn) 密钥，可显式指定受信任的程序。以下是 PowerShell 示例：先将路径改为本机的程序、收件人列表和匹配的私钥文件，后两者都应位于仓库之外。

```powershell
$env:COSVEIL_VAULT_SEAL_CMD = '["C:/Tools/age/age.exe","--encrypt","-R","D:/Private/team.recipients"]'
$env:COSVEIL_VAULT_OPEN_CMD = '["C:/Tools/age/age.exe","--decrypt","-i","D:/Private/team.identity"]'
cosveil vault lock --external --provider-label team-age
cosveil vault status --json            # 只看 v2 文件头，不启动程序
cosveil export . --out ../shadow       # 验证旧映射库，用同一模式写回
```

读取只需 `OPEN_CMD` 对应的环境变量；写回外部映射库需同时设置上述两项。未加 `--external` 或 `--seal-cmd` 的 `vault lock` 仍使用内置口令方式。单次操作也可传 `--seal-cmd 程序` 和多个 `--seal-arg 参数`；解锁时对应 `--open-cmd`、`--open-arg`。变量值可以是单个程序（空格不会拆分），或一个 JSON 参数数组。请指定绝对路径，或仅给程序名，并确保其来自 `PATH` 中可信的绝对目录。CoSVeil 拒绝 `./provider` 这类相对路径；Windows 仅接受 `.exe` 程序。

CoSVeil 不经过 shell，也不从映射库或仓库配置读取命令。标签仅供显示，文件不保存程序、参数或密钥。**外部程序能看到明文，并不受 CoSVeil 的离线边界约束。** 正式使用前，先用临时映射库验证恢复流程。[GnuPG、GmSSL 和 KMS 接入示例与限制](docs/ARCHITECTURE.md#external-vault-providers)。

### `cosveil prompt (--mask | --unmask)`

用真实类名写问题，把转换后的版本发给 AI，再在本地还原回答。两步都不会连接模型：

```sh
cosveil prompt --repo ./my-enterprise-repo --mask --file question.md --out question-for-ai.md
cosveil prompt --repo ./my-enterprise-repo --unmask --file reply-from-ai.md --out reply-local.md
```

默认从标准输入读取 UTF-8，结果写入标准输出；也可选 `--text` 或 `--file`，用 `--out` 指定文件。含有密码时优先使用标准输入或本地文件，避免把明文留在命令历史中。默认沿用最近一次导出的级别；还没有导出时使用 `config.default_level`，也可以显式指定 `--level l1|l2|l3`。L1 只转换凭据和基础设施信息；L2 增加词根和路径；L3 还转换影子中的类型、方法、字段和局部符号。遇到一词多义，可用 Java、Go 或 Python 代码围栏说明语言；SQL 围栏按数据库词汇转换。原文的描述、排版和换行会保留，发出前仍要检查业务内容。

默认不会改动本地映射库。临时输入的新凭据也会被掩码，但如果需要在**下一次运行**还原，须用原始提问再执行一次 `--mask --update-vault`。已有映射不受影响。原始问题和还原后的回复都应留在本地。

`--out` 必须指向另一个文件，不能与 `--file` 指向同一文件；还原后的回复也不能写入已记录的影子或交付目录。命令会拒绝私有元数据文件和可识别的映射库内容，包括从标准输入粘贴的内容。请给代码围栏标注语言（如 `java` 或 `properties`），以便完整掩码跨行或包含空格的凭据。如果写入时提示映射库已变更，请基于当前映射库重试原命令。

### 先看结构证据，再决定是否掩码

CoSVeil 按文件名和扩展名选择分析器：Java、Go 和 Python 用内置 tree-sitter 语法，依赖清单、SQL 与配置则用确定性文本分析器，不靠模型猜语言。`init --json` 在原有摘要上增加 `findings`（发现）和 `auto_protected_dependencies`（清单保护词）。

- **OrgOrProject / High**：项目自己的 Maven 坐标、Go 模块路径、Python 发行包名或 Java 包根可以揭示英文代号，如 `phoenix`。`com`、`api`、`service` 等通用段不作为证据。
- **DomainEntity / High**：SQL 表或视图、Java 表注解、MyBatis 类型、REST 资源段、Go 字段标签中的名词值得复核。识别到表名 `order` 并不意味着自动替换所有同名英文词；词典默认行为不变，可以显式固定映射。
- **PinyinInternal / High**：排除常见英文和技术词后，完整标识符片段须能切成多个合法拼音音节。通常至少五个字母；`kehu`、`yewu`、`kefu` 等少数高辨识度词是短词例外。其余陌生标识符归入 **UnknownTerm / Medium**。置信度指结构证据强度，不是泄密概率。
- Maven 依赖、插件、已知公共父项目和外部 Go require 模块提供第三方词汇。继承自私有 Maven 父项目的 groupId、同一主机及组织下的 Go 模块均视为内部所有，清单不是开源许可或可信来源的证明。全程不查询远程注册表。向 audit 指定原始 vault 可使用完整的清单保护词，handoff 默认如此；无 vault 时，待审副本不能靠声明一个依赖就把任意私有词加入白名单。

### `cosveil classify [path]`

```bash
cosveil classify ./repo --export-prompt --out ../terms.json
cosveil classify ./repo --apply ../decisions.json --dry-run
cosveil classify ./repo --apply ../decisions.json
# 在已初始化的原始仓库执行；先在本机准备好模型，并保持运行器离线：
cosveil classify --export-prompt | ollama run qwen2.5-coder:7b --format json | cosveil classify --apply - --dry-run
```

不传 `--out` 时提示包写到标准输出；指定文件时要求文件尚不存在。输出仅含候选词、类别、置信度、固定证据与角色标签、出现次数，不含原始路径、代码片段、注释或识别出的凭据。**词本身仍可能是机密。** CoSVeil 不启动模型，也不打开网络套接字；Ollama、llama.cpp 或 LM Studio 是由你单独控制的进程。

决策示例：`[{"term":"merchant","action":"mask","semantic_type":"domain","reason":"内部计费术语"}]`。动作限 `mask|protect|review`，语义限 `org|codename|domain|tech|generic`。也接受单项对象、`{"decisions":[...]}` 和 Markdown 代码围栏。应用前会重新扫描并验证**整批**决策。mask 将确定性别名固定到 `[stems]`（兼容旧 `[stem_glossary]`）；protect 写入 `protected_words`；review 不改策略。实际变更会原子替换配置并重新序列化 TOML，原有注释与排版可能变化。`--dry-run` 不写文件。

### `cosveil handoff --from <SHADOW_DIR> --out <CLEAN_DIR>`

在原始仓库运行，或通过 `--repo <REPO_DIR>` 指定它。工具只处理已登记的影子工作区，跳过根 `.git/`，把其余普通文件（含 Git 忽略项）复制到同级暂存目录。审计的是**待交付副本本身**，不是本地影子仓库的 Git 历史。退出码 `0` 才通过重命名发布；发现问题返回 `2`，丢弃候选副本并保留已有交付物。遇到链接、嵌套元数据或读写错误返回 `1`，不代表通过。发布期间不要改动源或目标。

目标父目录必须已存在，且目标与原始仓库、影子工作区均不得重叠。非空目标必须是本仓库曾成功发布的同一目录（归属只记录在原始仓库的 `.cosveil/shadow-state.json` 中），替换时还需 `--force`；即使强制，也拒绝含 Git、私有元数据或链接的目录。在不能提供可靠目录创建时间的 Unix 文件系统上，请改用新目标目录。可用 `--vault <VAULT_JSON>`、`--config <CONFIG_TOML>` 覆盖原始仓库的默认元数据。`--allow-opaque-ext <EXT>` 可重复或用逗号分隔；`--show-snippets` 与 `--json` 与 audit 相同。允许复制的二进制文件并未被内容审查。

### `cosveil status [path] [--json]`

只读查看配置、映射与 L1 计数。每个已登记导出分别显示级别、目录是否存在、相对基线的修改/新增/删除、未被忽略的未跟踪文件和额外提交数。对切片还会列出完整文件数和只读骨架数。重命名计为一删一增。原始文件漂移按**导出时登记的文件**逐个比对内容哈希，不要求它们受 Git 跟踪；非零表示回填可能冲突，不代表所有改动都会冲突。

### `cosveil export [path] --out <SHADOW_DIR>`
在隔离 Git 子进程环境中导出离线脱敏影子工作区并初始化干净的单次基线 Git 提交；影子基线记录写入 `<原始仓库>/.cosveil/shadow-state.json`（绝不写入影子目录）。先在同级暂存目录构建新版，再将旧目录整体改名备份；新版基线与元数据保存成功后才移除备份。若回滚失败，会报告恢复路径。重建期间不要修改影子目录或并行导出。始终拒绝覆盖非空无关目录；若目标已是记录在案的影子目录但包含未恢复修改、未追踪文件、被忽略残留或新增提交，默认拒绝覆盖（仅显式传入 `--force` 才强制重建）。

| 参数 | 说明 |
| :--- | :--- |
| `[path]` | 原始仓库根目录路径（默认 `.`）。 |
| `--out <SHADOW_DIR>` | 影子工作区目标目录（必填）。 |
| `--level <l1\|l2\|l3>` | 指定脱敏级别（默认读取 `config.toml` 中的 `default_level`，初始为 `l2`）。 |
| `--only <REL_PATH>` | 选择原始文件或目录，可重复传入或用逗号分隔。 |
| `--deps <full\|skeleton\|none>` | 内部依赖的导出方式；必须配合 `--only`，默认 `full`。 |
| `--force` | 即使既有 CoSVeil 影子目录中存在未提交或已提交修改，仍强制覆盖重建（非空无关目录仍始终拒绝）。 |
| `--json` | 以 JSON 格式输出导出摘要。 |

#### 只导出这次要改的文件

```bash
# 只改一个 Java 类，其他内部依赖只提供 API 骨架。
cosveil export ./repo --out ../shadow --level l3 --only src/main/java/app/OrderService.java --deps skeleton

# 两个目录都是明确选定的完整目标，不附带其他依赖。
cosveil export ./repo --out ../go-shadow --only cmd/server,internal/model --deps none
```

`--only <REL_PATH>` 接受文件或目录，可重复传入，也可用逗号分隔。路径相对于**原始仓库**，忽略规则仍然生效。拒绝上级遍历、绝对路径、元数据目录、路径中的符号链接或 Windows 重解析点，以及不含任何可导出文件的目标。选择目录也不会跟随其中的链接。**不传 `--only` 时仍是原来的全仓导出；不能单独传 `--deps`。**

- **`--deps full`**（指定 `--only` 时的默认值）：导出完整目标及其传递依赖。Java 跟随导入、源码中直接使用的全限定类型名、同包源文件及祖先目录的 `pom.xml`。选中 Mapper 接口会带入其 XML，XML 又会带入所引用的类型及跨 Mapper 绑定；DTO 不会反向带入使用它的 SQL；同包 Mapper 仍可能作为同包源文件进入切片。Go 跟随同目录同包文件，以及能在本地模块中找到的导入包和相应的 `go.mod`。Python 优先在本地项目中解析静态导入（包括与标准库同名的 `mailbox.py`），跟随本地模块、父包的 `__init__.py` 和配套清单，支持仓库根目录及 `src/` 布局。不会访问包仓库，也不运行构建工具。
- **`--deps skeleton`**：明确选中的文件始终完整保留。其余 Java、Go 和 Python 依赖使用 Tree-sitter 保留声明和签名，方法或函数体替换为桩；Python 函数体使用 `raise NotImplementedError("cosveil:skeleton")`，lambda 表达式的函数体替换为 `None`，包括默认参数中的 lambda，Java 初始化块置空；原本没有实现的抽象方法、接口签名不变。跨 Mapper 的完整限定 SQL 引用也会带入相应 XML。Mapper XML 和构建清单（包括 `setup.py`）不做骨架化，仍按所选脱敏级别完整导出。
- **`--deps none`**：仅导出指定文件和目录内容，不自动附带依赖。

有名字的 Java 包按包名跨源码目录匹配。如果不同模块恰好用了同一个包名，而你需要严格隔离它们，请用 `--deps none` 逐项选文件。骨架通过语法检查，但不是可运行的实现。例如，Go 导入可能仅在被去掉的函数体里用到，Java 构造函数也可能需要特定的父类调用。声明、字段或常量值以及被移除代码体以外的注释，仍按常规规则脱敏、审计。若任务依赖反射资源、生成文件或 `go:embed` 资源，请明确选中它们。

`status` 会显示切片总文件数与只读骨架数；`audit`、`handoff` 的使用方式不变。完整文件的编辑和真正新增的路径可以回填。**未导出的原文件不会被视为删除**；即使之后在本地删除，原路径仍在私有记录中保留，不能通过影子目录重新创建。骨架的内容、路径、只读属性或 Unix 权限位发生变化，都会在写入前拒绝整次回填，`--force` 和 `--dry-run` 也不例外。确实需要编辑骨架时，用其原始路径作为 `--only` 目标导出到新目录，保留旧影子目录中的待回填编辑。

回填已有文件时，先在同目录写好新文件，再替换目录项，不直接改写原 inode。切片还会拒绝修改具有多个硬链接的原文件。在 Unix 上，两个绑定挂载（bind mount）路径可能指向**同一个目录**，替换目录项会同时反映在两处。工具会拒绝能从记录路径中识别的别名，但无法检查记录范围以外的挂载。要求隔离时请使用没有绑定挂载的工作副本；回填期间不要同时更改两个目录或挂载关系。Unix 文件替换保留权限位，但不复制任意扩展属性；若文件依赖自定义 ACL 或扩展属性，请在单独的工作副本中回填。

### `cosveil audit <SHADOW_DIR>`
**独立于 `.gitignore`** 对整个影子工作区交付目录执行离线隐私安全门禁：解码审查 UTF-8 与 UTF-16（LE/BE）文件，拦截符号链接与 Windows NTFS 重解析点（`symlink`），拦截未经显式放行的不可读二进制文件（`opaque_binary`），检查引用和 reflog 可达的提交身份、消息与文件内容并拦截嵌套 `.git`（`git_history_leak`），检测 `.cosveil/` 映射泄露、结构化 JSON/XML/配置密码、高熵密钥（含多行 Go 反引号字符串与 Java 文本块）、AWS Key、JWT、PEM 私钥、JDBC/DSN 凭据、邮箱、RFC 1918 内网 IP、内网域名、本地绝对路径、中文/非 ASCII 文本及文件名，以及未知业务词（Unknown Vocabulary Diff）。对于未加引号的 JSON 数值凭据，导出会拒绝处理，以免泄露该值或改变其类型；请使用外部密钥引用字符串或排除该文件。文本与 JSON 报告**默认脱敏隐藏原始代码行与敏感凭据**，仅显式传入 `--show-snippets` 才在本地展示片段。

| 参数 | 说明 |
| :--- | :--- |
| `<SHADOW_DIR>` | 待审计的影子工作区目录（必填）。 |
| `--vault <VAULT_JSON>` | 可选传入 `vault.json` 以识别用户在配置中自定义的固定假词（不传也可完全独立运行）。 |
| `--config <CONFIG_TOML>` | 可选传入 `config.toml` 以应用自定义审计阈值或白名单 `allowed_unknown_words`。 |
| `--format <text\|json>` | 报告输出格式（`text` 或 `json`）。 |
| `--json` | 以 JSON 格式输出审计报告（等价于 `--format json`）。 |
| `--html <FILE>` | 额外写入一个完全离线、无脚本、无外部资源的 HTML 报告，不改变标准输出或退出码。 |
| `--allow-opaque-ext <EXT>` | 显式放行指定扩展名的不可读二进制文件（可重复传入或逗号分隔，如 `--allow-opaque-ext png,jpg`）；未放行的二进制文件将触发退出码 `2`。 |
| `--show-snippets` | 在审计结果中包含原始代码行片段以便本地排查（默认省略/脱敏，防止 CI 日志二次泄密）。 |

例如 `cosveil audit ../my-handoff --html ../privacy-audit.html`，发现问题（退出码 `2`）也会生成报告。报告必须写在审计目录之外：命令不会覆盖刚刚检查过的文件。默认版本不包含源码行，会隐藏含敏感值的位置名称；显式加上 `--show-snippets` 后才显示本地排查用的片段，请勿直接分享。获准放行的二进制文件仍计入“跳过”，不计入“已检查”。可识别的明文或加密映射库文本即使改用已放行的扩展名，也会被拦截。显式指定的 `--vault` 路径不得经过符号链接或重解析点。

### 用 `cosveil ingest` 接收网页对话补丁

请模型按**交付副本中的名称和内容**返回纯 unified diff。保存时去掉 Markdown 围栏。`--from` 应指向生成该交付件的**本地影子工作区**，不是无 Git 的交付目录：

```sh
cosveil ingest ./original --from ../shadow --patch reply.diff          # 只预览
cosveil ingest ./original --from ../shadow --patch reply.diff --apply  # 同时更新两边
# 也可将补丁送入标准输入：cosveil ingest ./original --from ../shadow --patch - --json
```

预览显示**原名和原始代码**，不要贴回网页。只回填补丁点名的文件；其他影子改动不会夹带进去。若同一文件已有本地影子改动，则预览会包含它相对导出基线的全部变化。文本块必须在指定行匹配当前内容。支持 UTF-8 文本文件的新增、修改和删除，补丁上限为 16 MiB；拒绝二进制、带引号或转义的 Git 路径、重命名和权限变更。需要重命名时，可编辑本地影子工作区，再用普通 `restore`。

如果打完补丁后的字节与导出基线相同，ingest 不会改动原文件；即使使用 `--force`，原文件后来新增的行也会保留。增删文件末尾的换行符属于真实改动。导出时被判定为不可读二进制的文件，即使扩展名是 `.txt`、影子副本后来被改成文本，ingest 和 restore 也不会覆盖它。

`--force` 仅允许覆盖已有原文件的内容漂移，不能绕过路径、链接、补丁上下文或骨架保护，也不能用新文件覆盖已有文件。若依赖需要编辑，请把它列为明确的 `--only` 目标重新导出。应用时，回滚已有文件需要文件系统支持硬链接；执行期间不要同时编辑两边。

### `cosveil restore [path] --from <SHADOW_DIR>`
对比影子工作区自基线提交后的全部变更，逆向还原词根、L1 占位符、文件路径及 AI 新造标识符/新文件，强制拦截路径穿越与嵌套 `.git/`/`.cosveil/` 写入，校验原始仓库文件冲突，并预览或应用回填。如果目标文件系统不区分大小写，仅更改大小写的重命名、或两个影子路径映射至同一文件，都会导致冲突，即使使用 `--force` 也不会写入。无法逐一对应原文的脱敏注释同样会阻止回填。

| 参数 | 说明 |
| :--- | :--- |
| `[path]` | 原始仓库根目录路径（默认 `.`）。 |
| `--repo <REPO_DIR>` | 显式指定原始仓库根目录（与位置参数 `[path]` 二选一）。 |
| `--from <SHADOW_DIR>` | 包含 AI 修改的影子工作区目录（必填）。 |
| `--dry-run` | 仅预览逆向映射后的 diff，不修改原始仓库 *（默认模式，与 `--apply` 互斥）*。 |
| `--apply` | 将逆向映射后的变更精准写入原始仓库 *（与 `--dry-run` 互斥）*。 |
| `--force` | 允许原文件自导出后发生变化；不能绕过骨架保护，也不能从切片覆盖未导出的原文件。 |

### 退出码约定
| 退出码 | 含义 |
| :---: | :--- |
| `0` | 执行成功，包括审计通过。普通 `restore --dry-run` 打印计划后返回 `0`，**即使计划列出了本地冲突**；不写文件。 |
| `2` | `cosveil audit` 或 handoff 暂存副本的审计检出隐私泄露或未知业务词风险项；命令行参数错误（clap）也返回 2，请根据错误信息区分。 |
| `1` | 配置、I/O 或 Git 等运行错误，或回填被拒绝。骨架未通过预检时，即使 `--dry-run` 也返回 `1`；有普通本地冲突时，不加 `--force` 的 `--apply` 也返回 `1`。 |

---

## 配置文件示例（`.cosveil/config.toml`）

执行 `cosveil init` 后自动生成，可根据项目实际情况调整：

```toml
schema_version = 1
default_level = "l2"
comment_policy = "auto" # "auto" | "keep" | "redact_non_ascii" | "strip"
force_anonymize_stems = ["acme"]
protected_words = []
protected_imports = ["com.vendor.sdk"]
ignore_patterns = [".git/", ".cosveil/", "target/", "build/", "dist/", "node_modules/"]

[l1]
mask_secrets = true
mask_passwords = true
mask_ips = true
mask_domains = true
mask_emails = true
mask_local_paths = true
entropy_threshold = 4.2
min_secret_len = 20

[audit]
entropy_threshold = 4.2
min_secret_len = 20
check_non_ascii = true
check_unknown_vocab = true
allowed_unknown_words = []

[stems]
# 可选：手动固定核心业务词根映射（自动执行严格 1 对 1 防冲突校验）
# payroll = "velrik"
# subsidiary = "torvek"
```

---

## 实测：200 个文件的 Java + Go 工作流

一次本地 release 构建的实测中，七次 CLI 调用合计 **13.514 秒**：初始化 **0.954 秒**，L2 导出 **3.899 秒**，L3 导出 **4.709 秒**，L3 影子工作区审计（含 HTML）**2.020 秒**，发布无 Git 交付副本 **0.570 秒**，回填预览 **0.646 秒**，正式回填 **0.712 秒**。各阶段的毫秒数向下取整，合计使用取整前的时长。

样本为 66 个 Java、66 个 Go、33 个 SQL、33 个 YAML 文件，加上 Go 模块清单和忽略文件，共 17,384 字节。环境为 Windows 10 x64、Ryzen 7 4800H、Rust 1.64.0 MSVC 优化构建、Git 2.30.0.windows.2、本地临时目录和**明文**测试映射库。计入进程启动、Git 和磁盘 I/O，不计编译、造数或断言。这是小文件样本的一次观测，不是生产吞吐承诺，也不是映射库加解密性能测试。[复现命令、数据结构与正确性断言](docs/ARCHITECTURE.md#6-reproducible-workload)。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
