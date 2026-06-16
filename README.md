# folder-encryptor

基于 **AES-256-GCM** 的文件夹加密/解密工具，支持文件内容、文件名、目录名全加密，适用于通过 Git 安全分发代码的场景。

---

## 功能特性

- 🔐 **三层全加密**：目录名 + 文件名 + 文件内容均加密
- 🗝️ **密码自定义**：任意字符串均可作为密码，通过 PBKDF2 派生 256 位 AES 密钥
- 📋 **加密清单**：`_manifest.enc` 记录路径映射，解密时精确还原目录结构
- 🚫 **智能排除**：默认跳过 `.git`、`.idea`、`node_modules`、`__pycache__` 等无需加密的目录
- 🛡️ **防污染**：加密目录自动生成 `.gitignore`，防止 IDE/OS 系统文件混入 Git 仓库
- ✅ **完整性校验**：GCM 认证标签，密码错误立即报错，无法得到有效明文

---

## 环境要求

- Java 8+
- Maven 3.x（仅编译时需要）

---

## 编译

```bash
cd folder-encryptor
mvn package
# 生成 target/folder-encryptor.jar
```

---

## 基本用法

```bash
# 加密
java -jar folder-encryptor.jar encrypt <源目录> <加密输出目录> [密码]

# 解密
java -jar folder-encryptor.jar decrypt <加密目录> <解密输出目录> [密码]
```

> 不传密码参数时，程序会交互式提示输入（密码不回显，更安全）。

---

## Git 推送完整流程

适用场景：将加密后的代码推送到 Git 远程仓库，接收方拉取后解密使用。

```
源项目 ──[加密]──> 加密目录 ──[git push]──> 远程仓库
                                                ↓
                           [git pull] ──> 加密克隆 ──[解密]──> 还原项目 ──[IDEA 打开]
```

### 发送方：加密并推送

```bash
# 第 1 步：加密（默认自动排除 .git、.idea、node_modules 等）
java -jar folder-encryptor.jar encrypt ./my_project ./my_project_enc 1qaz2wsx

# 第 2 步：进入加密目录，初始化 Git 仓库
cd my_project_enc

# 第 3 步：提交并推送到远程仓库
git init
git add .
git commit -m "init"
git remote add origin <远程仓库地址>
git push -u origin master
```

> 加密时工具会自动在 `my_project_enc/` 中生成 `.gitignore`，
> 防止 IDEA 自动创建的 `.idea/`、macOS 的 `.DS_Store` 等文件被意外提交。

### 接收方：拉取并解密

```bash
# 第 1 步：克隆加密仓库
git clone <远程仓库地址> my_project_enc

# 第 2 步：解密还原（需要发送方告知密码）
java -jar folder-encryptor.jar decrypt ./my_project_enc ./my_project_restored 1qaz2wsx

# 第 3 步：用 IntelliJ IDEA 打开还原后的目录
# open ./my_project_restored
```

> ⚠️ **注意**：不要用 IDEA 直接打开 `my_project_enc`（加密目录），
> IDEA 会在其中自动写入 `.idea/` 配置文件，可能覆盖加密内容。
> 应始终对 `my_project_restored`（解密还原后的目录）进行开发。

---

## 排除策略

### 默认排除目录（整个子树跳过）

| 目录 | 原因 |
|------|------|
| `.git/` | 加密目录需有自己的新 `.git/`，混入源 `.git/` 会损坏仓库 |
| `.idea/` | IntelliJ IDEA 打开项目时自动重建，无需传输 |
| `node_modules/` | JS 依赖通过 `npm install` 还原，无需加密传输 |
| `__pycache__/` | Python 字节码缓存，运行时自动生成 |

### 默认排除文件（单个文件跳过）

| 文件 | 原因 |
|------|------|
| `.DS_Store` | macOS 目录元数据，其他平台无意义 |
| `Thumbs.db` | Windows 缩略图缓存，跨平台无意义 |
| `desktop.ini` | Windows 文件夹配置，跨平台无意义 |

### 自定义排除

```bash
# 自定义排除目录（追加 target、dist 等构建产物目录）
java -jar folder-encryptor.jar encrypt ./project ./project_enc mypass \
    --exclude .git,.idea,node_modules,target,dist

# 自定义排除文件
java -jar folder-encryptor.jar encrypt ./project ./project_enc mypass \
    --exclude-files .DS_Store,Thumbs.db,.env.local

# 不排除任何内容（加密全部文件）
java -jar folder-encryptor.jar encrypt ./project ./project_enc mypass \
    --no-exclude
```

---

## 加密文件格式

### 加密目录结构

```
my_project_enc/
├── .gitignore          ← 自动生成，防止 IDE/OS 文件污染仓库
├── .salt               ← 16 字节随机盐（明文），用于密钥派生
├── _manifest.enc       ← 加密的路径映射清单（加密路径 → 原始路径）
└── aGVsbG8.../         ← 加密后的目录名（Base64URL 编码）
      └── d29ybGQ...    ← 加密后的文件名，内容为 IV + 密文 + Tag
```

### 文件名/目录名加密格式

```
原始名称  →  Base64URL( IV[12字节] + AES-GCM(名称字节) + Tag[16字节] )
```

### 文件内容加密格式

```
[ IV(12字节) ][ AES-256-GCM 密文 ][ GCM 认证标签(16字节) ]
```

### 密钥派生

```
用户密码  →  PBKDF2WithHmacSHA256(310,000 次迭代)  →  256 位 AES 密钥
```

---

## 安全说明

- **密码丢失即永久无法解密**，请妥善保管
- `.salt` 文件明文存储（这是安全的，盐的作用是防彩虹表，不需要保密）
- 每个文件使用独立的随机 IV，相同内容加密结果不同，防重放攻击
- GCM 认证标签确保密文完整性，密码错误或文件被篡改时立即报错 `Tag mismatch`
