# Burp AES Encryptor / Burp AES 通用加解密插件

A Burp Suite extension for automatic AES encryption/decryption of HTTP traffic, with a companion CLI tool.

一个 Burp Suite 通用 AES 加解密插件，支持自动解密 Proxy 历史记录中的密文、自动加密 Repeater 中编辑后的请求，附带命令行工具。

---

## Features / 功能

- **GUI Config Tab / 图形化配置** -- set key / IV / mode / padding / encoding via Burp's tab. 在 Burp 标签页中配置密钥、IV、加密模式、填充方式、编码格式
- **Auto-decrypt responses / 自动解密返回包** -- transparently decrypts ciphertext in Proxy history. 自动解密 Proxy 历史记录中的密文响应
- **Auto-encrypt requests / 自动加密请求包** -- encrypts plaintext JSON before sending. 明文 JSON 请求体在发送前自动加密
- **Editor Tab / 编辑器标签页** -- view & edit decrypted data in Repeater; changes auto-encrypted on send. 在 Repeater 中查看/编辑解密后的数据，发送时自动加密
- **Right-click menu / 右键菜单** -- encrypt/decrypt selected text in any Burp tab. 选中任意文本右键加解密，结果复制到剪贴板
- **Cross-platform CJK font / 跨平台中文字体** -- auto-detects Chinese fonts on macOS/Windows/Linux. 自动检测 Mac/Win/Linux 系统中的中文字体

## Installation / 安装

1. Burp Suite → **Extender** → **Extensions** → **Add**
2. Extension Type: **Python**
3. Select / 选择 `burp_aes_encryptor.py`
4. Click **Next** → **Close**

## Usage / 使用

### 1. Configure / 配置参数

Go to Burp's **AES Config** tab, fill in:

打开 Burp 顶部的 **AES Config** 标签页，填入：

| Field / 参数 | Description / 说明 |
|-------|-------------|
| Target Host | Host filter (leave empty for all) / 目标主机过滤，留空匹配所有 |
| AES Key | Encryption key (16/24/32 bytes) / 密钥，16/24/32 字节 |
| AES IV | Initialization vector (16 bytes, not needed for ECB) / 初始向量，16 字节，ECB 模式不需要 |
| Cipher Mode | CBC / ECB / CFB / OFB / 加密模式 |
| Padding | ZeroPadding / PKCS5Padding / NoPadding / 填充方式 |
| Encoding | Base64 / Hex / 密文编码格式 |

Click **Save & Apply** / 点击 **Save & Apply** 保存并生效。

### 2. Auto-decrypt in Proxy / 自动解密

Once configured, all responses matching the target host are automatically decrypted in Proxy history.

配置完成后，匹配目标主机的所有响应包在 Proxy 历史中自动解密展示。

### 3. Decrypt/Edit/Replay in Repeater / 在 Repeater 中解密、编辑、重放

1. Send a request to Repeater / 将请求发送到 Repeater
2. Switch to the **AES Decrypt/Encrypt** tab / 切换到 **AES Decrypt/Encrypt** 标签页
3. View the decrypted JSON → edit it → click **Encrypt** / 查看解密后的 JSON → 编辑 → 点击 **Encrypt**
4. Click **Go** -- the modified request is sent with encrypted body / 点击 **Go** 发送，请求体自动加密
5. The response is automatically decrypted / 响应包自动解密展示

### 4. Right-click Decrypt / 右键加解密

Select any Base64/Hex ciphertext → right-click → **AES Encrypt** / **AES Decrypt** → result copied to clipboard.

选中任意 Base64 或 Hex 格式的密文 → 右键 → **AES Encrypt** / **AES Decrypt** → 结果自动复制到剪贴板。

## CLI Tool / 命令行工具

```bash
# Decrypt / 解密
python3 aes_crypto_cli.py "Encrypt_TXT" -k "YOUR_AES_KEY_HERE" -i "YOUR_AES_IV_HERE" -p ZeroPadding

# Encrypt / 加密
python3 aes_crypto_cli.py '{"key":"value"}' -e -k "MY16BYTE_AES_KEY" -i "MY16BYTE_IV_____" -p PKCS7 -f Hex
```

### CLI Options / 命令行参数

| Flag / 参数 | Description / 说明 | Default / 默认值 |
|------|-------------|---------|
| `-k, --key` | AES key (16/24/32 bytes) / 密钥 | required / 必填 |
| `-i, --iv` | AES IV (16 bytes) / 初始向量 | 16 zero bytes |
| `-m, --mode` | CBC / ECB / CFB / OFB | CBC |
| `-p, --padding` | ZeroPadding / PKCS7 / NoPadding | PKCS7 |
| `-f, --format` | Base64 / Hex | Base64 |
| `-e, --encrypt` | Encrypt mode (default is decrypt) / 加密模式 | -- |

## Supported Cipher Configurations / 支持的加密配置

- **Modes / 加密模式**: CBC, ECB, CFB, OFB
- **Padding / 填充方式**: ZeroPadding (manual impl), PKCS5Padding, NoPadding
- **Encoding / 编码格式**: Base64, Hex
- **Key sizes / 密钥长度**: 128-bit (16B), 192-bit (24B), 256-bit (32B)

## Requirements / 环境要求

- Burp Suite Professional / Community Edition
- Jython standalone JAR (Burp's built-in Jython, or download from jython.org)

For CLI tool / 命令行工具: `pip install pycryptodome`

## License / 许可

MIT
