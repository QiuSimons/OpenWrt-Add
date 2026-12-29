# 软件源签名公钥

仓库只提交与 GitHub Release 软件源对应的**公钥**：

| 文件 | 用途 |
|---|---|
| `appdpi-ipk.pub` | OpenWrt 24.10 / opkg 校验 `Packages.sig` |
| `appdpi-apk.pem` | OpenWrt 25.12 / apk 校验 `packages-<arch>.adb` 的带内签名 |

私钥只放 GitHub Actions Secrets（`APPDPI_IPK_KEY_B64`、`APPDPI_APK_KEY_B64`），
不提交到仓库，也不放进构建产物。

## 更换密钥

密钥对必须成对更换：只换公钥会让现有设备拒绝新索引，只换私钥则新索引无法
通过仓库里公钥的校验。生成后把以下公钥提交，并把两个私钥分别做 base64 后写入
对应的 Actions Secrets：

```sh
# 在仓库外执行；生成的私钥不要放进仓库目录
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out appdpi-apk.key
openssl ec -in appdpi-apk.key -pubout -out appdpi-apk.pem

usign -G -s appdpi-ipk.sec -p appdpi-ipk.pub -c "appdpi IPK feed signing key"
```

```sh
base64 -w0 appdpi-ipk.sec   # 写入 APPDPI_IPK_KEY_B64，不要打印到公开日志
base64 -w0 appdpi-apk.key   # 写入 APPDPI_APK_KEY_B64，不要打印到公开日志
```

`usign` 需使用 OpenWrt 24.10/25.12 SDK 自带的版本；`apk` 签名密钥为 P-256 EC
密钥。更换时应同时发布一次完整软件源，避免新旧公钥混用期间设备无法更新。
