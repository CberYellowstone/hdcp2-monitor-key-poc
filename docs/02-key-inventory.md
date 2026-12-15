# HDCP 2.x 接收端私钥收集清单

整理日期 2026-12-15。本文件列出从公开显示器固件中实际提取并通过密码学验证的 HDCP 2.x 接收端私钥，以及每组私钥在本次语料中观察到的全部适用型号与固件版本。

私钥本体存放在同目录的 `keystore/hdcp2_receiver_keystore.json`，本文件只列识别信息、验证结论与适用范围。

## 已恢复的私钥

| 编号 | Receiver ID | 证书 SHA-256 前缀 | 模数位宽 | 公钥指数 | 本次语料中的型号数 | 涉及品牌数 |
| --- | --- | --- | --- | --- | --- | --- |
| 19b2 | `19b2e50ce7` | `1e974f0d` | 1024 | 65537 | 19 | 4 |
| d235 | `d235f5c09a` | `2f7581d2` | 1024 | 65537 | 34 | 12 |

另有全局常量 LC128 `b5d8e9ab5f8afeca3855b1a51ec9bc0f`，它是 HDCP 2.x 的内容密钥掩码（内容密钥 = Ks ⊕ LC128）。该值是本次独立确证的，依据见文末。

## 私钥的来源镜像

每组私钥都从多个厂商的镜像中独立复现过，下面列的是提取时用作来源的镜像及其哈希。

### 19b2

| 厂商 | 型号 | 固件 | 镜像 SHA-256 |
| --- | --- | --- | --- |
| GIGABYTE | M27Q rev 1.0 | F08 | `8da41af40facaf774e6a19e5da6c864f…` |
| MSI | Optix MAG274QRF | V015 | `204dab8e0d19331770f766b1eeaa15ef…` |
| Samsung | S32A700NWU | 1014.0 | `30b176bec6a2cfdb2c74f6b6d15ff2d0…` |

### d235

| 厂商 | 型号 | 固件 | 镜像 SHA-256 |
| --- | --- | --- | --- |
| Pixio | PX277 Pro | FW V1.1 | `f7a1475daff06dbab89504f77d0866b9…` |
| ASUS | PA27UCX | MCM104 | `513acf51986e7f5a713208e5bc18daf0…` |
| LG | 27GN950 | V3.9.0 | `984be49ca20b4d6d1a6108f687160e63…` |
| Sony | INZONE M9 II (SDM-27U9M2) | M007 | `9af5a24c5d8fa60764d51738487cd69b…` |
| CORSAIR | XENEON 315QHD165 | V102 | `dc4df81749fe83bc9eac516cffb8b0e2…` |
| I-O DATA | LCD-GCU321HXAB | 1.0.32 | `b2448a5f9a4461e01abd3fe84ae72df9…` |

## 适用范围

私钥的身份由证书决定，而不是由型号决定。只要某型号的固件里嵌入了同一张证书，该型号在 HDCP 握手中就会出示这个身份，也就等于把私钥交给了任何持有这份材料的人。因此下表按身份分组，而不是按品牌分组。

表中「镜像内含私钥因子」一列表示该型号这一版固件本身就完整存放了 p、q；「仅含证书」表示该镜像只有公开证书，但同身份在别处已被取出私钥，同样处于暴露状态。

### 身份 19b2e50ce7（证书 1e974f0d…）

涉及 19 个型号/固件组合，4 个品牌。

| 品牌 | 型号 | 固件版本 | 镜像内含私钥因子 |
| --- | --- | --- | --- |
| ASUS | ASUS PG27AQDM | MCM112 | 仅含证书 |
| ASUS | ASUS PG32UQ | V034 | 仅含证书 |
| ASUS | ASUS PG42UQ | V040 | 仅含证书 |
| ASUS | ASUS PG48UQ | V031 | 仅含证书 |
| ASUS | ASUS VG28UQL1A | V039 | 仅含证书 |
| GIGABYTE | GIGABYTE G24F | F01 | 是 |
| GIGABYTE | GIGABYTE G24F 2 | F01 | 是 |
| GIGABYTE | GIGABYTE G24F 2 | F03 | 是 |
| GIGABYTE | GIGABYTE G24F 2 | F04 | 是 |
| GIGABYTE | GIGABYTE G27Q | F06 | 是 |
| GIGABYTE | GIGABYTE G27QC | F02 | 是 |
| GIGABYTE | GIGABYTE G32QC | F11 | 是 |
| GIGABYTE | GIGABYTE M27Q rev 1.0 | F08 | 是 |
| MSI | MSI Optix MAG274QRF | V015 | 是 |
| SAMSUNG | Samsung Odyssey G7 S32BG750 | 1014.1 | 仅含证书 |
| SAMSUNG | Samsung Odyssey G9 S49AG950 | 1015.0 | 仅含证书 |
| SAMSUNG | Samsung S27R750 (Space Monitor) | 1007.1 | 是 |
| SAMSUNG | Samsung S32A700NWU | 1014.0 | 是 |
| SAMSUNG | Samsung U28R550 | 1007.1 | 是 |

### 身份 d235f5c09a（证书 2f7581d2…）

涉及 34 个型号/固件组合，12 个品牌。

| 品牌 | 型号 | 固件版本 | 镜像内含私钥因子 |
| --- | --- | --- | --- |
| ASUS | ASUS PA24AC | MCM102 | 是 |
| ASUS | ASUS PA27AC | MCM106 | 是 |
| ASUS | ASUS PA27UCX | MCM104 | 是 |
| ASUS | ASUS PA329CV | MCM105 | 是 |
| ASUS | ASUS PA329CV | V032 | 是 |
| ASUS | ASUS PA34VC | MCM102 | 是 |
| Cooler Master | GP27U | v1.45 (FirmwareB) | 是 |
| CORSAIR | XENEON 315QHD165 | V102 | 是 |
| Dough | Spectrum One (ES07D03) | V108 rev1148 | 是 |
| Elo | 1302L | monitor FW | 是 |
| GIGABYTE | GIGABYTE G24F 2 | F03 | 是 |
| GIGABYTE | GIGABYTE G24F 2 | F04 | 是 |
| GIGABYTE | GIGABYTE M27Q-P | F03 | 是 |
| GIGABYTE | GIGABYTE M27Q-P | F04 | 是 |
| GIGABYTE | GIGABYTE MO34WQC | F04 | 是 |
| HP | Z27q G3 | 1.3.5.0 (2022-06-23) | 是 |
| HP | Z27xs G3 | 1.1.18.0 (2023-05-24) | 是 |
| IODATA | I-O DATA GC251UX | v106 | 是 |
| IODATA | I-O DATA LCD-GCQ321HXD | v101 | 是 |
| IODATA | I-O DATA LCD-GCU271HXAB | 1.0.35 | 是 |
| IODATA | I-O DATA LCD-GCU321HXAB | 1.0.32 | 是 |
| IODATA | I-O DATA LCD-GCWQ341XDB | 1.0.5 | 是 |
| LG | LG 27GN950 | V3.9.0 (2021-06-04) | 是 |
| LG | LG 27GP850 | V3.6.0 (2021-06-30) | 是 |
| LG | LG 27GP950 | V4.4.0 (2022-03-07) | 是 |
| LG | LG 27GP950 | V4.6.0 (2022-09-21) | 是 |
| LG | LG 27GP950 (DSC box) | V4.4.0 / V4.6.0 | 是 |
| LG | LG 28MQ780 | V3.3.0 (2022-12-19) | 是 |
| LG | LG 34WK95U | V4.12.0 (2020-10-26) | 是 |
| Pixio | Pixio PX277 Pro | FW V1.1 | 是 |
| Pixio | Pixio PX278 (non-Wave) | V1.5 | 是 |
| SAMSUNG | Samsung S60D | 1007.3 / 1001.1 | 是 |
| Sony | INZONE M9 II (SDM-27U9M2) | M006 | 是 |
| Sony | INZONE M9 II (SDM-27U9M2) | M007 | 是 |

## LC128

值：`b5d8e9ab5f8afeca3855b1a51ec9bc0f`

确证依据：

1. 作者开源的 Binary Ninja 视图把 LG 27GN950 V3.9.0 更新器写死为 `IMAGE_SIZE = 3_185_036` 与 `IMAGE_SHA256 = 984be49c…f97d41`，并声明数据段文件偏移为 `0x1B4500`。 本次从存档取得的镜像在字节数和 SHA-256 上与这两个常量完全一致。
2. 该偏移处的 16 字节正是上述常量，紧接其后的是 384 字节 DCP 生产模数和一个字节的指数 3。
3. 同一常量在 LG 27GP850、27GP950、28MQ780、34WK95U 以及技嘉、Pixio、华硕 ProArt 等镜像中同样紧邻 DCP 公钥，跨 MStar 与 Realtek 两套平台取值一致。
4. 它与规范附录 D 表 D.1 给出的测试用 LC128 `93ce5a56…f0f7` 不同。

## 验证方法

每组私钥在写入密钥库前都通过了下列检查，任何一项不过就不会入库：

1. 证书前 138 字节用 DCP 生产公钥做 RSASSA-PKCS1-v1_5 / SHA-256 验签通过。
2. 镜像中找到的两个 512 位整数相乘等于证书模数，且各自为素数。
3. 由 p、q、e 导出私钥指数 d，用它签一条固定消息，证书公钥能验证通过。
4. 用该私钥对另一条消息签名，在**另一厂商**镜像内嵌证书的公钥下同样验证通过。

第 4 条是适用范围的关键：它证明一个身份在不同品牌之间是同一把钥匙，所以从任一厂商镜像取出的私钥，对全部同身份型号都有效。

## 文件位置

- 私钥库：`keystore/hdcp2_receiver_keystore.json`，含 n、p、q、d 与每组来源镜像的哈希。
- 逐镜像命中记录：`scope_final_all.json`，`final_scope.json`。
- 验证脚本：`rebuild_keystore.py` 构建，`final_verify.py` 跨厂商复验。
- 扩展语料原文与解包产物：`D:\Temp\hdcp_corpus_20261215\`、`D:\Temp\hdcp_check_20261215\arch_lg\`、`extra_extract\`。