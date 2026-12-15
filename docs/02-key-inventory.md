# HDCP 2.x 接收端私钥清单

整理日期 2026-12-15。本文件列出从公开显示器固件中实际提取并通过密码学验证的 HDCP 2.x 接收端私钥，以及每组私钥在本次语料中观察到的全部适用型号与固件版本。

私钥本体存放在 `keys/hdcp2_receiver_keystore.json`，本文件只列识别信息、验证结论与适用范围。

## 已恢复的私钥

| 编号 | Receiver ID | 证书 SHA-256 前缀 | 模数位宽 | 公钥指数 | 本次语料中的型号数 | 涉及品牌数 |
| --- | --- | --- | --- | --- | --- | --- |
| 19b2 | `19b2e50ce7` | `1e974f0d` | 1024 | 65537 | 20 | 5 |
| d235 | `d235f5c09a` | `2f7581d2` | 1024 | 65537 | 42 | 14 |

合计 62 个型号/固件组合，覆盖 15 个品牌。

另有全局常量 LC128 `b5d8e9ab5f8afeca3855b1a51ec9bc0f`，它是 HDCP 2.x 的内容密钥掩码（内容密钥 = Ks ⊕ LC128）。

## 私钥的来源镜像

每组私钥都从多个厂商的镜像中独立复现过，下表列出提取时用作来源的镜像。

### 19b2

| 厂商 | 型号 | 固件 | 镜像文件 |
| --- | --- | --- | --- |
| GIGABYTE | M27Q rev 1.0 | F08 | `F08.bin` |
| MSI | Optix MAG274QRF | V015 | `MSI_MAG274QRF_V015_20220322_C385.bin` |
| Samsung | S32A700NWU | 1014.0 | `M-A8000SGZA-1014.0[288E].Bin` |

### d235

| 厂商 | 型号 | 固件 | 镜像文件 |
| --- | --- | --- | --- |
| Pixio | PX277 Pro | FW V1.1 | `MERGE.bin` |
| ASUS | PA27UCX | MCM104 | `PA27UCX.bin` |
| LG | 27GN950 | V3.9.0 | `27GN950_MSTAR_MST9W00V4_V3.9.0_RscV2.8_0x15EAAF70_rev7647_210527.bin` |
| Sony | INZONE M9 II (SDM-27U9M2) | M007 | `SDM-27U9M2.bin` |
| CORSAIR | XENEON 315QHD165 | V102 | `315QHD165.bin` |
| I-O DATA | LCD-GCU321HXAB | 1.0.32 | `IODATA_LCD-GCU321HXAB.bin` |

## 适用范围

私钥的身份由证书决定。只要某型号的固件里嵌入了同一张证书，该型号在 HDCP 握手中就会出示这个身份，也就等于把私钥交给了任何持有这份材料的人。因此下表按身份分组。

「镜像内含私钥因子」一列表示该型号这一版固件本身就完整存放了 p、q；「仅含证书」表示该镜像只有公开证书，但同身份在别处已被取出私钥，同样处于暴露状态。

### 身份 19b2e50ce7（证书 1e974f0d…）

涉及 20 个型号/固件组合，5 个品牌。

| 品牌 | 型号 | 固件版本 | 镜像内含私钥因子 |
| --- | --- | --- | --- |
| ASUS | PG27AQDM | MCM112 | 仅含证书 |
| ASUS | PG32UQ | V034 | 仅含证书 |
| ASUS | PG42UQ | V040 | 仅含证书 |
| ASUS | PG48UQ | V031 | 仅含证书 |
| ASUS | VG28UQL1A | V039 | 仅含证书 |
| BenQ | MOBIUZ EX3210U | V012 | 仅含证书 |
| GIGABYTE | G24F | F01 | 是 |
| GIGABYTE | G24F 2 | F01 | 是 |
| GIGABYTE | G24F 2 | F03 | 是 |
| GIGABYTE | G24F 2 | F04 | 是 |
| GIGABYTE | G27Q | F06 | 是 |
| GIGABYTE | G27QC | F02 | 是 |
| GIGABYTE | G32QC | F11 | 是 |
| GIGABYTE | M27Q rev 1.0 | F08 | 是 |
| MSI | MAG274QRF | V015 | 是 |
| SAMSUNG | Odyssey G7 S32BG750 | 1014.1 | 仅含证书 |
| SAMSUNG | Odyssey G9 S49AG950 | 1015.0 | 仅含证书 |
| SAMSUNG | S27R750 (Space Monitor) | 1007.1 | 是 |
| SAMSUNG | S32A700NWU | 1014.0 | 是 |
| SAMSUNG | U28R550 | 1007.1 | 是 |

### 身份 d235f5c09a（证书 2f7581d2…）

涉及 42 个型号/固件组合，14 个品牌。

| 品牌 | 型号 | 固件版本 | 镜像内含私钥因子 |
| --- | --- | --- | --- |
| ASUS | PA24AC | MCM102 | 是 |
| ASUS | PA27AC | MCM106 | 是 |
| ASUS | PA27UCX | MCM104 | 是 |
| ASUS | PA329CV | MCM105 | 是 |
| ASUS | PA329CV | V032 | 是 |
| ASUS | PA34VC | MCM102 | 是 |
| BenQ | SW272U | V007 | 是 |
| Cooler Master | GP2711 | v1.05 | 是 |
| Cooler Master | GP27U | v1.45 (Firmware B) | 是 |
| CORSAIR | XENEON 315QHD165 | V102 | 是 |
| Dough | Spectrum One (ES07D03) | V108 rev1148 | 是 |
| Dough | Spectrum One (ES07D03) | v105 rev957 | 是 |
| Dough | Spectrum One (ES07D03) | v106 rev988 | 是 |
| Dough | Spectrum One (ES07D03) | v108 rev1148 | 是 |
| Dough | Spectrum One (ES07D03) | v1169-E771 Beta03 | 是 |
| Elo | 1302L | Resume-on-Touch monitor FW | 是 |
| Elo | 1302L | monitor FW | 是 |
| GIGABYTE | G24F 2 | F03 | 是 |
| GIGABYTE | G24F 2 | F04 | 是 |
| GIGABYTE | M27Q-P | F03 | 是 |
| GIGABYTE | M27Q-P | F04 | 是 |
| GIGABYTE | MO34WQC | F04 | 是 |
| HP | Z27q G3 | 1.3.5.0 (2022-06-23) | 是 |
| HP | Z27xs G3 | 1.1.18.0 (2023-05-24) | 是 |
| InterPixel | IPQ27X70 | REV1 | 是 |
| IODATA | I-O DATA GC251UX | v106 | 是 |
| IODATA | I-O DATA LCD-GCQ321HXD | v101 | 是 |
| IODATA | I-O DATA LCD-GCU271HXAB | 1.0.35 | 是 |
| IODATA | I-O DATA LCD-GCU321HXAB | 1.0.32 | 是 |
| IODATA | I-O DATA LCD-GCWQ341XDB | 1.0.5 | 是 |
| LG | 27GN950 | V3.9.0 (2021-06-04) | 是 |
| LG | 27GP850 | V3.6.0 (2021-06-30) | 是 |
| LG | 27GP950 | V4.4.0 (2022-03-07) | 是 |
| LG | 27GP950 | V4.6.0 (2022-09-21) | 是 |
| LG | 27GP950 (DSC box) | V4.4.0 / V4.6.0 | 是 |
| LG | 28MQ780 | V3.3.0 (2022-12-19) | 是 |
| LG | 34WK95U | V4.12.0 (2020-10-26) | 是 |
| Pixio | PX277 Pro | FW V1.1 | 是 |
| Pixio | PX278 (non-Wave) | V1.5 | 是 |
| SAMSUNG | S60D | 1007.3 / 1001.1 | 是 |
| Sony | INZONE M9 II (SDM-27U9M2) | M006 | 是 |
| Sony | INZONE M9 II (SDM-27U9M2) | M007 | 是 |

## LC128

值：`b5d8e9ab5f8afeca3855b1a51ec9bc0f`

确证依据：

1. 作者开源的 Binary Ninja 视图把 LG 27GN950 V3.9.0 更新器写死为 `IMAGE_SIZE = 3_185_036` 与 `IMAGE_SHA256 = 984be49c…f97d41`，并声明数据段文件偏移为 `0x1B4500`。从 Web Archive 取回的同版本镜像在字节数与 SHA-256 上与这两个常量完全一致。
2. 该偏移处的 16 字节正是上述常量，紧接其后的是 384 字节 DCP 生产模数和一个字节的指数 3。
3. 同一常量在 LG 27GP850、27GP950、28MQ780、34WK95U 以及技嘉、Pixio、华硕 ProArt、Sony、CORSAIR、Dough、Elo、HP 等镜像中同样紧邻 DCP 公钥，跨 MStar 与 Realtek 两套平台取值一致。
4. 它与规范附录 D 表 D.1 给出的测试用 LC128 `93ce5a56…f0f7` 不同。

## 验证方法

每组私钥在写入密钥库前都要通过下列检查：

1. 证书前 138 字节用 DCP 生产公钥做 RSASSA-PKCS1-v1_5 / SHA-256 验签通过。
2. 镜像中找到的两个 512 位整数相乘等于证书模数，且各自为素数。
3. 由 p、q、e 导出私钥指数 d，用它签一条固定消息，证书公钥能验证通过。
4. 用该私钥对另一条消息签名，在**另一厂商**镜像内嵌证书的公钥下同样验证通过。

第 4 条是适用范围的关键：它证明一个身份在不同品牌之间是同一把钥匙，所以从任一厂商镜像取出的私钥，对全部同身份型号都有效。

## 与参考研究的身份归属差异

参考研究为 Sony INZONE M9 II 标注 `0ec1…/b82c…`、为 CORSAIR XENEON 315QHD165 标注 `1636…/6dfd…`、为 Dough Spectrum One 标注 `f65d…/f7b5…`。本次取得的这些型号官方公开固件（Sony M006/M007、CORSAIR V102、Dough v105/v106/v108/Beta03）里，证书都是 `d235f5c09a / 2f75`，三处标注的身份均未出现。

Elo 1302L 的 `d235 / 2f75` 与参考研究一致。

## 文件位置

- 私钥库：`keys/hdcp2_receiver_keystore.json`
- 逐型号命中记录：`evidence/scope_final_all.json`
- 验证脚本：`poc/make_keys.py` 重建 PEM，`poc/selfcheck.py` 全量自检
- 公开证书样本：`samples/`
