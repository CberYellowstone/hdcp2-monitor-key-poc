# HDCP 2.x 显示器固件私钥泄露：核对、复现与利用 PoC

本仓库复现 2026-12-10 Binary Ninja 文章《Breaking HDCP 2.x — Part 1: Keys in the Firmware》所述问题，并把公开固件中泄露的私钥整理成可验证、可运行的完整样例。

仓库包含三部分：对原始研究的独立核对报告、恢复出的私钥及其适用范围清单、以及一条从私钥到解密画面的可执行 PoC。

## 结论摘要

从 62 个型号/固件组合、15 个品牌的官方固件中恢复出两组可用的 HDCP 2.x 接收端私钥，并确证全局常量 LC128。

| Receiver ID | 证书 SHA-256 前缀 | 覆盖型号 | 覆盖品牌 |
| --- | --- | --- | --- |
| `19b2e50ce7` | `1e974f0d` | 20 | 5 |
| `d235f5c09a` | `2f7581d2` | 42 | 14 |

私钥本身存放在 `keys/`，每组都通过四项校验：证书由 DCP 生产公钥验签通过、两个素因子乘积等于模数、导出的私钥可签名并被证书公钥接受、在**另一厂商**固件内嵌证书下同样验签通过。

全局常量 `LC128 = b5d8e9ab5f8afeca3855b1a51ec9bc0f`，确证依据见 `docs/01-verification-report.md` 与 `poc/` 下的推导脚本。

## 仓库结构

```
docs/
  01-verification-report.md    对原始研究的独立核对，含 SRM 验签、规范自测、跨品牌比对
  02-key-inventory.md          两组私钥的逐型号适用范围
  03-utilisation-report.md     从私钥到解密画面的完整链路分析
keys/
  hdcp2_receiver_keystore.json 私钥库（n、p、q、d）及每组来源镜像哈希
  hdcp_rx_*.pem                导出的标准 RSA 私钥
samples/
  cert_*.bin                   522 字节公开证书（随固件分发，非机密）
poc/
  hdcp.py                      证书解析、DCP 验签、密钥导入
  receiver.py                  HDCP 2.x 接收端（被利用方）
  transmitter.py                HDCP 2.x 发射端（执行全部规范检查）
  run_poc.py                   端到端：认证 → 协商会话密钥 → 解密帧
  selfcheck.py                 27 项自检
  scan_firmware.py             固件证书扫描器
  make_keys.py                 从密钥库重建 PEM
  extract_samples.py           从固件提取证书样本
  bench_latency.py             本地性检查时间预算实测
evidence/                      各脚本的机器可读输出
```

## 快速开始

```bash
pip install -r requirements.txt

python poc/selfcheck.py        # 27 项自检
python poc/run_poc.py          # 两组身份各跑一遍完整链路
python poc/run_poc.py --self-signed   # 并演示伪造证书会被拒绝
python poc/bench_latency.py    # 计算本地性检查的时间预算
```

扫描任意固件镜像：

```bash
python poc/scan_firmware.py --from-factors path/to/firmware.bin
```

`--from-factors` 会额外报告该镜像是否同时存放了私钥因子，这是区分「只有公开证书」与「私钥完整泄露」的判据。

## 利用链路

接收端私钥在握手中的作用只有一处：解开发射端用接收端公钥加密的母密钥 `km`。此后每一环都是公开算法。

```
km      = RSAES-OAEP 解密(发送端密文)          ← 需要私钥
kd      = AES-CTR(key = km XOR rn, IV = rtx || ctr)  取 ctr = 0, 1
dkey2   = 同一函数，ctr = 2，本地性检查阶段 rn 换新值
ks      = Edkey(ks) XOR (dkey2 XOR rrx)
内容密钥 = ks XOR LC128
```

关于「能否用私钥自签证书冒充可信显示器」：不能。接收端证书由 DCP 生产私钥签名，发射端在 AKE 第一步用 `kpubdcp` 验签，攻击者无法伪造这 384 字节。实际利用方式是沿用厂商原证书 —— 证书本就随固件公开，泄露的是与之配对的私钥。`run_poc.py --self-signed` 会当场演示伪造证书被拒。

## 真实链路的关键约束

算法层面的验证已经跑通，真正限制可行性的是规范 2.3 节的本地性检查：发射端发出 `LC_Init` 后启动 7 ms 看门狗，超时即中止认证。

| 通道 | 线缆时间 | 余量 |
| --- | --- | --- |
| HDMI DDC 100 kHz | 4.140 ms | 2.860 ms |
| HDMI DDC 400 kHz | 1.035 ms | 5.965 ms |
| DisplayPort AUX 1 Mbit/s | 0.414 ms | 6.586 ms |

接收端这一侧的计算成本只有微秒级（HMAC 2.3 µs、RSA-OAEP 解密 0.1 ms），瓶颈全在传输。同一主机或同一板卡内成立；加一跳局域网（约 0.3 ms）仍在预算内；Wi-Fi 一跳已出界；跨城广域网必然失败。

这解释了原作者为何使用 ZCU104 开发板：板上 HDMI 输入的控制通道是直连物理线，而软件加网络转发满足不了 7 ms。

## 适用范围说明

私钥的身份由证书决定，与整机型号无关。只要某型号固件里嵌入了同一张证书，它在握手中就会出示该身份。`19b2` 的 20 个型号中，技嘉与微星的镜像完整存放了私钥因子，华硕 PG 系列与三星 Odyssey 只含证书 —— 但它们同属该身份，仍然暴露。

逐型号清单见 `docs/02-key-inventory.md`。

## 未完成的部分

本机没有 HDMI 输入或采集设备，因此没有在真实物理链路上演示。已完成的到软件链路为止：认证、会话密钥协商、帧解密全部通过，且发射端执行了与真实设备相同的检查。

未对任何受版权保护的内容做解密；PoC 使用的明文是自造测试串。

## 出处与致谢

- 原始研究：Xusheng Li，《Breaking HDCP 2.x — Part 1: Keys in the Firmware》，Binary Ninja Blog，2026-12-10
- 规范：HDCP Interface Independent Adaptation Specification Rev 2.3，Digital Content Protection LLC
- 固件来源：各厂商官方支持站点及其 Web Archive 存档

## 免责声明

本仓库用于安全研究与固件质量审计。私钥由厂商公开发布的固件中提取，其存在本身即为研究结论。用于规避内容保护措施可能违反当地法律与 HDCP 采用者许可协议。
