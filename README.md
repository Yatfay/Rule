# Yatfay/Rule — Egern 综合上游规则集

![Build rules](https://github.com/Yatfay/Rule/actions/workflows/build.yml/badge.svg)

聚合多个上游规则源、合并去重，输出 Egern 原生格式规则集（`no_resolve` / `domain_set` / `domain_suffix_set` / `domain_keyword_set` / `ip_cidr_set` / `url_regex_set` / `user_agent_set`）。每个规则文件头部注释写清来源、抓取日期、条数与合并裁决。

## 更新方式

- GitHub Actions 每日 08:00（北京时间）自动运行 `build.py` 重新构建并提交。
- 本地手动：`pip install pyyaml && python3 build.py --out rules`
- 某个上游拉取失败时用其余来源兜底生成，并在文件头注明；全部失败则跳过该文件、保留旧版。单个上游失败只警告；多个上游失败、整文件全部失败或条数较旧版跌幅超 30%（保留旧版不覆盖）时，成功部分照常提交，随后构建标记失败报警。
- 文件头日期为最后实际变更日：规则正文无变化时不重写文件、不产生提交。

## 规则集一览

| 文件 | 用途 | 主要来源 |
|---|---|---|
| `rules/Direct.yaml` | 国内全量域名（综合多源） | QuixoticHeart cn、blackmatrix7 ChinaMaxNoIP、MetaCubeX geosite cn、Loyalsoldier direct |
| `rules/ChinaIPs.yaml` | 国内 IP 段 | QuixoticHeart cncidr、Loyalsoldier cncidr、MetaCubeX geoip cn |
| `rules/LAN.yaml` | 局域网 | QuixoticHeart private、Loyalsoldier lancidr |
| `rules/Advertising.yaml` | 广告拦截（单份完整文件，由 Actions 构建提交） | QuixoticHeart adrules、blackmatrix7 Advertising、Loyalsoldier reject |
| `rules/Privacy.yaml` | 隐私/追踪拦截 | EasyPrivacy（仅纯域名规则）、HaGeZi Native Tracker（仅 Apple 分集，设备/OS 遥测）、blackmatrix7 Privacy |
| `rules/Apple.yaml` / `AppleDirect.yaml` | Apple 服务 / Apple 国内直连 | QuixoticHeart apple/apple-cn、blackmatrix7 Apple、MetaCubeX apple-cn |
| `rules/Google.yaml` | Google | QuixoticHeart google、blackmatrix7 Google、MetaCubeX google、ACL4SSR Google、Loyalsoldier google |
| `rules/Global.yaml` | 境外通用 | QuixoticHeart proxy/gfw、MetaCubeX geolocation-!cn、blackmatrix7 Global、Loyalsoldier proxy/gfw |
| `rules/GlobalMedia.yaml` | 境外媒体 | blackmatrix7 GlobalMedia、MetaCubeX category-media |
| `rules/GlobalAI.yaml` / `Gemini.yaml` | AI 平台 / Gemini | QuixoticHeart ai、MetaCubeX category-ai-!cn / google-gemini、blackmatrix7 Gemini |
| `rules/Netflix.yaml` | Netflix | QuixoticHeart netflix、blackmatrix7 Netflix |
| `rules/TikTok.yaml` / `Spotify.yaml` / `YouTube.yaml` / `Telegram.yaml` | 各服务分流 | QuixoticHeart 对应集、blackmatrix7 对应集、MetaCubeX 对应集、ACL4SSR 对应集（Telegram 另加 Loyalsoldier telegramcidr） |
| `rules/Game.yaml` | 游戏 | QuixoticHeart games、blackmatrix7 Game |
| `rules/HTTPDNS.yaml` | HTTPDNS 拦截 | VirgilClyne/GetSomeFries、QuixoticHeart httpdns |
| `rules/AppleUpdate.yaml` | iOS 系统更新拦截 | fmz200/wool_scripts |

各文件完整来源见文件头注释。

## 在 Egern 中引用

```yaml
rules:
  - rule_set:
      match: https://raw.githubusercontent.com/Yatfay/Rule/main/rules/Direct.yaml
      policy: DIRECT
```

把 `Direct.yaml` 换成上表任一文件、`policy` 换成自己的策略组即可。DNS 转发（`dns.forward` 的 `proxy_rule_set`）同样可引用域名类规则集。

## 合并裁决

- 归一化（小写、去空白）后完全相同的条目只保留一条。
- 已在 `domain_suffix_set` 的域名，`domain_set` 中同名精确项剔除（后缀匹配已覆盖）。
- 语义等价裁剪：`ip_cidr_set` 用 `collapse_addresses` 聚合（被大段包含的小段折叠，覆盖范围不变）；后缀集删被父域覆盖的子域，精确集删被后缀父域覆盖项。匹配结果与裁剪前一致。
- 上游只当数据读取，不运行其脚本；无法映射到 Egern 字段的条目类型（如 PROCESS-NAME）丢弃。
- 按集排除名单（`build.py` 的 `EXCLUDES`）：上游塞入的错位条目按集合类型与条目精确剔除，如 GlobalMedia 的 `claude`/`anthropic` 关键词（应走 GlobalAI）、Direct 的 `stripe` 关键词（支付服务不应直连）；剔除计数打印并写进对应文件头。

`Privacy.yaml` 取舍：只收追踪专用源。OISD small、AdGuard DNS filter、Cats-Team/AdRules、Sukka reject 是广告/恶意软件/追踪大杂烩且与 `Advertising.yaml` 重叠 93%–100%（2026-12-22 实测）；1Hosts Lite 同为大杂烩且上游文件停在 2026-09-03；StevenBlack 为广告+恶意软件 hosts。纳入这些只会让两个集语义混杂。Sukka `reject_extra`（36 万条）与 AdGuard Tracking Protection 全集（含大量第一方子域）拦截面过宽、误杀风险大，亦不纳入。EasyPrivacy 带路径/域名限制的规则无法等价转成域名集，构建时跳过，只取 `||domain^` 纯域名规则并扣除 `@@` 例外。

## 未纳入的上游

- MagicRule（magicrule.pages.dev）：支持 Egern yaml，但规则产物清单接口需通过 Turnstile 人机验证才返回直链，没有稳定的公开直链可供自动构建拉取，且其公开元数据生成于 2026-12-02，旧于本仓库每日构建的各上游，故不纳入自动上游。如需其独有规则，可在网页端手动导出后作为本地补充源加入。

## 许可

规则数据版权归各上游作者，见各文件头来源标注；本仓库仅做聚合转换。
