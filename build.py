#!/usr/bin/env python3
"""聚合多个上游规则源，合并去重，输出 Egern 原生格式规则集。

用法: python3 build.py [--out rules]
依赖: PyYAML (pip install pyyaml)
外部上游只当数据读取，不运行其任何脚本。
"""
import argparse, datetime, ipaddress, re, sys, urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("需要 PyYAML: pip install pyyaml")

QH = "https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/egern/{}.yaml"
BM = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/{}/{}.list"
MX = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{}.yaml"
MXIP = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{}.yaml"
LOY = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/{}.txt"
ACL = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/{}.list"
HAGEZI_NATIVE = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.{}.txt"
# HaGeZi Native Tracker：只保留 Apple 分集（设备/OS 内置遥测追踪）
HAGEZI_NATIVE_SETS = ["apple"]

# 输出文件 -> [(来源URL, 格式)]  格式: egern / clash_payload / surge_list / abp_domain / wildcard
SOURCES = {
    # 国内全量：综合多源（仿 IBL3ND/rule Direct.yaml 的做法）
    "Direct.yaml": [
        (QH.format("cn"), "egern"),
        (BM.format("ChinaMaxNoIP", "ChinaMaxNoIP"), "surge_list"),
        (MX.format("cn"), "clash_payload"),
        (LOY.format("direct"), "clash_payload"),
    ],
    "ChinaIPs.yaml": [(QH.format("cncidr"), "egern"), (LOY.format("cncidr"), "clash_payload"),
                       (MXIP.format("cn"), "clash_payload")],
    "LAN.yaml": [(QH.format("private"), "egern"), (LOY.format("lancidr"), "clash_payload")],
    "Advertising.yaml": [(QH.format("adrules"), "egern"),
                          (BM.format("Advertising", "Advertising"), "surge_list"),
                          (LOY.format("reject"), "clash_payload")],
    # 隐私/追踪：EasyPrivacy 追踪专用集 + HaGeZi Apple 设备遥测 + blackmatrix7 精选
    # 不用 OISD/1Hosts/StevenBlack 等广告+恶意软件大杂烩（与 Advertising 高度重复且语义不纯）
    "Privacy.yaml": [(BM.format("Privacy", "Privacy"), "surge_list"),
                     ("https://easylist-downloads.adblockplus.org/easyprivacy.txt", "abp_domain")] +
                    [(HAGEZI_NATIVE.format(n), "wildcard") for n in HAGEZI_NATIVE_SETS],
    "Apple.yaml": [(QH.format("apple"), "egern"), (BM.format("Apple", "Apple"), "surge_list")],
    "AppleDirect.yaml": [(QH.format("apple-cn"), "egern"), (MX.format("apple-cn"), "clash_payload")],
    "Google.yaml": [(QH.format("google"), "egern"), (BM.format("Google", "Google"), "surge_list"),
                     (MX.format("google"), "clash_payload"), (ACL.format("Google"), "surge_list"),
                     (LOY.format("google"), "clash_payload")],
    "Global.yaml": [(QH.format("proxy"), "egern"), (QH.format("gfw"), "egern"),
                     (MX.format("geolocation-!cn"), "clash_payload"),
                     (BM.format("Global", "Global"), "surge_list"),
                     (LOY.format("proxy"), "clash_payload"), (LOY.format("gfw"), "clash_payload")],
    "GlobalMedia.yaml": [(BM.format("GlobalMedia", "GlobalMedia"), "surge_list"),
                     (MX.format("category-media"), "clash_payload")],
    "GlobalAI.yaml": [(QH.format("ai"), "egern"), (MX.format("category-ai-!cn"), "clash_payload")],
    "Gemini.yaml": [(MX.format("google-gemini"), "clash_payload"),
                     (BM.format("Gemini", "Gemini"), "surge_list")],
    "Netflix.yaml": [(QH.format("netflix"), "egern"), (BM.format("Netflix", "Netflix"), "surge_list")],
    "TikTok.yaml": [(QH.format("tiktok"), "egern"), (BM.format("TikTok", "TikTok"), "surge_list"),
                     (MX.format("tiktok"), "clash_payload"), (ACL.format("TikTok"), "surge_list")],
    "Spotify.yaml": [(QH.format("spotify"), "egern"), (BM.format("Spotify", "Spotify"), "surge_list"),
                      (MX.format("spotify"), "clash_payload"), (ACL.format("Spotify"), "surge_list")],
    "YouTube.yaml": [(QH.format("youtube"), "egern"), (BM.format("YouTube", "YouTube"), "surge_list"),
                      (MX.format("youtube"), "clash_payload"), (ACL.format("YouTube"), "surge_list")],
    "Telegram.yaml": [(QH.format("telegram"), "egern"), (BM.format("Telegram", "Telegram"), "surge_list"),
                       (MX.format("telegram"), "clash_payload"), (ACL.format("Telegram"), "surge_list"),
                       (LOY.format("telegramcidr"), "clash_payload")],
    "Game.yaml": [(QH.format("games"), "egern"), (BM.format("Game", "Game"), "surge_list")],
    "HTTPDNS.yaml": [("https://github.com/VirgilClyne/GetSomeFries/raw/main/ruleset/HTTPDNS.Block.list", "surge_list"),
                     (QH.format("httpdns"), "egern")],
    "AppleUpdate.yaml": [("https://raw.githubusercontent.com/fmz200/wool_scripts/main/Loon/rule/apple_update.list", "surge_list")],
}

# 按集排除名单：输出文件 -> {集合类型: {条目}}，合并后、裁剪前精确剔除。
# 上游塞入的错位条目在此清掉，避免污染分流语义；新增排除时注明理由。
EXCLUDES = {
    # blackmatrix7 GlobalMedia 自带 AI 关键词，Claude/Anthropic 应走 GlobalAI，
    # 不应归媒体集（此前靠 Profile 规则顺序才未误分流）
    "GlobalMedia.yaml": {"domain_keyword_set": {"claude", "anthropic"}},
    # Direct 含 stripe 关键词会让 Stripe 域名直连，支付服务应走代理
    "Direct.yaml": {"domain_keyword_set": {"stripe"}},
}

SETS = ["domain_set", "domain_suffix_set", "domain_keyword_set",
        "ip_cidr_set", "url_regex_set", "user_agent_set"]
SURGE_MAP = {"DOMAIN": "domain_set", "DOMAIN-SUFFIX": "domain_suffix_set",
             "DOMAIN-KEYWORD": "domain_keyword_set", "IP-CIDR": "ip_cidr_set",
             "IP-CIDR6": "ip_cidr_set", "URL-REGEX": "url_regex_set",
             "USER-AGENT": "user_agent_set"}

def fetch(url):
    last = None
    for _ in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Yatfay-rule-builder"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            last = e
    raise last

def as_cidr(v):
    """v 是 CIDR 或裸 IP 时返回 ip_cidr_set 形式（裸 IP 补 /32 或 /128），否则 None。"""
    try:
        if "/" in v:
            ipaddress.ip_network(v, strict=False)
            return v.lower()
        ip = ipaddress.ip_address(v)
        return f"{v.lower()}/{32 if ip.version == 4 else 128}"
    except ValueError:
        return None

def parse(text, fmt):
    out = {s: set() for s in SETS}
    if fmt == "egern":
        d = yaml.safe_load(text) or {}
        for s in SETS:
            for v in d.get(s) or []:
                out[s].add(str(v).strip().lower() if s != "url_regex_set" else str(v).strip())
    elif fmt == "clash_payload":
        d = yaml.safe_load(text) or {}
        for v in d.get("payload") or []:
            v = str(v).strip()
            if v.startswith("+."):
                out["domain_suffix_set"].add(v[2:].lower())
            elif "," in v:  # classical: TYPE,value
                t, _, val = v.partition(",")
                if t.strip().upper() in SURGE_MAP:
                    out[SURGE_MAP[t.strip().upper()]].add(val.strip().lower())
            elif v:
                # Loyalsoldier cncidr/lancidr 等 txt 的 payload 是裸 CIDR 行，
                # 无 TYPE 前缀，必须归 ip_cidr_set，放 domain_set 永远匹配不到
                cidr = as_cidr(v)
                if cidr:
                    out["ip_cidr_set"].add(cidr)
                else:
                    out["domain_set"].add(v.lower())
    elif fmt == "surge_list":
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 2 and parts[0].upper() in SURGE_MAP:
                out[SURGE_MAP[parts[0].upper()]].add(parts[1].lower())
    elif fmt == "abp_domain":
        # ABP 纯域名规则 ||domain^（含子域 -> 后缀集）；带路径/域名限制/重定向等
        # 选项的规则无法等价转成域名集，跳过以免扩大拦截面；@@ 例外同名扣除
        allowed = {"third-party", "~third-party", "all", "important", "document",
                   "subdocument", "script", "image", "xmlhttprequest", "websocket",
                   "ping", "media", "font", "stylesheet", "object", "other", "popup"}
        exceptions = set()
        for line in text.splitlines():
            line = line.strip()
            m = re.match(r"^@@\|\|([a-z0-9_.-]+)\^(?:\$(.*))?$", line, re.I)
            if m:
                exceptions.add(m.group(1).lower())
                continue
            m = re.match(r"^\|\|([a-z0-9_.-]+)\^(?:\$(.*))?$", line, re.I)
            if m and set((m.group(2) or "").split(",")) <= allowed | {""}:
                d = m.group(1).lower()
                if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", d):
                    out["ip_cidr_set"].add(d + "/32")
                else:
                    out["domain_suffix_set"].add(d)
        out["domain_suffix_set"] -= exceptions
    elif fmt == "wildcard":
        # *.domain 通配列表 -> 后缀集
        for line in text.splitlines():
            line = line.strip().lower()
            if line.startswith("*.") and re.fullmatch(r"\*\.[a-z0-9_-]+(\.[a-z0-9_-]+)+", line):
                out["domain_suffix_set"].add(line[2:])
    # 兜底清扫：任何来源误入域名集的 CIDR/裸 IP 一律挪到 ip_cidr_set
    for s in ("domain_set", "domain_suffix_set"):
        for v in list(out[s]):
            cidr = as_cidr(v)
            if cidr:
                out[s].discard(v)
                out["ip_cidr_set"].add(cidr)
    return out

def _parents(domain):
    """domain 的所有父域（不含自身），如 a.b.com -> b.com, com。"""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts))]

def prune(merged):
    """语义等价裁剪：删已被覆盖的冗余条目，匹配结果不变。

    - ip_cidr_set: collapse_addresses 聚合（v4/v6 分开），
      被大段包含的小段与相邻可合并段折叠，覆盖范围完全一致。
    - domain_suffix_set: 子域若父域也在集内则冗余（后缀匹配已覆盖子域）。
    - domain_set: 精确域名若自身或任一父域在后缀集内则冗余。
    """
    nets = {4: [], 6: []}
    other = set()
    for v in merged["ip_cidr_set"]:
        try:
            net = ipaddress.ip_network(v, strict=False)
            nets[net.version].append(net)
        except ValueError:
            other.add(v)  # 解析不了的原样保留，不静默丢弃
    collapsed = set(other)
    for version in (4, 6):
        collapsed |= {str(n) for n in ipaddress.collapse_addresses(nets[version])}
    merged["ip_cidr_set"] = collapsed

    kept_suffix = set()
    for d in sorted(merged["domain_suffix_set"], key=lambda x: x.count(".")):
        if not any(p in kept_suffix for p in _parents(d)):
            kept_suffix.add(d)
    merged["domain_suffix_set"] = kept_suffix

    merged["domain_set"] = {
        d for d in merged["domain_set"]
        if d not in kept_suffix and not any(p in kept_suffix for p in _parents(d))
    }
    return merged

def old_total(path):
    """读旧文件头部标注的条数，无旧文件或解析不到返回 None。"""
    try:
        head = path.read_text(encoding="utf-8")[:2000]
    except OSError:
        return None
    m = re.search(r"# 更新: .*?共 (\d+) 条", head)
    return int(m.group(1)) if m else None

def body_without_date(text):
    """去掉文件头日期行后的正文，用于判断规则内容是否真有变化。"""
    return "\n".join(l for l in text.splitlines()
                     if not l.startswith("# 更新:"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="rules")
    args = ap.parse_args()
    outdir = Path(args.out); outdir.mkdir(parents=True, exist_ok=True)
    # China.yaml 已删除（内容 100% 被 Direct.yaml 覆盖）：清理残留文件，
    # 使 Actions 的 git add 能一并提交其删除，避免旧文件继续留在仓库。
    stale_china = outdir / "China.yaml"
    if stale_china.exists():
        stale_china.unlink()
    today = datetime.date.today().isoformat()
    # 报警阈值：单个上游拉取失败只警告（其余来源兜底）；
    # 多个上游失败、整文件全部失败、条数暴跌则计入 errors，
    # 构建照常写出成功部分，最后以非零码退出让 Actions job 失败报警。
    warnings, errors = [], []
    source_failures = 0
    for fname, sources in SOURCES.items():
        merged = {s: set() for s in SETS}
        ok_sources, contrib = [], []
        for url, fmt in sources:
            try:
                parsed = parse(fetch(url), fmt)
            except Exception as e:
                source_failures += 1
                warnings.append(f"{fname}: {url} 拉取失败 {e}")
                continue
            n = sum(len(v) for v in parsed.values())
            for s in SETS:
                merged[s] |= parsed[s]
            ok_sources.append(url); contrib.append(f"{url} ({n} 条)")
        if not ok_sources:
            errors.append(f"{fname}: 全部上游失败，跳过生成，保留旧版")
            continue
        # 按集排除名单：精确到集合类型与条目剔除上游污染，计数打印并写文件头
        excluded = 0
        for set_name, entries in EXCLUDES.get(fname, {}).items():
            hit = merged[set_name] & entries
            merged[set_name] -= entries
            excluded += len(hit)
        if excluded:
            print(f"{fname}: 按排除名单剔除 {excluded} 条")
        # 裁决与裁剪：后缀集优先；IP 段聚合、子域/精确项被父域后缀覆盖的冗余删除
        merged = prune(merged)
        total = sum(len(v) for v in merged.values())
        lines = [f"# {fname} — Egern 原生规则集，由 Yatfay/rule 自动构建",
                 f"# 更新: {today} | 共 {total} 条",
                 "# 来源（合并去重，冲突裁决：后缀集优先；IP 段聚合、被父域覆盖的冗余裁剪）:"]
        lines += [f"#   - {c}" for c in contrib]
        if excluded:
            lines.append(f"# 按集排除名单剔除 {excluded} 条上游污染条目（见 build.py EXCLUDES）")
        if len(ok_sources) < len(sources):
            lines.append("# 注意: 部分上游本次拉取失败，本文件由其余来源兜底生成")
        # Advertising 单份完整输出（约 6MB）：由 GitHub Actions 构建提交，
        # 不经推送接口，无请求体上限问题。清理旧拆分文件 Advertising2.yaml，
        # 使 Actions 的 git add 能一并提交其删除。
        if fname == "Advertising.yaml":
            stale = outdir / "Advertising2.yaml"
            if stale.exists():
                stale.unlink()
        # 条数异常检测：与旧版头部条数对比，跌幅超 30% 视为上游事故
        # （截断/格式变化/空响应），保留旧版不覆盖，并计入报警。
        target = outdir / fname
        prev = old_total(target)
        if prev and total < prev * 0.7:
            errors.append(f"{fname}: 条数暴跌 {prev} -> {total}（跌幅超 30%），保留旧版")
            print(f"{fname}: 条数暴跌 {prev} -> {total}，保留旧版")
            continue
        plines = list(lines)
        plines.append("no_resolve: true")
        for s in SETS:
            vals = sorted(merged[s])
            if vals:
                plines.append(f"{s}:")
                plines += [f"- '{v.replace(chr(39), chr(39)*2)}'" for v in vals]
        content = "\n".join(plines) + "\n"
        # 正文（去掉日期行）没变就不写文件：文件头日期表示最后实际变更日，
        # 避免规则无变化时每日全量提交、仓库体积膨胀。
        if target.exists() and body_without_date(target.read_text(encoding="utf-8")) == body_without_date(content):
            print(f"{fname}: {total} 条（无变化，保留旧文件）")
            continue
        target.write_text(content, encoding="utf-8")
        print(f"{fname}: {total} 条")
    if source_failures >= 2:
        errors.append(f"本次共 {source_failures} 个上游拉取失败（多源失败报警阈值）")
    if warnings:
        print("\n警告（单源失败，已兜底）:")
        for f in warnings: print(" -", f)
    if errors:
        print("\n错误（构建报警）:")
        for f in errors: print(" -", f)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
