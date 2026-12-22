#!/usr/bin/env python3
"""聚合多个上游规则源，合并去重，输出 Egern 原生格式规则集。

用法: python3 build.py [--out rules]
依赖: PyYAML (pip install pyyaml)
外部上游只当数据读取，不运行其任何脚本。
"""
import argparse, datetime, re, sys, urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("需要 PyYAML: pip install pyyaml")

QH = "https://raw.githubusercontent.com/QuixoticHeart/rule-set/ruleset/egern/{}.yaml"
BM = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/{}/{}.list"
MX = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{}.yaml"
LOY = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/{}.txt"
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
    "China.yaml": [(QH.format("cn"), "egern"), (MX.format("cn"), "clash_payload")],
    "ChinaIPs.yaml": [(QH.format("cncidr"), "egern"), (LOY.format("cncidr"), "clash_payload")],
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
    "AppleDirect.yaml": [(QH.format("apple-cn"), "egern")],
    "Google.yaml": [(QH.format("google"), "egern")],
    "Global.yaml": [(QH.format("proxy"), "egern"), (QH.format("gfw"), "egern"),
                     (MX.format("geolocation-!cn"), "clash_payload"),
                     (BM.format("Global", "Global"), "surge_list"),
                     (LOY.format("proxy"), "clash_payload"), (LOY.format("gfw"), "clash_payload")],
    "GlobalMedia.yaml": [(BM.format("GlobalMedia", "GlobalMedia"), "surge_list")],
    "GlobalAI.yaml": [(QH.format("ai"), "egern"), (MX.format("category-ai-!cn"), "clash_payload")],
    "Gemini.yaml": [(MX.format("google-gemini"), "clash_payload"),
                     (BM.format("Gemini", "Gemini"), "surge_list")],
    "Netflix.yaml": [(QH.format("netflix"), "egern"), (BM.format("Netflix", "Netflix"), "surge_list")],
    "TikTok.yaml": [(QH.format("tiktok"), "egern")],
    "Spotify.yaml": [(QH.format("spotify"), "egern")],
    "YouTube.yaml": [(QH.format("youtube"), "egern")],
    "Telegram.yaml": [(QH.format("telegram"), "egern")],
    "Game.yaml": [(QH.format("games"), "egern"), (BM.format("Game", "Game"), "surge_list")],
    "HTTPDNS.yaml": [("https://github.com/VirgilClyne/GetSomeFries/raw/main/ruleset/HTTPDNS.Block.list", "surge_list")],
    "AppleUpdate.yaml": [("https://raw.githubusercontent.com/fmz200/wool_scripts/main/Loon/rule/apple_update.list", "surge_list")],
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
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="rules")
    args = ap.parse_args()
    outdir = Path(args.out); outdir.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    failures = []
    for fname, sources in SOURCES.items():
        merged = {s: set() for s in SETS}
        ok_sources, contrib = [], []
        for url, fmt in sources:
            try:
                parsed = parse(fetch(url), fmt)
            except Exception as e:
                failures.append(f"{fname}: {url} 拉取失败 {e}")
                continue
            n = sum(len(v) for v in parsed.values())
            for s in SETS:
                merged[s] |= parsed[s]
            ok_sources.append(url); contrib.append(f"{url} ({n} 条)")
        if not ok_sources:
            failures.append(f"{fname}: 全部上游失败，跳过生成")
            continue
        # 裁决：已在 domain_suffix_set 的精确域名冗余，剔除 domain_set 中的同名项
        merged["domain_set"] -= merged["domain_suffix_set"]
        total = sum(len(v) for v in merged.values())
        lines = [f"# {fname} — Egern 原生规则集，由 Yatfay/rule 自动构建",
                 f"# 更新: {today} | 共 {total} 条",
                 "# 来源（合并去重，冲突裁决：后缀集优先，精确集同名项剔除）:"]
        lines += [f"#   - {c}" for c in contrib]
        if len(ok_sources) < len(sources):
            lines.append("# 注意: 部分上游本次拉取失败，本文件由其余来源兜底生成")
        # 单文件过大时拆分（GitHub 推送接口有请求体上限）：Advertising 拆两份，
        # 引用时两份都挂同一 policy。拆分按各集合排序后对半分，保证确定性。
        parts = 2 if fname == "Advertising.yaml" else 1
        for part in range(parts):
            out_name = fname if part == 0 else fname.replace(".yaml", "2.yaml")
            plines = list(lines)
            if parts > 1:
                plines[0] = f"# {out_name} — Egern 原生规则集，由 Yatfay/Rule 自动构建（Advertising 第 {part+1}/{parts} 份，两份都需引用）"
            plines.append("no_resolve: true")
            for s in SETS:
                vals = sorted(merged[s])
                if parts > 1:
                    half = (len(vals) + 1) // 2
                    vals = vals[:half] if part == 0 else vals[half:]
                if vals:
                    plines.append(f"{s}:")
                    plines += [f"- '{v.replace(chr(39), chr(39)*2)}'" for v in vals]
            (outdir / out_name).write_text("\n".join(plines) + "\n", encoding="utf-8")
        print(f"{fname}: {total} 条")
    if failures:
        print("\n失败/兜底记录:")
        for f in failures: print(" -", f)

if __name__ == "__main__":
    main()
