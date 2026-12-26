#!/usr/bin/env python3
"""実測（読み取り専用）: このMacの待ち受け・ファイアウォール・公開URL・AIエージェント周りを調べて facts.json に書く。
居座り・偽装・開くだけで動く仕掛け・AI ツールの鍵と版・拡張機能は collect_extra.py。

- 何も変更しない（kill・設定変更なし）。秘密情報の値は出力しない（ファイル名と件数のみ）。
- /usr/bin/python3 (3.9) で動く書き方にする（3.10 以降の記法は使わない）。

使い方: python3 collect.py <inventory.json> <out/facts.json>
"""
import base64
import datetime
import glob
import hashlib
import ipaddress
import json
import os
import plistlib
import re
import shutil
import socket
import time
import subprocess
import sys

import collect_extra

HOME = os.path.expanduser("~")


def run(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception as e:  # noqa: BLE001
        return "ERROR: %s" % e


def classify_addr(addr):
    """待ち受けアドレスを loopback / tailscale / lan / all に分類する。"""
    host = addr.rsplit(":", 1)[0].strip("[]")
    if host in ("*", "0.0.0.0", "::"):
        return "all"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return "tailscale"
    return "lan"


def listeners():
    out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"])
    rows, pid, cmd = [], None, None
    for line in out.splitlines():
        if line.startswith("p"):
            pid = line[1:]
        elif line.startswith("c"):
            cmd = line[1:]
        elif line.startswith("n"):
            addr = line[1:]
            port = int(addr.rsplit(":", 1)[1]) if addr.rsplit(":", 1)[1].isdigit() else 0
            rows.append({"process": cmd, "pid": pid, "addr": addr, "port": port, "scope": classify_addr(addr)})
    # lsof（root 権限なし）は root 所有の待ち受け（SMB 445・Kerberos 88・CUPS 631・SSH 等）を返さない。
    # netstat は所有者に関係なく全部見えるので、netstat を正にして lsof でプロセス名を補う。
    known = {(r["port"], r["scope"]) for r in rows}
    for line in run(["netstat", "-an", "-p", "tcp"]).splitlines():
        f = line.split()
        if len(f) < 6 or f[5] != "LISTEN":
            continue
        host, _, p = f[3].rpartition(".")
        if not p.isdigit():
            continue
        addr = "%s:%s" % ("*" if host == "*" else host, p)
        scope = classify_addr(addr)
        if (int(p), scope) not in known:
            known.add((int(p), scope))
            rows.append({"process": "（root 所有・名前不明）", "pid": "", "addr": addr, "port": int(p), "scope": scope})
    # 同じ (process, port, scope) は1つにまとめる（IPv4/IPv6 の重複など）
    seen, uniq = set(), []
    for r in rows:
        k = (r["process"], r["port"], r["scope"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


def lan_ips():
    """自分の LAN 側 IP。ifconfig（macOS）を優先し、無ければ既定経路の送信元 IP を使う（パケットは送らない）。"""
    ips = [l.split()[1] for l in run(["ifconfig"]).splitlines()
           if l.strip().startswith("inet ") and len(l.split()) > 1 and classify_addr(l.split()[1] + ":0") == "lan"]
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))  # UDP の connect は経路を決めるだけで送信しない
            ip = s.getsockname()[0]
            s.close()
            if classify_addr(ip + ":0") == "lan":
                ips = [ip]
        except OSError:
            pass
    return ips


def port_open(ip, port, timeout=2.0):
    """TCP で接続できるかだけを確かめる（何も送らずに閉じる）。"""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_lan(ports):
    """LAN 側の自分の IP に対して、遠隔管理系ポートが実際に開いているかを確かめる。"""
    res = []
    for ip in lan_ips()[:1]:
        for p in ports:
            res.append({"ip": ip, "port": p, "open": port_open(ip, p)})
    return res


def firewall():
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    g = run([fw, "--getglobalstate"])
    s = run([fw, "--getstealthmode"])
    return {"enabled": "enabled" in g.lower(), "stealth": "stealth mode is on" in s.lower(), "raw": g.strip()}


def _classify(code, loc):
    if code == "ERR" or code == "000":
        return "unreachable"
    if code in ("401", "403") or "cloudflareaccess.com" in loc or "/cdn-cgi/access" in loc:
        return "auth_required"
    if code.startswith("2"):
        return "open"
    return "other"


def _parse_headers(text):
    """curl -D - の出力から、見たいヘッダーが「あるか」だけを返す（値は残さない）。"""
    names, csp = set(), ""
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        names.add(k)
        if k == "content-security-policy":
            csp += v.lower()
    return {"hsts": "strict-transport-security" in names,
            "nosniff": "x-content-type-options" in names,
            "frameProtect": "x-frame-options" in names or "frame-ancestors" in csp}


def _curl_status(url, want_headers=False):
    """1回 GET して (コード, 転送先, ヘッダー有無) を返す。転送は追わない。本文は捨てる。"""
    mark = "__BBP__"
    cmd = ["curl", "-s", "-o", "/dev/null", "-m", "10", "-w", mark + "%{http_code} %{redirect_url}"]
    if want_headers:
        cmd[1:1] = ["-D", "-"]
    out = run(cmd + [url], timeout=15)
    head, _, tail = out.rpartition(mark)
    parts = tail.strip().split(" ", 1)
    code = parts[0] if parts and parts[0].isdigit() else "ERR"
    loc = parts[1] if len(parts) > 1 else ""
    return code, loc, (_parse_headers(head) if want_headers else None)


def fetch_head(url):
    """先頭 4KB だけ読む。(ステータス, Content-Type, 本文の先頭) を返し、呼び出し側が判定後に捨てる。"""
    try:
        p = subprocess.Popen(["curl", "-s", "-i", "-m", "10", "-r", "0-4095", url],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        data = p.stdout.read(8192)
        p.kill()
        p.wait()
    except Exception:  # noqa: BLE001
        return "ERR", "", ""
    text = data.decode("utf-8", "ignore")
    m = re.match(r"HTTP/\S+\s+(\d{3})", text)
    if not m:
        return "ERR", "", ""
    head, _, body = text.partition("\r\n\r\n")
    ctype = ""
    for line in head.splitlines():
        if line.lower().startswith("content-type:"):
            ctype = line.split(":", 1)[1].strip().lower()
    return m.group(1), ctype, body[:4096]


def check_exposure(root):
    """サイトの根の /.env と /.git/config が読めてしまうかだけを判定する。本文は記録しない。"""
    env = git = False
    code, ctype, body = fetch_head(root + "/.env")
    if code.startswith("2") and "text/html" not in ctype:
        env = len([ln for ln in body.splitlines() if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.+", ln)]) >= 2
    code, ctype, body = fetch_head(root + "/.git/config")
    if code.startswith("2"):
        git = "[core]" in body or "repositoryformatversion" in body
    return {"env": env, "git": git}


def probe_urls(endpoints):
    """公開URLへ未認証でアクセスし、ステータス・転送先・ヘッダーの有無だけ記録する（転送は追わない）。
    https のURLは http での応答も1回見る。台帳で exposureCheck: true のURLだけ、サイトごとに1回 /.env と /.git/config を確かめる。"""
    res = []
    seen_hosts = set()
    for ep in endpoints:
        url = ep["url"]
        old = ep["id"].startswith("old-")
        code, loc, hdr = _curl_status(url, want_headers=True)
        verdict = _classify(code, loc)
        item = {"id": ep["id"], "url": url, "code": code, "redirect": loc, "verdict": verdict}
        if verdict == "open" and not old:
            item["headers"] = {k: v for k, v in hdr.items() if k != "hsts" or url.startswith("https://")}
        if url.startswith("https://") and not old:
            c2, l2, _ = _curl_status("http://" + url[len("https://"):])
            item["httpVerdict"] = _classify(c2, l2)
            item["httpCode"] = c2
            if c2 in ("301", "302", "307", "308") and not l2.startswith("https://"):
                item["httpVerdict"] = "other"
        if ep.get("exposureCheck") is True:
            m = re.match(r"(https?://[^/]+)", url)
            if m and m.group(1) not in seen_hosts:
                seen_hosts.add(m.group(1))
                item["exposure"] = check_exposure(m.group(1))
        res.append(item)
    return res


def agents():
    """AIエージェント周り: ローカル MCP サーバー名、claude を呼ぶ launchd ジョブ、有効プラグイン数。"""
    mcp = set()
    plugins = 0
    for f in [HOME + "/.claude.json", HOME + "/.claude/settings.json"]:
        try:
            d = json.load(open(f))
        except Exception:  # noqa: BLE001
            continue
        mcp.update((d.get("mcpServers") or {}).keys())
        for v in (d.get("projects") or {}).values():
            mcp.update((v.get("mcpServers") or {}).keys())
        plugins = max(plugins, len([k for k, v in (d.get("enabledPlugins") or {}).items() if v]))
    jobs = []
    for f in sorted(glob.glob(HOME + "/Library/LaunchAgents/*.plist")):
        try:
            p = plistlib.load(open(f, "rb"))
        except Exception:  # noqa: BLE001
            continue
        args = " ".join(p.get("ProgramArguments") or [p.get("Program", "")])
        body = args
        # 引数のスクリプトが claude を呼ぶかも見る（先頭 64KB のみ）
        for a in p.get("ProgramArguments") or []:
            if os.path.isfile(a) and a.endswith((".sh", ".py", ".js")):
                try:
                    body += open(a, errors="ignore").read(65536)
                except Exception:  # noqa: BLE001
                    pass
        # パス（~/.claude/ 等）ではなく、実際の呼び出しだけを数える
        if re.search(r"(^|[\s/\"'`;(])claude\s+(-p|--print)\b|api\.anthropic\.com|anthropic\.Anthropic\(|from anthropic import", body):
            jobs.append(p.get("Label") or os.path.basename(f))
    return {"local_mcp_servers": sorted(mcp), "claude_launchd_jobs": jobs, "enabled_plugins": plugins}


SECRET_PATTERNS = [
    ("anthropic", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("github", r"gh[pousr]_[A-Za-z0-9]{30,}"),
    ("stripe_live", r"[sr]k_live_[A-Za-z0-9]{16,}"),
    ("aws", r"AKIA[0-9A-Z]{16}"),
    ("groq", r"gsk_[A-Za-z0-9]{30,}"),
    ("npm", r"npm_[A-Za-z0-9]{36}"),
    # OpenAI はプロジェクト用（sk-proj-）・サービス用・管理用と、旧形式（途中に T3BlbkFJ を含む 48 文字）。
    # AI のペンテスト道具（Strix など）を試す人が、中で動く AI にまず使う鍵（1.3.0）
    ("openai", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    ("openrouter", r"sk-or-v1-[a-f0-9]{64}"),
    # 見出しの行だけでは数えない（プログラムや説明文に書かれた見出しを鍵と見間違えないように）。
    # 見出しの後に、鍵の本文（base64 の長い行）が続くものだけを鍵とみなす。見出しは分けて書く（このファイル自身が引っかからないように）。
    ("private_key", r"-----BEGIN [A-Z ]*" + "PRIVATE KEY-----" + r"\r?\n(?:[A-Za-z-]+: [^\n]*\r?\n)*\r?\n?[A-Za-z0-9+/=]{40,}"),
]


PLACEHOLDER = re.compile(r"x{3,}|X{3,}|your|example|dummy|\.\.\.|\*{3,}", re.I)


def storage(fp):
    """鍵が見つかったファイルの置き方。本人しか読めないか、Git の追跡から外れているか。"""
    try:
        private = os.stat(fp).st_mode & 0o077 == 0
    except OSError:
        private = None
    try:
        r = subprocess.run(["git", "-C", os.path.dirname(fp), "check-ignore", "-q", fp],
                           capture_output=True, timeout=10)
        # 0: 無視されている / 1: 無視されていない（追跡されうる）/ それ以外: Git の管理外
        git_ignored = True if r.returncode == 0 else False if r.returncode == 1 else None
    except Exception:  # noqa: BLE001
        git_ignored = None
    try:
        # 0: Git が追跡中（履歴にも残る）/ 1: 追跡していない / それ以外: Git の管理外
        r = subprocess.run(["git", "-C", os.path.dirname(fp), "ls-files", "--error-unmatch", "--", fp],
                           capture_output=True, timeout=10)
        git_tracked = True if r.returncode == 0 else False if r.returncode == 1 else None
    except Exception:  # noqa: BLE001
        git_tracked = None
    return {"private": private, "gitIgnored": git_ignored, "gitTracked": git_tracked}


GUARD_STATE = os.path.join(HOME, ".claude", "supply-chain", "state.json")
GUARD_STALE_DAYS = 3  # supply-chain-guard 自身が「日次が止まっている」とみなす日数に合わせる


def npm_rc_ignore_scripts(path):
    """~/.npmrc に ignore-scripts=true があるか（npm が無いときの代わり）。"""
    try:
        with open(path, errors="ignore") as f:
            for line in f:
                k, _, v = line.partition("=")
                if k.strip() == "ignore-scripts":
                    return v.strip().lower() == "true"
    except OSError:
        return None
    return False


def npm_protection():
    """npm の感染対策の状態（読むだけ。npm の設定も supply-chain-guard の結果も変えない）。

    - used: npm を使っている形跡（npm コマンドか ~/.npm キャッシュ）
    - ignoreScripts: install のときにパッケージのスクリプトを動かさない設定か
    - guard: supply-chain-guard の最後の走査結果（入っていなければ None）
    """
    npm = shutil.which("npm")
    used = bool(npm) or os.path.isdir(os.path.join(HOME, ".npm"))
    ignore, version = None, ""
    if npm:
        m = re.search(r"^(\d+\.\d+\.\d+)", run([npm, "--version"]).strip())
        version = m.group(1) if m else ""
        out = run([npm, "config", "get", "ignore-scripts"]).strip().lower()
        if out in ("true", "false"):
            ignore = out == "true"
    if ignore is None:
        ignore = npm_rc_ignore_scripts(os.path.join(HOME, ".npmrc"))
    guard = None
    try:
        with open(GUARD_STATE, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = None
    if isinstance(state, dict):
        # 本人が「確認済み」にしたものは数えない（supply-chain-guard の finding_key と同じ作り方）
        acked = state.get("acknowledged") or {}
        seen, count = set(), {"high": 0, "medium": 0}
        for key in ("last_quick", "last_full"):
            for x in (state.get(key) or {}).get("findings", []):
                sev, k = x.get("sev"), (x.get("sev"), x.get("msg"))
                if k in seen or sev not in count or x.get("id") == "self":
                    continue
                seen.add(k)
                fk = hashlib.sha256(("%s|%s|%s" % (sev, x.get("id"), x.get("msg"))).encode("utf-8", "replace")).hexdigest()[:16]
                if fk not in acked:
                    count[sev] += 1
        at = [(state.get(k) or {}).get("at") for k in ("last_quick", "last_full")]
        at = [a for a in at if isinstance(a, (int, float))]
        last = max(at) if at else None
        quick = (state.get("last_quick") or {}).get("at")
        guard = {
            "lastScanAt": datetime.datetime.fromtimestamp(last).isoformat(timespec="minutes") if last else "",
            "high": count["high"],
            "medium": count["medium"],
            "stale": not isinstance(quick, (int, float)) or time.time() - quick > GUARD_STALE_DAYS * 86400,
        }
    # npm 12 からは、依存パッケージの install スクリプトが標準で動かない（allowScripts で許したものだけ）
    return {"used": used, "ignoreScripts": ignore, "guard": guard, "version": version,
            "scriptsOffByDefault": bool(version) and int(version.split(".")[0]) >= 12}


TOOL_DIR = os.path.dirname(os.path.realpath(__file__))
SKIP_DIRS = ("node_modules", ".git", "dist", "dist-cli", "vendor", "vendor-CyberRiskScape", "__pycache__",
             "venv", ".venv", "site-packages", "out", "build", "target", ".next", ".nuxt", ".cache", ".npm",
             ".Trash", "Pods", "DerivedData", "Caches", "Photos Library.photoslibrary")
SCAN_DEPTH = 8  # 走査範囲のフォルダから何階層下まで見るか（深い階層は依存物やキャッシュがほとんど）


def short(p):
    return "~" + p[len(HOME):] if p.startswith(HOME) else p


# AI に「確認なしで何でも実行してよい」を与えてしまう許可（npm-supply-chain-guard の permission-audit と同じ考え方）
ANY_COMMAND = re.compile(r"^Bash(\(\s*\*\s*(:\s*\*)?\s*\))?$")
INTERPRETER = re.compile(r"^Bash\(\s*(python[0-9.]*|node|bash|sh|zsh|osascript|ruby|perl|deno|bun|npx)"
                         r"(\s+-[A-Za-z]+)?\s*(:\s*\*|\s\*|\*)\s*\)$")
GUARD_RULES = [re.compile(p) for p in (r"python[0-9.]*\s+-c\s*'?\s*\*", r"node\s+-e\s*'?\s*\*",
                                       r"(bash|sh|zsh)\s+-l?c\s*'?\s*\*", r"\beval\b", r"curl[^)]*\|\s*(sh|bash)")]


# 許可ルールの中に残った認証情報（1.5.0）。「今後は聞かない」を選ぶと、そのとき動かしたコマンドが許可ルールとして
# そのまま設定ファイルに書かれるので、コマンドに直接書いた鍵やパスワードも一緒に残る。
RULE_KEYS = SECRET_PATTERNS + [("google", r"AIza[0-9A-Za-z_-]{35}"), ("slack", r"xox[abeprs]-[A-Za-z0-9-]{20,}"),
                               ("gitlab", r"glpat-[A-Za-z0-9_-]{20,}")]
_VALUE = r"""\\?["']?([^\s"'\\;|<>(),&]+)(\(?)"""
# 名前は、鍵の名前として終わるものだけ（MAX_TOKENS・GIT_AUTHOR_NAME・KEYBOARD などは対象にしない）
RULE_NAMED = re.compile(r"""(?<![A-Za-z0-9_-])((?:--)?(?:[A-Za-z][A-Za-z0-9]*[_-])*[A-Za-z]*?"""
                        r"""(PASSWORD|PASSWD|PASSPHRASE|TOKEN|SECRET|API[_-]?KEY|ACCESS[_-]?KEY|SECRET[_-]?KEY|PRIVATE[_-]?KEY|AUTH[_-]?KEY))"""
                        r"""\\?["']?(\s*[:=]\s*|\s+(?=[^\s:=-]))""" + _VALUE, re.I)
RULE_BEARER = re.compile(r"\bBearer\s+" + _VALUE, re.I)
RULE_BASIC = re.compile(r"\bAuthorization\\?[\"']?\s*:\s*\\?[\"']?Basic\s+" + _VALUE, re.I)
RULE_USERPASS = re.compile(r"""://[^\s/:@"']+:([^\s/@"'\\)]+)@|\s(?:-u|--user)[\s=]+["']?[^\s/:@"']+:([^\s"'\\)]+)""")
WEAK_VALUE = re.compile(r"^(password|passwd|postgres|root|admin|test|secret|changeme|redacted|null|none|true|false|undefined)[0-9!]{0,3}$", re.I)


def literal_secret(v, strict):
    """コマンドに直接書かれた秘密の値らしいか。変数・ワイルドカード・見本・ファイルの場所・プログラムの式は除く。
    strict（鍵やトークン）は、16文字以上で英字と数字が混ざるものだけ。パスワードは8文字以上で、ただの単語でないもの。"""
    v = re.sub(r"(:?\*)+$", "", v).rstrip(".,:")
    if len(v) < (16 if strict else 8) or re.search(r"[$`*{}\[\]]", v) or PLACEHOLDER.search(v) or WEAK_VALUE.match(v):
        return False
    if re.match(r"(/|~|\.{1,2}/|[a-z]+://)", v) or re.search(r"\.(pem|key|json|ya?ml|env|txt|toml|ini|js|ts|py|sh|p8|p12|crt)$", v, re.I):
        return False
    # process.env.TOKEN のような、値ではなくプログラムの式
    if re.match(r"(process\.env|os\.environ|import\.meta)\b", v) or re.match(r"^[A-Za-z_]+(\.[A-Za-z_]+)+$", v):
        return False
    if strict:
        return bool(re.search(r"\d", v) and re.search(r"[A-Za-z]", v))
    return bool(re.search(r"[^a-z_-]", v)) and not re.match(r"^[A-Z_]+$", v) and not v.isdigit()


def rule_secrets(rule):
    """許可ルール1つに書かれた認証情報の種類（値は返さない）。"""
    kinds = {name for name, pat in RULE_KEYS for m in re.finditer(pat, rule) if not PLACEHOLDER.search(m.group(0))}
    if not kinds:
        for m in RULE_NAMED.finditer(rule):
            if m.group(3).isspace() and not m.group(1).startswith("--"):
                continue   # 「--password 値」だけ。空白で区切った単語の並び（grep password ファイル名 など）は見ない
            pw = m.group(2).upper().startswith("PASS")
            if not m.group(5) and literal_secret(m.group(4), not pw):
                kinds.add("password" if pw else "token")
        if any(not m.group(2) and literal_secret(m.group(1), True) for m in RULE_BEARER.finditer(rule)) \
                or any(literal_secret(m.group(1), False) for m in RULE_BASIC.finditer(rule)):
            kinds.add("token")
        if any(literal_secret(m.group(1) or m.group(2), False) for m in RULE_USERPASS.finditer(rule)):
            kinds.add("password")
    return kinds


def claude_settings_files(roots):
    """Claude Code の設定ファイル。自分全体の分と、走査範囲の中にあるプロジェクトの分。
    走査範囲より上のフォルダ（ホームの手前まで）で Claude Code を開いている場合もあるので、その .claude も見る。"""
    files = [os.path.join(HOME, ".claude", n) for n in ("settings.json", "settings.local.json")]
    for root in roots:
        root = os.path.abspath(os.path.expanduser(root))
        up = os.path.dirname(root)
        while up.startswith(HOME + os.sep):
            files += [os.path.join(up, ".claude", n) for n in ("settings.json", "settings.local.json")]
            up = os.path.dirname(up)
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            if os.path.basename(dp) == ".claude":
                files += [os.path.join(dp, n) for n in ("settings.json", "settings.local.json") if n in fns]
                dns[:] = []
    return [f for f in dict.fromkeys(files) if os.path.isfile(f)]


def ai_permissions(roots):
    """Claude Code に与えている許可の広さ（読むだけ）。許可の文字列と設定ファイルの場所だけを記録する。
    認証情報が書かれた許可は、文字列を伏せて、場所と種類と件数だけを記録する。"""
    files = claude_settings_files(roots)
    bypass, broad, secrets = [], [], []
    read_deny, sandbox = False, False
    for fp in files:
        try:
            with open(fp, encoding="utf-8") as f:
                conf = json.load(f) or {}
            perm = conf.get("permissions") or {}
            sandbox = sandbox or (conf.get("sandbox") or {}).get("enabled") is True
            rules = {k: [x.strip() for x in perm.get(k) or [] if isinstance(x, str)] for k in ("allow", "ask", "deny")}
        except (OSError, ValueError, AttributeError, TypeError):
            continue
        read_deny = read_deny or any(re.match(r"Read(\(|$)", x) for x in rules["deny"])
        found = {x: rule_secrets(x) for v in rules.values() for x in v}
        found = {x: k for x, k in found.items() if k}
        if found:
            secrets.append(dict({"file": short(fp), "kinds": sorted(set().union(*found.values())), "count": len(found)}, **storage(fp)))
        if perm.get("defaultMode") == "bypassPermissions":
            bypass.append(short(fp))
        for r in rules["allow"]:
            kind = "any" if ANY_COMMAND.match(r) else "code" if (INTERPRETER.match(r) or any(g.search(r) for g in GUARD_RULES)) else None
            if kind:
                broad.append({"file": short(fp), "rule": r.split("(")[0] + "(…)" if r in found else r, "kind": kind})
    # MCP サーバーに、ホームフォルダ全体やディスク全体を渡していないか
    wide = []
    try:
        with open(os.path.join(HOME, ".claude.json"), encoding="utf-8") as f:
            cj = json.load(f)
    except (OSError, ValueError):
        cj = {}
    servers = list(((cj.get("mcpServers") or {}).items()))
    for v in (cj.get("projects") or {}).values():
        servers += list(((v or {}).get("mcpServers") or {}).items())
    for name, conf in servers:
        args = [os.path.expanduser(str(a)).rstrip("/") or "/" for a in ((conf or {}).get("args") or [])]
        if any(a in ("/", HOME, "/Users") for a in args) and name not in wide:
            wide.append(name)
    return {"files": len(files), "bypass": bypass, "broad": broad, "mcpWide": wide,
            "secrets": secrets, "readDeny": read_deny, "sandbox": sandbox}


def is_oclp():
    """OpenCore Legacy Patcher で動いている Mac か（サポート外の古い Mac に新しい macOS を入れる仕組み）。"""
    if any(os.path.exists(p) for p in ("/Library/Application Support/Dortania",
                                       "/Applications/OpenCore-Patcher.app")):
        return True
    return "OCLP-Version" in run(["nvram", "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:OCLP-Version"], timeout=5)


def is_laptop():
    return "Book" in run(["sysctl", "-n", "hw.model"], timeout=5)


def filevault():
    """FileVault（ディスクの暗号化）。sudo なしの fdesetup status で読む。"""
    out = run(["fdesetup", "status"])
    on = True if "FileVault is On" in out else False if "FileVault is Off" in out else None
    return {"on": on, "oclp": is_oclp(), "laptop": is_laptop()}


SU_PLIST = "/Library/Preferences/com.apple.SoftwareUpdate.plist"


def update_settings(path=SU_PLIST, oclp=None):
    """自動で確認・入れる設定と、たまっている macOS の更新（読むだけ。Apple には問い合わせない）。
    値がない項目は macOS の既定（オン）とみなす。

    pending と lastCheck は、macOS が裏で確認したときに書く RecommendedUpdates・LastSuccessfulDate から読む。
    Apple の文書に載っている値ではないので、無ければ「分からない」として扱う。"""
    if not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as f:
            d = plistlib.load(f)
    except Exception:  # noqa: BLE001
        d = {}

    def flag(key):
        v = d.get(key)
        return v if isinstance(v, bool) else None if v is None else bool(v)
    pending = []
    for u in d.get("RecommendedUpdates") or []:
        if isinstance(u, dict):
            name = str(u.get("Display Name") or u.get("Identifier") or "")
            ver = str(u.get("Display Version") or "")
            pending.append((name + " " + ver).strip()[:80])
    last = d.get("LastSuccessfulDate")
    return {"check": flag("AutomaticCheckEnabled") is not False,
            # 「セキュリティ対応とシステムファイルをインストール」= XProtect などの守りのデータ
            "securityData": flag("CriticalUpdateInstall") is not False and flag("ConfigDataInstall") is not False,
            # macOS 本体を自動で入れる設定（OCLP の Mac では、入ると起動できなくなることがある）
            "macosAuto": flag("AutomaticallyInstallMacOSUpdates"),
            "pending": [x for x in pending if x],
            "lastCheck": last.isoformat(timespec="minutes") if isinstance(last, datetime.datetime) else "",
            "oclp": is_oclp() if oclp is None else oclp}


def mac_guard():
    """Mac に最初から入っている守り: SIP・Gatekeeper・自動ログイン。どれも sudo なしで読む。"""
    out = run(["csrutil", "status"], timeout=5)
    sip = "custom" if "Custom Configuration" in out else "on" if "enabled" in out else "off" if "disabled" in out else None
    gk = run(["spctl", "--status"], timeout=5)
    gatekeeper = True if "assessments enabled" in gk else False if "assessments disabled" in gk else None
    # ユーザー名は記録せず、設定されているかだけを見る
    auto = run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"], timeout=5)
    auto_login = bool(auto.strip()) and not auto.startswith("ERROR") and "does not exist" not in auto
    return {"sip": sip, "gatekeeper": gatekeeper, "autoLogin": auto_login, "oclp": is_oclp()}


def ssh_key_encrypted(fp):
    """秘密鍵にパスフレーズが付いているか。鍵の中身は使わず、暗号方式の名前だけを読む。"""
    try:
        with open(fp, errors="ignore") as f:
            text = f.read(65536)
    except OSError:
        return None
    if "-----BEGIN" not in text or "PRIVATE " + "KEY-----" not in text:
        return None
    if "-----BEGIN OPENSSH " + "PRIVATE KEY-----" in text:
        body = "".join(l.strip() for l in text.splitlines() if l and not l.startswith("-----"))
        try:
            raw = base64.b64decode(body[:200] + "=" * (-len(body[:200]) % 4))
        except (ValueError, TypeError):
            return None
        magic = b"openssh-key-v1\0"
        if not raw.startswith(magic):
            return None
        n = int.from_bytes(raw[len(magic):len(magic) + 4], "big")
        cipher = raw[len(magic) + 4:len(magic) + 4 + n]
        return cipher != b"none"
    return "ENCRYPTED" in text or "BEGIN ENCRYPTED " + "PRIVATE KEY" in text


def ssh_keys():
    """~/.ssh の秘密鍵と、パスフレーズの有無。値は記録しない。"""
    keys = []
    d = os.path.join(HOME, ".ssh")
    for fp in sorted(glob.glob(os.path.join(d, "*"))):
        if fp.endswith((".pub", "known_hosts", "known_hosts.old", "config", "authorized_keys")) or not os.path.isfile(fp):
            continue
        enc = ssh_key_encrypted(fp)
        if enc is not None:
            keys.append({"file": short(fp), "encrypted": enc})
    return keys


# サポート詐欺などで入れさせられることが多い遠隔操作アプリ
REMOTE_APPS = ("TeamViewer", "AnyDesk", "Splashtop", "LogMeIn", "RemotePC", "RustDesk", "ScreenConnect",
               "ConnectWise", "Zoho Assist", "GoTo", "Supremo", "Chrome Remote Desktop", "Remote Utilities", "Ammyy")


def remote_apps():
    found = []
    for d in ("/Applications", os.path.join(HOME, "Applications")):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            if n.endswith(".app") and any(n.lower().startswith(r.lower()) for r in REMOTE_APPS):
                found.append(n[:-4])
    return sorted(set(found))


def time_machine():
    """Time Machine の設定と、最後に成功したバックアップの日時。読めなければ None。"""
    dest = run(["tmutil", "destinationinfo"])
    if dest.startswith("ERROR") or not dest.strip():
        return None
    configured = "No destinations configured" not in dest
    last = None
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})", run(["tmutil", "latestbackup"]))
    if m:
        last = "%s-%s-%sT%s:%s" % m.groups()[:5]
    return {"configured": configured, "lastBackupAt": last}


KNOWN_FILE = "known.txt"


def known_names():
    """本人が「自分で作った・確かめた」と書いた名前（~/.bb-preflight/known.txt、1行に1つ。# から後は無視）。
    自動起動のラベル・AI の自動実行・外から届くアプリの名前に使う。怪しい印（偽の Apple 名など）は消さない。"""
    data = os.environ.get("BB_PREFLIGHT_HOME") or os.path.join(HOME, ".bb-preflight")
    try:
        with open(os.path.join(os.path.expanduser(data), KNOWN_FILE), encoding="utf-8", errors="replace") as f:
            lines = f.read(64 * 1024).splitlines()
    except OSError:
        return []
    names = [x.split("#", 1)[0].strip()[:200] for x in lines]
    return list(dict.fromkeys(x for x in names if x))[:200]


def own_dirs():
    """鍵を探さない場所: このツールのフォルダと、点検結果を置くフォルダ。"""
    data = os.environ.get("BB_PREFLIGHT_HOME") or os.path.join(HOME, ".bb-preflight")
    return {TOOL_DIR, os.path.realpath(os.path.expanduser(data))}


def secret_scan(roots):
    """平文の鍵らしき文字列を探す。値は出さず、ファイル名と種類だけ返す。"""
    hits = []
    rx = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]
    exts = (".md", ".txt", ".json", ".yaml", ".yml", ".html", ".js", ".py", ".sh", ".toml")
    skip = own_dirs()
    for root in roots:
        root = os.path.expanduser(root)
        if os.path.realpath(root) in skip:
            continue
        for dp, dns, fns in os.walk(root):
            if dp[len(root):].count(os.sep) >= SCAN_DEPTH:
                dns[:] = []
            # このツール自身のフォルダと点検結果の置き場所は見ない（テスト用の偽の鍵や、過去の結果を鍵と見間違えないように）
            dns[:] = [d for d in dns if d not in SKIP_DIRS and os.path.realpath(os.path.join(dp, d)) not in skip]
            for fn in fns:
                if not (fn.endswith(exts) or fn.startswith(".env") or fn in (".npmrc", ".netrc", ".pypirc")
                        or fn.endswith((".token", ".plist", ".env", ".cfg", ".ini", ".conf"))):
                    continue
                fp = os.path.join(dp, fn)
                try:
                    if os.path.getsize(fp) > 2_000_000:
                        continue
                    with open(fp, errors="ignore") as f:
                        s = f.read()
                except Exception:  # noqa: BLE001
                    continue
                kinds = sorted({n for n, r in rx for v in r.findall(s) if not PLACEHOLDER.search(v if isinstance(v, str) else "")})
                if kinds:
                    # ユーザー名を含むフルパスは残さない（「AI に頼む」の依頼文を Web に貼っても漏れないように）
                    hits.append(dict({"file": short(fp), "kinds": kinds}, **storage(fp)))
    return hits


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        inv = json.load(f)
    roots = inv.get("secretScanRoots", [])
    steps = [
        ("listeners", "待ち受けているアプリ", listeners),
        ("firewall", "ファイアウォール", firewall),
        ("lanProbe", "LAN 側の入口", lambda: probe_lan(inv.get("remoteAdminPorts", []))),
        ("urls", "公開しているサイト", lambda: probe_urls(inv.get("endpoints", []))),
        ("agents", "AI の自動実行", agents),
        ("secrets", "ファイルに書かれた鍵（いちばん時間がかかります）", lambda: secret_scan(roots)),
        ("npm", "npm の感染対策", npm_protection),
        ("aiPermissions", "AI に与えた権限", lambda: ai_permissions(roots)),
        ("fileVault", "ディスクの暗号化", filevault),
        ("sshKeys", "SSH の鍵", ssh_keys),
        ("remoteApps", "遠隔操作アプリ", remote_apps),
        ("timeMachine", "バックアップ", time_machine),
        ("macGuard", "Mac の守り", mac_guard),
        ("updates", "更新の設定", update_settings),
        ("autostart", "自動で起動するもの", lambda: collect_extra.autostart(facts["agents"]["claude_launchd_jobs"])),
        ("disguise", "名前を偽ったアプリと既知の痕跡", collect_extra.disguise),
        ("shell", "シェルと git の常駐", collect_extra.shell_persistence),
        ("openToRun", "開くだけで動く仕掛け", lambda: collect_extra.open_to_run(roots, SKIP_DIRS, SCAN_DEPTH)),
        ("aiKeys", "AI ツールの鍵と版", collect_extra.ai_keys),
        ("extensions", "ブラウザの拡張機能", collect_extra.browser_extensions),
        ("strix", "AI のペンテスト（Strix）の結果", lambda: collect_extra.strix_status(roots, SKIP_DIRS, SCAN_DEPTH)),
    ]
    facts = {"measuredAt": datetime.datetime.now().isoformat(timespec="seconds"),
             "iocUpdated": collect_extra.load_ioc().get("updated", ""),
             "known": known_names()}
    started = time.time()
    for i, (key, label, fn) in enumerate(steps, 1):
        # 進み具合は stderr に出す（stdout の最後の1行は run.sh の結果表示に使う）
        print("  %d/%d %sを調べています…" % (i, len(steps), label), file=sys.stderr, flush=True)
        facts[key] = fn()
    print("  調べ終わりました（%d 秒）" % (time.time() - started), file=sys.stderr, flush=True)
    os.makedirs(os.path.dirname(sys.argv[2]), exist_ok=True)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(facts, f, ensure_ascii=False, indent=1)
    print("listeners=%d urls=%d secrets=%d firewall=%s" % (
        len(facts["listeners"]), len(facts["urls"]), len(facts["secrets"]), facts["firewall"]["enabled"]))


if __name__ == "__main__":
    main()
