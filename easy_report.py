#!/usr/bin/env python3
"""out/<日時>/facts.json を、Mac に詳しくない人でも読める1枚の HTML（report.html）にする。

判定は決まったルールだけで行い、AI や外部には何も送らない。
見た目は report_page.html（外部の読み込みなし）で、ここではその中にデータを埋め込むだけ。
専門的な一覧（report.md）は「詳しい情報」として末尾に折りたたんで入れる。
画面に出す文はすべて {"ja": ..., "en": ...} の形で持ち、ページ側で言語を切り替える。
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RED, YELLOW, GREEN = "red", "yellow", "green"


def t(ja, en):
    """日本語と英語の対になった文。"""
    return {"ja": ja, "en": en}


def same(s):
    """ファイル名やアプリ名など、どちらの言語でも同じ文字列。"""
    return t(s, s)


def paren(a, b):
    """「a（b）」。英語は半角かっこにする。"""
    return t("%s（%s）" % (a, b), "%s (%s)" % (a, b))


def join(items):
    """t() の並びを、日本語は「、」、英語は「, 」でつなぐ。"""
    return t("、".join(x["ja"] for x in items), ", ".join(x["en"] for x in items))


def cat_text(*parts):
    """t() と ふつうの文字列を、言語ごとにつなげる。"""
    ja, en = [], []
    for p in parts:
        if isinstance(p, dict):
            ja.append(p["ja"])
            en.append(p["en"])
        else:
            ja.append(p)
            en.append(p)
    return t("".join(ja), "".join(en))


# 点検する6つの項目（画面のチェックリストの並び）
CHECKS = [
    ("fw", t("ファイアウォール", "Firewall")),
    ("ports", t("遠隔操作・共有の入口", "Remote access and sharing")),
    ("apps", t("外から届くアプリ", "Apps reachable from outside")),
    ("sites", t("公開しているサイト", "Your public websites")),
    ("keys", t("API キーなどの鍵", "API keys and other secrets")),
    ("ai", t("AI の自動実行", "AI running on its own")),
    ("npm", t("npm の感染対策", "npm infection protection")),
    ("aiperm", t("AI に与えた権限", "Permissions given to AI")),
    ("guard", t("Mac の守り", "Built-in protection")),
    ("update", t("更新の設定", "Update settings")),
    ("disk", t("ディスクの暗号化", "Disk encryption")),
    ("ssh", t("SSH の鍵", "SSH keys")),
    ("remote", t("遠隔操作アプリ", "Remote-control apps")),
    ("backup", t("バックアップ", "Backup")),
    ("autostart", t("自動で起動するもの", "Things that start on their own")),
    ("disguise", t("名前を偽ったアプリ", "Apps posing as Apple or Google")),
    ("shell", t("シェルと git への居座り", "Shell and git hooks")),
    ("repo", t("開くだけで動く仕掛け", "Code that runs when a folder opens")),
    ("aikeys", t("AI ツールの鍵と版", "AI tool keys and versions")),
    ("ext", t("ブラウザの拡張機能", "Browser extensions")),
    ("strix", t("AI のペンテスト（Strix）", "AI pentesting (Strix)")),
]
# 実測できなかった（その Mac で読めなかった・対象がない）ときは、チェックリストに出さない項目
OPTIONAL = {"npm", "aiperm", "guard", "update", "disk", "ssh", "backup", "autostart", "disguise", "shell", "repo", "aikeys", "ext", "strix"}
# 1.2.0 で足した項目。どれも「このMacの中」に置くもの
THREAT_CATS = ("autostart", "disguise", "shell", "repo", "aikeys", "ext")

_SHARING_JA = "システム設定 → 一般 → 共有 → "
_SHARING_EN = "System Settings → General → Sharing → "

# 遠隔操作・共有系のポート。名前・何が困るか・直し方
PORTS = {
    22: (t("リモートログイン（SSH）", "Remote Login (SSH)"),
         t("同じネットワークにいる人が、パスワードを当てればこのMacを遠隔で操作できます。",
           "Someone on the same network could control this Mac from afar if they guess your password."),
         t(_SHARING_JA + "「リモートログイン」をオフ", _SHARING_EN + "turn off Remote Login")),
    3283: (t("リモートマネージメント", "Remote Management"),
           t("同じネットワークの人が、このMacを遠隔で管理できる入口です。",
             "It lets people on the same network manage this Mac from afar."),
           t(_SHARING_JA + "「リモートマネージメント」をオフ", _SHARING_EN + "turn off Remote Management")),
    5900: (t("画面共有", "Screen Sharing"),
           t("同じネットワークの人が、このMacの画面を見たり操作したりできる入口です。",
             "It lets people on the same network see and control this Mac's screen."),
           t(_SHARING_JA + "「画面共有」をオフ", _SHARING_EN + "turn off Screen Sharing")),
    445: (t("ファイル共有", "File Sharing"),
          t("同じネットワークの人が、このMacのファイルを読みに来られる入口です。",
            "It lets people on the same network read files on this Mac."),
          t(_SHARING_JA + "「ファイル共有」をオフ", _SHARING_EN + "turn off File Sharing")),
    548: (t("ファイル共有（古い方式）", "File Sharing (old method)"),
          t("同じネットワークの人が、このMacのファイルを読みに来られる入口です。",
            "It lets people on the same network read files on this Mac."),
          t(_SHARING_JA + "「ファイル共有」をオフ", _SHARING_EN + "turn off File Sharing")),
    88: (t("共有機能の認証（Kerberos）", "Sign-in for sharing (Kerberos)"),
         t("ファイル共有や画面共有に付いてくる入口です。",
           "It comes with File Sharing and Screen Sharing."),
         t(_SHARING_JA + "「ファイル共有」「画面共有」をオフにすると閉じます",
           _SHARING_EN + "turn off File Sharing and Screen Sharing to close it")),
    631: (t("プリンタ共有", "Printer Sharing"),
          t("同じネットワークの人が、このMacにつないだプリンタを使える入口です。",
            "It lets people on the same network use the printer connected to this Mac."),
          t(_SHARING_JA + "「プリンタ共有」をオフ", _SHARING_EN + "turn off Printer Sharing")),
}

# 外から届く状態で待ち受けていても普通な、Apple 純正の部品
NORMAL_APPS = {
    "rapportd": t("AirDrop・Handoff など Apple 製品どうしの連携",
                  "lets your Apple devices work together, like AirDrop and Handoff"),
    "ControlCe": t("AirPlay の受信", "receives AirPlay"),
    "ControlCenter": t("AirPlay の受信", "receives AirPlay"),
    "sharingd": t("AirDrop などの共有機能", "sharing features like AirDrop"),
    "mDNSResponder": t("ネットワーク上の機器を見つける仕組み", "finds other devices on the network"),
    "identityservicesd": t("iMessage・FaceTime の連携", "connects iMessage and FaceTime"),
    "remoted": t("Apple 製品どうしの連携", "lets your Apple devices work together"),
}

SECRET_KINDS = {
    "anthropic": t("Anthropic（Claude）の API キー", "Anthropic (Claude) API key"),
    "github": t("GitHub のトークン", "GitHub token"),
    "stripe_live": t("Stripe の本番キー", "Stripe live key"),
    "aws": t("AWS のアクセスキー", "AWS access key"),
    "groq": t("Groq の API キー", "Groq API key"),
    "npm": t("npm の公開用トークン", "npm publish token"),
    "openai": t("OpenAI の API キー", "OpenAI API key"),
    "openrouter": t("OpenRouter の API キー", "OpenRouter API key"),
    "private_key": t("秘密鍵", "private key"),
    "google": t("Google の API キー", "Google API key"),
    "slack": t("Slack のトークン", "Slack token"),
    "gitlab": t("GitLab のトークン", "GitLab token"),
    "token": t("トークンや API キーらしい値", "what looks like a token or API key"),
    "password": t("パスワードらしい値", "what looks like a password"),
}

# 「システム設定 → 一般 → 共有」の中で、オフにするスイッチの名前
SWITCHES = {
    22: [t("リモートログイン", "Remote Login")],
    3283: [t("リモートマネージメント", "Remote Management")],
    5900: [t("画面共有", "Screen Sharing")],
    445: [t("ファイル共有", "File Sharing")],
    548: [t("ファイル共有", "File Sharing")],
    88: [t("ファイル共有", "File Sharing"), t("画面共有", "Screen Sharing")],
    631: [t("プリンタ共有", "Printer Sharing")],
}

UNKNOWN_APP = "（名前不明）"


def app_name(app):
    """アプリ名をそのまま両言語で。名前が分からないものだけ訳す。"""
    if app == UNKNOWN_APP:
        return t(UNKNOWN_APP, "(unknown name)")
    if app.startswith("（root"):
        return t(app, "(name hidden, owned by the system)")
    return same(app)


def key_kinds(hits):
    kinds = {k for h in hits for k in h.get("kinds", [])}
    return sorted((SECRET_KINDS.get(k) or same(k) for k in kinds), key=lambda x: x["ja"])


def why_loose(hits):
    if any(h.get("gitTracked") is True for h in hits):
        return t("Git に記録されています。GitHub などに上げていなくても、履歴に残ります",
                 "It is recorded in Git, so it stays in the history even if you never pushed it to GitHub")
    if any(h.get("gitIgnored") is False for h in hits):
        return t("Git で管理しているフォルダにあり、GitHub などに上がるおそれがあります",
                 "It is in a folder tracked by Git, so it could end up on GitHub or similar sites")
    if any(h.get("private") is False for h in hits):
        return t("このMacのほかのユーザーやアプリからも読める設定です",
                 "Other users and apps on this Mac can read it")
    return t("パスワード管理アプリなどではなく、ふつうのファイルに置かれています",
             "It is kept in a plain file, not in a password manager")


# 直し方の難しさ。self は設定画面をたどるだけで本人ができるもの、help は開発やサーバーの知識がいるもの
SELF, HELP = "self", "help"

OPEN_SETTINGS = t("画面左上の Apple メニュー から「システム設定」を開きます",
                  "Open the Apple menu  at the top left and choose System Settings")
RECHECK = t("直したら、BB Preflight をもう一度開いて点検します。直っていれば「前回の点検から変わったこと」に出ます",
            "When you're done, open BB Preflight again to re-check. If it worked, it shows up under the changes since the last check")


STILL_LISTED = t("この方法では待ち受けそのものは残るので、次の点検でも「確認しておく」に出ます。ブロックしてあれば、それで大丈夫です",
                 "This leaves the app itself listening, so it will still appear under \"Check\" next time. Once it's blocked, that's fine")


# 自分で作ったものを、次から外すための書き方（名前は ~/.bb-preflight/known.txt に1行ずつ）
KNOWN_HINT = t("自分で作ったものなら、~/.bb-preflight/known.txt に上の名前を1行ずつ書くと、次の点検から「確認済み」として外れます",
               "If you made it yourself, write the names above in ~/.bb-preflight/known.txt, one per line, and the next check lists them as confirmed")


def known_split(facts, names):
    """known.txt に書かれた名前と、それ以外に分ける。"""
    known = set(facts.get("known") or []) - {UNKNOWN_APP}
    return [n for n in names if n not in known], [n for n in names if n in known]


def known_good(good, cat, names):
    if names:
        good(cat, cat_text(t("自分で確かめたもの（known.txt）として外しました: ", "Left out because you marked them as yours (known.txt): "),
                           join([same(n) for n in names])))


def finding(cat, level, title, what, why, how, effort=HELP, steps=None, time=None, undo=None, keep=None, ask_ai=None):
    """1件の指摘。how は直し方の要約、steps は番号付きの手順、time は目安の時間、undo は元に戻す方法、
    keep は「このままでよい場合」、ask_ai は Claude Code などに貼る依頼文（鍵の値やファイルの中身は入れない）。"""
    f = {"cat": cat, "level": level, "title": title, "what": what, "why": why, "how": how, "effort": effort}
    for k, v in (("steps", steps), ("time", time), ("undo", undo), ("keep", keep), ("askAi", ask_ai)):
        if v:
            f[k] = v
    return f


def wide_listeners(facts):
    """LAN の他の機器から届きうる待ち受けを、アプリごとにまとめる。"""
    apps = {}
    for l in facts.get("listeners", []):
        if l.get("scope") in ("all", "lan"):
            apps.setdefault(l.get("process") or UNKNOWN_APP, set()).add(l.get("port"))
    return apps


def open_admin_ports(facts):
    return sorted({x["port"] for x in facts.get("lanProbe", []) if x.get("open")})


def port_info(p):
    return PORTS.get(p, (t("番号 %s の入口" % p, "Port %s" % p),
                         t("同じネットワークの人がつながれる入口です。",
                           "People on the same network can connect to it."),
                         t("システム設定 → 一般 → 共有 で、使っていない共有をオフ",
                           "System Settings → General → Sharing → turn off any sharing you don't use")))


def sharing_switch(p):
    names = SWITCHES.get(p)
    if not names:
        return t("使っていない共有のスイッチを、すべてオフにします", "Turn off every sharing switch you don't use")
    return t("「%s」のスイッチをオフにします" % "」と「".join(n["ja"] for n in names),
             "Turn off %s" % " and ".join(n["en"] for n in names))


def analyze(facts):
    """facts から、やること（赤・黄）と、確認できて問題なかったこと（緑）を作る。

    戻り値: (todo, ok)。ok は {"cat", "text"} の並び（text は {"ja", "en"}）。
    """
    todo, ok = [], []

    def good(cat, text):
        ok.append({"cat": cat, "text": text})

    if facts.get("firewall", {}).get("enabled"):
        good("fw", t("ファイアウォール（外から勝手につながれるのを防ぐ壁）は有効です。",
                     "The firewall (a wall that stops others from connecting without asking) is on."))
    else:
        todo.append(finding(
            "fw", RED, t("ファイアウォールが切れています", "The firewall is off"),
            t("外から勝手につながれるのを防ぐ、Mac に最初から入っている壁がオフになっています。",
              "Your Mac has a built-in wall that stops others from connecting without asking. It is turned off."),
            t("同じ Wi-Fi にいる人（カフェ・ホテル・コワーキングなど）から、このMacの入口に直接つながれます。",
              "People on the same Wi-Fi (at a cafe, hotel or shared office) can connect straight to this Mac."),
            t("システム設定 → ネットワーク → ファイアウォール → オン",
              "System Settings → Network → Firewall → turn it on"),
            SELF, [OPEN_SETTINGS,
                   t("左の一覧で「ネットワーク」を選びます", "Choose Network in the list on the left"),
                   t("「ファイアウォール」を押して、スイッチをオンにします", "Click Firewall and turn the switch on"),
                   RECHECK],
            time=t("約1分", "About 1 min"),
            undo=t("同じスイッチをオフにすれば元に戻ります", "Turn the same switch off to undo it")))

    ports = open_admin_ports(facts)
    for p in ports:
        name, why, how = port_info(p)
        todo.append(finding(
            "ports", RED,
            t("%sが、同じネットワークから使える状態です" % name["ja"],
              "%s can be used from your network" % name["en"]),
            t("このMacの「%s」が、Wi-Fi や LAN の側からつながる状態で開いています。" % name["ja"],
              "%s on this Mac is open, so others on your Wi-Fi or local network can connect to it." % name["en"]),
            t(why["ja"] + "使っていないなら閉じておくのが安全です。",
              why["en"] + " If you don't use it, it is safer to turn it off."),
            how, SELF, [OPEN_SETTINGS,
                        t("左の一覧で「一般」を選び、右の「共有」を押します",
                          "Choose General in the list on the left, then click Sharing"),
                        sharing_switch(p),
                        RECHECK],
            time=t("約1分", "About 1 min"),
            undo=t("同じスイッチをオンにすれば元に戻ります", "Turn the same switch back on to undo it"),
            keep=t("ほかの Mac から、この機能を自分で使っているなら、そのままで構いません",
                   "If you use this feature yourself from another Mac, you can leave it on")))
    if facts.get("lanProbe") and not ports:
        good("ports", t("リモートログイン・画面共有・ファイル共有などの遠隔操作の入口は、すべて閉じています。",
                        "Remote Login, Screen Sharing, File Sharing and other ways in from afar are all closed."))

    unknown, normal, nameless = [], [], 0
    for app, ps in sorted(wide_listeners(facts).items()):
        if ps <= set(PORTS):
            continue  # 遠隔操作の入口として上で扱う
        if app.startswith("（root"):
            nameless += len(ps)  # 権限なしでは名前が見えない。多くは macOS 自身
        elif app in NORMAL_APPS:
            normal.append(t("%s（%s）" % (app, NORMAL_APPS[app]["ja"]),
                            "%s (%s)" % (app, NORMAL_APPS[app]["en"])))
        else:
            unknown.append(app)
    unknown, mine = known_split(facts, unknown)
    known_good(good, "apps", mine)
    unknown = [app_name(a) for a in unknown]
    if unknown:
        extra = t("", "")
        if nameless:
            extra = t("ほかに、名前が見えない待ち受けが %d 件あります（多くは macOS 自身の部品です）。" % nameless,
                      " There %s also %d more whose name%s can't be seen (most are parts of macOS itself)." % (
                          "is" if nameless == 1 else "are", nameless, "" if nameless == 1 else "s"))
        todo.append(finding(
            "apps", YELLOW,
            t("外からつながれる状態のアプリが %d 個あります" % len(unknown),
              "%d app%s can be reached from outside" % (len(unknown), "" if len(unknown) == 1 else "s")),
            cat_text(t("次のアプリが、同じネットワークの他の機器からつながる状態で待ち受けています: ",
                       "These apps are waiting for connections from other devices on your network: "),
                     join(unknown)),
            t("多くはスマホ連携などの便利機能で、すぐ危ないわけではありません。"
              "ただ、心当たりのないアプリや、ログインなしで動く自作のサーバーがあると、他人に使われるおそれがあります。",
              "Most are handy features, like linking to your phone, and are not an urgent danger. "
              "But an app you don't recognize, or a server you built that needs no login, could be used by someone else."),
            cat_text(t("心当たりのないものは、そのアプリの設定で「ネットワーク」「リモート」「スマホ連携」などをオフにします。"
                       "自作のサーバーなら、待ち受け先を 127.0.0.1（このMacの中だけ）に変えます。",
                       "For any you don't recognize, open that app's settings and turn off options like "
                       "\"network\", \"remote\" or \"phone link\". "
                       "If it is a server you built, make it listen on 127.0.0.1 (this Mac only)."),
                     extra),
            SELF, [t("上のアプリ名を見て、使っていないアプリがないか確かめます",
                     "Look at the app names above and find any you don't use"),
                   t("使っていないアプリは終了して、「アプリケーション」フォルダからゴミ箱に入れます",
                     "Quit apps you don't use and drag them from the Applications folder to the Trash"),
                   t("使うけれど、ほかの機器からつながる必要はないアプリは、システム設定 → ネットワーク → ファイアウォール →「オプション…」を開きます",
                     "For apps you use but that don't need connections from other devices, open "
                     "System Settings → Network → Firewall → Options…"),
                   t("「＋」でそのアプリを追加し、「外部からの接続をブロック」にします",
                     "Click + to add the app, then set it to \"Block incoming connections\""),
                   STILL_LISTED],
            time=t("約5分", "About 5 min"),
            undo=t("同じ画面でアプリを選び「外部からの接続を許可」に戻します。ゴミ箱に入れたアプリは、ゴミ箱から戻せます",
                   "In the same window, set the app back to \"Allow incoming connections\". Apps in the Trash can be put back"),
            keep=cat_text(t("スマホ連携など、ほかの機器から使う機能が必要なアプリは、そのままで大丈夫です。",
                            "Apps whose features you use from other devices, like linking to your phone, are fine as they are. "), KNOWN_HINT),
            ask_ai=t("このMacで、次のアプリが同じネットワークの他の機器から接続を受け付けています: %s。"
                     "それぞれ何のために待ち受けているか調べてください。自分で作ったサーバーなら、待ち受け先を 127.0.0.1 に変えて動作確認してください。"
                     "市販のアプリなら設定は変えずに、私が何をすればよいかだけ教えてください。" % join(unknown)["ja"],
                     "On this Mac, these apps accept connections from other devices on the network: %s. "
                     "Find out what each one is listening for. If one is a server I built, change it to listen on 127.0.0.1 "
                     "and check that it still works. If it is a regular app, don't change anything; just tell me what I should do." % join(unknown)["en"])))
    elif "listeners" in facts:
        good("apps", t("外からつながれる状態の、心当たりのないアプリはありませんでした。",
                       "No unfamiliar apps can be reached from outside."))
    inner = [l for l in facts.get("listeners", []) if l.get("scope") in ("loopback", "tailscale")]
    if inner:
        good("apps", t("%d 件の待ち受けは、このMacの中か Tailscale（自分の機器どうしだけをつなぐ VPN）の中だけに閉じています。" % len(inner),
                       "%d listening service%s stay%s inside this Mac or inside Tailscale "
                       "(a VPN that links only your own devices)." % (
                           len(inner), "" if len(inner) == 1 else "s", "s" if len(inner) == 1 else "")))
    if normal:
        good("apps", cat_text(t("Apple の標準機能の待ち受けは普通の動きです: ",
                                "These built-in Apple features are working normally: "), join(normal)))

    site_issue = False
    for u in facts.get("urls", []):
        uid, url, v = u.get("id", ""), u.get("url", ""), u.get("verdict")
        hv = u.get("httpVerdict")
        for kind, path in (("env", "/.env"), ("git", "/.git/config")):
            if (u.get("exposure") or {}).get(kind):
                site_issue = True
                root = re.match(r"https?://[^/]+", url)
                full = (root.group(0) if root else url) + path
                todo.append(finding(
                    "sites", RED, t("%s が、誰にでも読めます" % path, "%s can be read by anyone" % path),
                    t("%s にアクセスすると、設定や鍵が書かれたファイルの中身が返ってきました（中身はこの報告には記録していません）。" % full,
                      "Visiting %s returned the contents of a settings or key file (the contents are not recorded in this report)." % full),
                    t("ファイルに鍵やパスワードが入っていれば、誰でも盗めます。見つけられるのは時間の問題です。",
                      "If the file holds keys or passwords, anyone can take them. It is only a matter of time before someone finds it."),
                    t("そのファイルをサーバーの公開場所から外し、中に書かれていた鍵はすべて発行し直します。",
                      "Remove the file from the server's public folder, and reissue every key that was written in it."),
                    time=t("30分〜", "30 min or more"),
                    ask_ai=t("%s が外から読めてしまいます。どこで動いているサイトか調べ、このファイルを公開場所から外す手順と、"
                             "漏れた可能性のある鍵を発行し直す手順を教えてください。鍵の値は画面に出さず、ファイルにも書かないでください。" % full,
                             "%s can be read from outside. Find out where the site is hosted and tell me how to take this file out of the "
                             "public folder, and how to reissue any keys that may have leaked. Never show key values or write them to files." % full)))
        if "admin" not in uid and not uid.startswith("old-") and hv == "open":
            site_issue = True
            hurl = "http://" + url[len("https://"):] if url.startswith("https://") else url
            todo.append(finding(
                "sites", YELLOW, t("暗号化されない入口が開いています", "An unencrypted entrance is open"),
                t("%s に http（暗号化なし）でつなぐと、https へ転送されず、そのまま応答が返りました。" % hurl,
                  "Connecting to %s over http (no encryption) was not redirected to https, and it answered as is." % hurl),
                t("http でつないだ人は、通信の中身を途中で読まれたり書き換えられたりするおそれがあります。",
                  "Someone who connects over http could have their traffic read or changed along the way."),
                t("サーバーやホスティングの設定で、http でのアクセスを https へ転送します。",
                  "In your server or hosting settings, redirect http requests to https."),
                time=t("15分〜", "15 min or more"),
                ask_ai=t("%s に http でつなぐと、https へ転送されずに応答します。どこで動いているサイトか調べ、"
                         "http を https へ転送する設定の手順を、私の環境に合わせて教えてください。" % hurl,
                         "Connecting to %s over http answers without redirecting to https. Find out where the site is hosted and tell me "
                         "the steps, for my setup, to redirect http to https." % hurl)))
        if "admin" in uid and (v == "open" or hv == "open"):
            if v != "open":
                url = "http://" + url[len("https://"):] if url.startswith("https://") else url
            site_issue = True
            todo.append(finding(
                "sites", RED, t("管理画面が、ログインなしで開きます", "Your admin page opens without a login"),
                t("%s が、ログインしていない状態でも開きました。" % url,
                  "%s opened even without logging in." % url),
                t("誰でも管理画面に入れると、サイトの書き換えやお客さまの情報の持ち出しができてしまいます。",
                  "If anyone can get into the admin page, they can change your site or take your customers' information."),
                t("管理画面にパスワードと二段階認証をかけるか、Cloudflare Access などで自分だけが入れるようにします。",
                  "Protect the admin page with a password and two-step sign-in, "
                  "or use a service like Cloudflare Access so only you can get in."),
                time=t("30分〜", "30 min or more"),
                ask_ai=t("%s の管理画面が、ログインなしで開きます。どこで動いているサイトか調べ、"
                         "パスワードと二段階認証をかけるか、Cloudflare Access などで私だけが入れるようにする手順を、私の環境に合わせて教えてください。" % url,
                         "The admin page at %s opens without a login. Find out where the site is hosted, and tell me the steps, "
                         "for my setup, to protect it with a password and two-step sign-in or to let only me in with "
                         "something like Cloudflare Access." % url)))
        elif uid.startswith("old-") and v != "unreachable":
            site_issue = True
            todo.append(finding(
                "sites", YELLOW, t("やめたはずのサイトが、まだ応答しています", "A site you stopped using still responds"),
                t("%s は使っていないはずですが、アクセスすると応答がありました。" % url,
                  "%s should no longer be in use, but it still answers when visited." % url),
                t("放っておいた古いサイトは更新されず、乗っ取りや偽サイトの入口になりやすいです。",
                  "Old sites that are left alone don't get updates. They are easy to take over or turn into fake sites."),
                t("サーバーやドメインの管理画面で、そのサイトを止めるか削除します。",
                  "Stop or delete the site in your server or domain control panel."),
                time=t("15分〜", "15 min or more"),
                ask_ai=t("もう使っていないはずの %s が、まだ応答します。どのサーバーやサービスで動いているか調べ、"
                         "止める手順を教えてください。止める前に、残しておくべきデータがないかも確かめてください。" % url,
                         "%s should no longer be in use, but it still responds. Find out which server or service runs it and "
                         "tell me how to stop it. Before stopping it, check whether any data should be kept." % url)))
        elif "admin" in uid and v == "auth_required":
            good("sites", t("%s は、ログインしないと開けません。" % url,
                            "%s can't be opened without logging in." % url))
        elif uid.startswith("old-"):
            good("sites", t("やめたサイト %s は、もう応答しません。" % url,
                            "The old site %s no longer responds." % url))
        elif v == "open":
            good("sites", t("%s は誰でも見られます（公開用のサイトなら正常です）。" % url,
                            "Anyone can see %s (this is fine for a public site)." % url))
    if facts.get("urls") and not site_issue and not any(o["cat"] == "sites" for o in ok):
        good("sites", t("登録した公開サイトの状態の確認では、気になる応答はありませんでした（応答ヘッダーは、開けたサイトだけ確認しています）。",
                        "The status check of your listed public sites showed nothing worrying (response headers are checked only on sites that opened)."))
    # exposureCheck を付けたサイトがあれば、「自分のサーバーだけに使う」注記を1行出す（赤・黄の件数には数えない）
    hosts = []
    for u in facts.get("urls", []):
        m = re.match(r"https?://[^/]+", u.get("url", "")) if "exposure" in u else None
        if m and m.group(0) not in hosts:
            hosts.append(m.group(0))
    if hosts:
        good("sites", t("次のサイトで、/.env と /.git/config が読めないかを確認しました: %s。この確認は、自分で管理しているサーバーだけに付ける項目です。"
                        "借りているサービスの共通ドメインや、他人のサイトには付けないでください。" % "、".join(hosts),
                        "Checked whether /.env and /.git/config can be read on: %s. This check is only for servers you manage yourself. "
                        "Do not turn it on for shared domains of services you rent, or for other people's sites." % ", ".join(hosts)))

    secrets = facts.get("secrets", [])
    # .env 系で、本人しか読めず、Git に載らない置き方なら、開発ではふつう（確認だけ）。それ以外は赤
    tidy = [h for h in secrets if os.path.basename(h["file"]).startswith(".env")
            and h.get("private") and h.get("gitIgnored") is not False and h.get("gitTracked") is not True]
    loose = [h for h in secrets if h not in tidy]
    if loose:
        kinds, files, why = join(key_kinds(loose)), join([same(h["file"]) for h in loose]), why_loose(loose)
        todo.append(finding(
            "keys", RED,
            t("大事な鍵（API キーなど）が、人に見られやすい置き方になっています",
              "Important keys (like API keys) are stored where others could see them"),
            t("%s が、次のファイルにそのまま書かれています: %s。%s（鍵の中身はこのレポートに書いていません）" % (
                kinds["ja"], files["ja"], why["ja"]),
              "These files have keys written in plain text (%s): %s. %s. (This report does not show the keys themselves.)" % (
                kinds["en"], files["en"], why["en"])),
            t("ファイルがうっかり共有・公開されたり、GitHub に上がったり、AI ツールに読まれたりすると、他人に鍵を使われて料金を請求されることがあります。",
              "If the file is shared or published by mistake, pushed to GitHub, or read by an AI tool, "
              "someone else could use the key and you could be charged for it."),
            t("使っていない鍵は、そのサービスの管理画面で無効にします。使う鍵はパスワード管理アプリやキーチェーンに移し、ファイルからは消します。"
              "GitHub に上げたことがある鍵は、作り直してください。",
              "Turn off keys you don't use in that service's dashboard. Move keys you do use into a password manager "
              "or Keychain, and delete them from the file. "
              "If a key was ever pushed to GitHub, make a new one."),
            time=t("30分〜", "30 min or more"),
            ask_ai=t("次のファイルに API キーなどの鍵がそのまま書かれています: %s。鍵の値は画面に表示しないでください。"
                     "使っている鍵は macOS のキーチェーンから読む形に変え、ファイルからは消してください。"
                     "そのファイルが Git に記録されたり GitHub に上がったりしたことがないかも確かめ、あれば鍵の作り直しが必要か教えてください。"
                     "最後に、元のプログラムが動くか確かめてください。" % files["ja"],
                     "These files have API keys or other secrets written in plain text: %s. Don't show the key values on screen. "
                     "For keys that are in use, change the code to read them from the macOS Keychain and remove them from the file. "
                     "Check whether the file was ever committed to Git or pushed to GitHub, and if so, tell me whether I need new keys. "
                     "Finally, check that the original program still works." % files["en"])))
    if tidy:
        kinds, files = join(key_kinds(tidy)), join([same(h["file"]) for h in tidy])
        todo.append(finding(
            "keys", YELLOW,
            t("API キーが、設定ファイル（.env）に書かれています", "API keys are written in a settings file (.env)"),
            t("%s が、次のファイルに書かれています: %s。本人しか読めない設定で、Git にも載らないようになっています。" % (
                kinds["ja"], files["ja"]),
              "These files have keys written in them (%s): %s. Only you can read them, and Git is set to ignore them." % (
                kinds["en"], files["en"])),
            t("開発ではよくある置き方で、すぐ危ないわけではありません。ただ、ファイルごとコピーしたり、AI ツールにフォルダを読ませたりすると、鍵も一緒に渡ります。",
              "This is common when building software and is not an urgent danger. "
              "But if you copy the file or let an AI tool read the folder, the key goes along with it."),
            t("使っていない鍵は、そのサービスの管理画面で無効にします。大事な鍵は、パスワード管理アプリやキーチェーンに移すとより安全です。",
              "Turn off keys you don't use in that service's dashboard. "
              "Important keys are safer in a password manager or Keychain."),
            time=t("30分〜", "30 min or more"),
            keep=t("自分の開発用で、このフォルダをコピーしたり AI に丸ごと読ませたりしないなら、このままで構いません",
                   "If it's for your own development and you don't copy the folder or let an AI read all of it, you can leave it"),
            ask_ai=t("次の .env ファイルに API キーが書かれています: %s。鍵の値は画面に表示しないでください。"
                     "使っていない鍵があれば教えてください。使っている鍵は macOS のキーチェーンから読む形に変え、"
                     "変えたあとにプログラムが動くか確かめてください。" % files["ja"],
                     "These .env files have API keys in them: %s. Don't show the key values on screen. "
                     "Tell me if any key looks unused. For keys in use, change the code to read them from the macOS Keychain, "
                     "then check that the program still works." % files["en"])))
    if not secrets:
        good("keys", t("API キーなどの鍵が、調べた範囲のファイルにそのまま書かれてはいませんでした。",
                       "No API keys or other secrets were found written in plain text in the files we checked."))

    jobs, mine = known_split(facts, facts.get("agents", {}).get("claude_launchd_jobs", []))
    known_good(good, "ai", mine)
    if jobs:
        todo.append(finding(
            "ai", YELLOW,
            t("AI が自動で動く仕組みが %d 個あります" % len(jobs),
              "%d automatic AI task%s found" % (len(jobs), " was" if len(jobs) == 1 else "s were")),
            cat_text(t("決まった時刻などに Claude を呼び出す仕組みが登録されています: ",
                       "These are set up to start Claude on their own, for example at set times: "),
                     join([same(j) for j in jobs])),
            t("自分で作ったものなら問題ありません。覚えのないものは、知らないうちに AI がファイルを読んだり外へ送ったりしているかもしれません。",
              "If you set them up yourself, that's fine. If you don't recognize one, an AI may be reading your files "
              "or sending them out without you knowing."),
            t("覚えのないものは、システム設定 → 一般 → ログイン項目と機能拡張 で、バックグラウンドでの実行を止めます。",
              "For any you don't recognize, stop it from running in the background in "
              "System Settings → General → Login Items & Extensions."),
            SELF, [OPEN_SETTINGS,
                   t("左の一覧で「一般」を選び、右の「ログイン項目と機能拡張」を押します",
                     "Choose General in the list on the left, then click Login Items & Extensions"),
                   t("「バックグラウンドでの実行を許可」の一覧から、上の名前に近い項目を探します",
                     "In the \"Allow in the Background\" list, find the items that match the names above"),
                   t("覚えのないものは、スイッチをオフにします", "Turn off the switch for any you don't recognize"),
                   t("止めても設定ファイルは残るので、次の点検でも「確認しておく」に出ます。止めてあれば、それで大丈夫です",
                     "The setting file stays even after you turn it off, so it will still appear under \"Check\" next time. "
                     "Once it's off, that's fine")],
            time=t("約5分", "About 5 min"),
            undo=t("同じスイッチをオンにすれば元に戻ります", "Turn the same switch back on to undo it"),
            keep=cat_text(t("自分で作った仕組みなら、そのままで大丈夫です。", "If you set them up yourself, they are fine as they are. "), KNOWN_HINT),
            ask_ai=t("このMacの ~/Library/LaunchAgents に、Claude を自動で呼び出す仕組みが登録されています: %s。"
                     "それぞれ、いつ・何を読んで・どこへ送っているかを調べて、ふつうの言葉で説明してください。止めるかどうかは私が決めるので、まだ何も変えないでください。"
                     % join([same(j) for j in jobs])["ja"],
                     "On this Mac, ~/Library/LaunchAgents has jobs that start Claude automatically: %s. "
                     "For each one, find out when it runs, what it reads and where it sends things, and explain it in plain words. "
                     "I will decide whether to stop them, so don't change anything yet." % join([same(j) for j in jobs])["en"])))
    elif not mine:
        good("ai", t("AI を自動で呼び出す仕組みは、見つかりませんでした。",
                     "Nothing was found that starts AI on its own."))

    npm_findings(facts.get("npm"), todo, good)
    more_findings(facts, todo, good)
    guard_findings(facts, todo, good)
    update_findings(facts.get("updates"), todo, good, facts.get("measuredAt", ""))
    threat_findings(facts, todo, good)

    order = {RED: 0, YELLOW: 1}
    todo.sort(key=lambda f: order[f["level"]])
    return todo, ok


def entry_map(facts, todo):
    """素人向けの「入口の地図」。このMacの中・同じ Wi-Fi/LAN・インターネットの3つの場所に、
    何がどんな状態で置かれているかを並べる。各項目の cat はレポートの説明カードへの飛び先。"""
    lvl = {f["cat"]: f["level"] for f in reversed(todo)}  # 同じ項目なら重い方（todo は赤が先）

    def item(cat, label, level):
        return {"cat": cat, "label": label, "level": level}

    mac, lan, net = [], [], []
    inner = [l for l in facts.get("listeners", []) if l.get("scope") in ("loopback", "tailscale")]
    if inner:
        mac.append(item("apps", t("中だけで動くサービス %d 件" % len(inner), "%d service%s kept inside" % (
            len(inner), "" if len(inner) == 1 else "s")), GREEN))
    secrets = facts.get("secrets", [])
    if secrets:
        mac.append(item("keys", t("鍵が書かれたファイル %d 件" % len(secrets), "%d file%s with keys" % (
            len(secrets), "" if len(secrets) == 1 else "s")), lvl.get("keys", YELLOW)))
    elif "secrets" in facts:
        mac.append(item("keys", t("鍵の置き忘れなし", "No stray keys"), GREEN))
    skip = present(facts)
    for cat, label in ((c, l) for c, l in CHECKS if c in ("npm", "aiperm", "guard", "update", "disk", "ssh", "backup") + THREAT_CATS + ("strix",)):
        if cat not in skip:
            mac.append(item(cat, label, lvl.get(cat, GREEN)))
    if facts.get("remoteApps"):
        net.append(item("remote", cat_text(t("遠隔操作アプリ: ", "Remote control: "), join([same(a) for a in facts["remoteApps"]])), YELLOW))

    for p in open_admin_ports(facts):
        lan.append(item("ports", port_info(p)[0], RED))
    if facts.get("lanProbe") and not open_admin_ports(facts):
        lan.append(item("ports", t("遠隔操作・共有の入口は閉", "Remote access and sharing closed"), GREEN))
    normal = 0
    for app, ps in sorted(wide_listeners(facts).items()):
        if ps <= set(PORTS) or app.startswith("（root"):
            continue
        if app in NORMAL_APPS or app in set(facts.get("known") or []):
            normal += 1
        else:
            lan.append(item("apps", app_name(app), YELLOW))
    if normal:
        lan.append(item("apps", t("Apple の標準機能・確認済み %d 件" % normal, "%d built-in or confirmed" % normal), GREEN))

    for u in facts.get("urls", []):
        uid, url, v = u.get("id", ""), u.get("url", ""), u.get("verdict")
        host = url.split("//", 1)[-1].rstrip("/")
        if "admin" in uid and v == "open":
            level = RED
        elif uid.startswith("old-") and v != "unreachable":
            level = YELLOW
        elif uid.startswith("old-") or v in ("open", "auth_required"):
            level = GREEN
        else:
            continue
        net.append(item("sites", same(host), level))
    jobs = facts.get("agents", {}).get("claude_launchd_jobs", [])
    if jobs:
        net.append(item("ai", t("AI を自動で呼ぶ仕組み %d 件" % len(jobs), "%d automatic AI task%s" % (
            len(jobs), "" if len(jobs) == 1 else "s")), YELLOW))

    return {"firewall": bool(facts.get("firewall", {}).get("enabled")), "mac": mac, "lan": lan, "net": net}


GUARD_CMD = "python3 ~/.claude/supply-chain/scan.py --status"


def npm_findings(n, todo, good):
    """npm のサプライチェーン攻撃（パッケージに仕込まれたワームなど）への備え。npm を使っていなければ何も出さない。"""
    if not n or not n.get("used"):
        return
    g = n.get("guard")
    if g and (g.get("high") or g.get("medium")):
        hi, n_all = g.get("high", 0), g.get("high", 0) + g.get("medium", 0)
        todo.append(finding(
            "npm", RED if hi else YELLOW,
            t("npm の感染の疑いが %d 件出ています" % hi, "%d possible npm infection%s reported" % (hi, "" if hi == 1 else "s")) if hi else
            t("npm の見張りが、確認してほしいものを %d 件出しています" % n_all,
              "npm monitoring has %d item%s for you to check" % (n_all, "" if n_all == 1 else "s")),
            t("感染を見張る supply-chain-guard が、最後の走査（%s）で、まだ確認していないものを見つけています（重大 %d 件・注意 %d 件）。" % (
                g["lastScanAt"].replace("T", " "), hi, n_all - hi),
              "supply-chain-guard, which watches for infections, found items you haven't checked yet in its last scan (%s): "
              "%d serious, %d to check." % (g["lastScanAt"].replace("T", " "), hi, n_all - hi)),
            t("感染したパッケージは、このMacの鍵（GitHub・npm・クラウドなど）を盗んで外へ送り、ほかのプロジェクトにも広がることがあります。",
              "An infected package can steal keys on this Mac (GitHub, npm, cloud and so on), send them out, and spread to other projects."),
            t("ターミナルで %s を実行して内容を確かめ、supply-chain-guard の取扱説明書（MANUAL.md）の「警告が出たとき」に沿って対処します。" % GUARD_CMD,
              "Run %s in Terminal to see the details, then follow \"When a warning appears\" in the supply-chain-guard manual (MANUAL.md)." % GUARD_CMD),
            time=t("30分〜", "30 min or more"),
            ask_ai=t("このMacで supply-chain-guard が npm の感染の疑いを出しています。%s を実行して結果を読み、"
                     "何が見つかったのか、本当に危ないのかを、ふつうの言葉で説明してください。鍵や設定ファイルの中身は画面に出さず、"
                     "削除や作り直しなど元に戻せない操作は、私に確かめてから行ってください。" % GUARD_CMD,
                     "supply-chain-guard on this Mac reports a possible npm infection. Run %s, read the result, and explain in plain words "
                     "what was found and whether it is really dangerous. Don't show keys or the contents of settings files, and ask me "
                     "before doing anything that can't be undone, like deleting files or replacing keys." % GUARD_CMD)))
        return
    if g and g.get("stale"):
        todo.append(finding(
            "npm", YELLOW, t("npm の感染の見張りが止まっています", "npm infection monitoring has stopped"),
            t("supply-chain-guard は入っていますが、毎日の走査がしばらく動いていません（最後の走査: %s）。" % (
                g.get("lastScanAt", "").replace("T", " ") or "なし"),
              "supply-chain-guard is installed, but its daily scan hasn't run for a while (last scan: %s)." % (
                g.get("lastScanAt", "").replace("T", " ") or "none")),
            t("見張りが止まっている間に感染したパッケージが入っても、気づけません。",
              "If an infected package arrives while monitoring is stopped, you won't notice."),
            t("ターミナルで python3 ~/.claude/supply-chain/scan.py --quick を実行し、そのあと %s で日時が新しくなったか確かめます。"
              "直らなければ、supply-chain-guard の install.sh をもう一度実行します。" % GUARD_CMD,
              "Run python3 ~/.claude/supply-chain/scan.py --quick in Terminal, then check with %s that the date is new. "
              "If it doesn't help, run supply-chain-guard's install.sh again." % GUARD_CMD),
            SELF, time=t("約5分", "About 5 min")))
        return
    if g:
        good("npm", t("npm の感染の見張り（supply-chain-guard）は動いていて、最後の走査（%s）で異常はありませんでした。" % (
            g.get("lastScanAt", "").replace("T", " ")),
                      "npm infection monitoring (supply-chain-guard) is running, and its last scan (%s) found nothing." % (
            g.get("lastScanAt", "").replace("T", " "))))
        return
    if n.get("scriptsOffByDefault") and not n.get("ignoreScripts"):
        good("npm", t("npm は %s です。12 からは、パッケージを入れるときにその中のプログラムが標準で動きません（感染の主な入口が閉じています）。" % n.get("version"),
                      "npm is %s. From version 12, programs inside packages don't run by default when installing them "
                      "(the main way infections get in is closed)." % n.get("version")))
        return
    if n.get("ignoreScripts"):
        good("npm", t("npm は、パッケージを入れるときにその中のプログラムを自動で動かさない設定です（感染の主な入口が閉じています）。",
                      "npm is set not to run programs inside packages when installing them (the main way infections get in is closed)."))
        return
    todo.append(finding(
        "npm", YELLOW, t("npm の感染対策が入っていません", "No protection against npm infections"),
        t("このMacでは npm を使っていますが、パッケージを入れるときに、その中のプログラムが自動で動く設定のままです。",
          "This Mac uses npm, and it still runs programs inside packages automatically when installing them."),
        t("乗っ取られたパッケージを1つ入れただけで、このMacの鍵（GitHub・npm・クラウドなど）を盗まれることがあります。"
          "AI に開発を任せていると、知らないうちにパッケージが入ることもあります。",
          "Installing just one hijacked package can let someone steal keys on this Mac (GitHub, npm, cloud and so on). "
          "When an AI does your coding, packages can be installed without you noticing."),
        t("ターミナルで npm config set ignore-scripts true を実行します（npm を 12 以上にしても、同じように標準で止まります）。",
          "Run npm config set ignore-scripts true in Terminal (updating npm to version 12 or later also turns this off by default)."),
        SELF, [t("「アプリケーション」→「ユーティリティ」から「ターミナル」を開きます",
                 "Open Terminal from Applications → Utilities"),
               t("npm config set ignore-scripts true と入力して return を押します",
                 "Type npm config set ignore-scripts true and press return"),
               RECHECK],
        time=t("約1分", "About 1 min"),
        undo=t("npm config delete ignore-scripts で元に戻ります", "Run npm config delete ignore-scripts to undo it"),
        keep=t("入れたあとに動かなくなるパッケージがあれば、そのプロジェクトで npm rebuild --ignore-scripts=false パッケージ名 を実行します。"
               "感染を毎日見張るなら、supply-chain-guard を入れるとより安心です",
               "If a package stops working after you install it, run npm rebuild --ignore-scripts=false <package> in that project. "
               "To watch for infections every day, installing supply-chain-guard is safer still"),
        ask_ai=t("このMacの npm で、パッケージの install スクリプトを動かさない設定（ignore-scripts=true）にしたいです。"
                 "設定したあと、今のプロジェクトがビルドできるか確かめ、スクリプトが必要なパッケージがあれば、そのパッケージだけ動かす方法を教えてください。",
                 "I want npm on this Mac to stop running package install scripts (ignore-scripts=true). After setting it, check that my "
                 "current projects still build, and if a package needs its scripts, show me how to run them for that package only.")))


def more_findings(facts, todo, good):
    """AI の権限・ディスクの暗号化・SSH の鍵・遠隔操作アプリ・バックアップ。"""
    ap = facts.get("aiPermissions")
    if ap and ap.get("files"):
        anyc = [b for b in ap.get("broad", []) if b["kind"] == "any"]
        code = [b for b in ap.get("broad", []) if b["kind"] == "code"]
        where = join([same(f) for f in dict.fromkeys(ap.get("bypass", []) + [b["file"] for b in anyc])])
        if ap.get("bypass") or anyc:
            todo.append(finding(
                "aiperm", RED, t("AI が、確認なしで何でも実行できる設定です", "AI can run anything without asking you"),
                cat_text(t("Claude Code の設定で、確認を飛ばすモード（bypassPermissions）か、すべてのコマンドを許す指定（Bash(*) など）が入っています: ",
                           "Claude Code is set to skip confirmations (bypassPermissions), or allows every command (such as Bash(*)): "), where),
                t("読み込んだ Web ページやファイルに悪い指示が仕込まれていると（プロンプトインジェクション）、AI がファイルを消したり鍵を外へ送ったりしても止められません。",
                  "If a web page or file the AI reads contains hidden instructions (prompt injection), nothing stops the AI from deleting files "
                  "or sending your keys out."),
                t("Claude Code で /permissions を開いて、広すぎる許可を消します。設定ファイルの \"defaultMode\": \"bypassPermissions\" は消すか \"default\" にします。あわせて /sandbox でサンドボックスを有効にすると、被害を狭められます。",
                  "Open /permissions in Claude Code and remove the overly broad rules. In the settings file, remove "
                  "\"defaultMode\": \"bypassPermissions\" or set it to \"default\". Turning on the sandbox (/sandbox) also limits the damage."),
                time=t("約10分", "About 10 min"),
                undo=t("消した許可は、/permissions からいつでも足し直せます", "You can add a rule back at any time from /permissions"),
                ask_ai=t("Claude Code の設定（%s）に、確認なしで何でも実行できる許可が入っています。私がふだん使う作業に必要な許可だけを、"
                         "具体的なコマンドに絞った形で提案してください。設定ファイルを書き換える前に、変更の案を見せて私に確かめてください。" % where["ja"],
                         "My Claude Code settings (%s) allow running anything without asking. Suggest a narrower set of rules, limited to "
                         "specific commands I actually use. Show me the proposed changes before editing any settings file." % where["en"])))
        held = ap.get("secrets") or []
        if held:
            tracked = any(h.get("gitTracked") is True for h in held)
            n = sum(h.get("count", 1) for h in held)
            where = join([same(h["file"]) for h in held])
            todo.append(finding(
                "aiperm", RED if tracked else YELLOW,
                t("AI の許可リストに、鍵やパスワードが書かれたまま残っています", "Keys or passwords are sitting in the AI's allow list"),
                cat_text(t("Claude Code の設定ファイルの許可ルール %d 件に、" % n, "%d permission rule%s in Claude Code's settings contain%s " % (
                    n, "" if n == 1 else "s", "s" if n == 1 else "")), join(key_kinds(held)),
                         t("が入っています: ", ": "), where, t("。", ". "), why_loose(held)),
                t("コマンドの確認画面で「今後は聞かない」を選ぶと、そのコマンドが許可ルールとしてそのまま保存されます。コマンドに鍵を直接書いていると、鍵も一緒に残ります。"
                  "設定ファイルごと公開リポジトリに上げてしまい、鍵が漏れた例が、2026年11月に1,000件を超えるリポジトリで報告されています。",
                  "When you choose \"don't ask again\", Claude Code saves that command as a rule, word for word. If a key was typed in the command, "
                  "the key is saved too. In November 2026, researchers reported more than 1,000 public repositories leaking keys this way."),
                t("先に鍵を作り直し、次にルールを消します。Git で追跡しているなら、追跡からも外します。ルールを消しても、Git の履歴には古い鍵が残るので、作り直しが先です。",
                  "Replace the key first, then delete the rule. If Git tracks the file, stop tracking it too. Deleting the rule does not remove the "
                  "old key from Git history, so replacing it comes first."),
                steps=[t("その鍵の発行元（サービスの管理画面）で新しい鍵を作り、古い鍵を無効にします", "Create a new key at the service that issued it, and revoke the old one"),
                       t("Claude Code で /permissions を開き、鍵が書かれたルールを消します", "Open /permissions in Claude Code and delete the rules that contain keys"),
                       t("Git で追跡しているときは、.gitignore に .claude/settings.local.json を足し、git rm --cached で追跡から外します",
                         "If Git tracks the file, add .claude/settings.local.json to .gitignore and stop tracking it with git rm --cached"),
                       t("次からは、鍵をコマンドに直接書かず、環境変数やキーチェーンから読ませます", "From now on, read keys from environment variables or Keychain instead of typing them in commands"),
                       RECHECK],
                time=t("約15分", "About 15 min"),
                keep=t("もう無効にした鍵や、この Mac の中だけで使う値なら、急ぐ必要はありません。ルールだけ消しておきます",
                       "If the key is already revoked, or only works on this Mac, there is no rush. Just delete the rule"),
                ask_ai=t("Claude Code の設定（%s）の許可ルールに、鍵やパスワードが直接書かれています。値は画面に出さず、どのサービスの鍵かと、作り直す手順だけを教えてください。"
                         "作り直しは私がします。終わったと伝えたら、そのルールを消す案を、値を伏せて見せてください。設定ファイルや Git を変える前に、私に確かめてください。" % where["ja"],
                         "The permission rules in my Claude Code settings (%s) contain keys or passwords. Without showing the values, tell me which services "
                         "they belong to and how to replace them. I will replace them myself. When I say it's done, show me which rules to delete, with the "
                         "values hidden. Ask me before changing any settings file or Git." % where["en"])))
        wide = ap.get("mcpWide", [])
        if code or wide:
            code = list({b["rule"]: b for b in code}.values())   # 同じ許可が複数の設定ファイルにあっても1回だけ出す
            rules = [same(b["rule"]) for b in code[:5]]
            parts = []
            if rules:
                parts.append(cat_text(t("プログラムを丸ごと実行できる許可: ", "rules that let it run any program: "), join(rules),
                                      t("（ほか %d 件）" % (len(code) - 5), " (and %d more)" % (len(code) - 5)) if len(code) > 5 else ""))
            if wide:
                parts.append(cat_text(t("ホームフォルダ全体を読める MCP: ", "MCP servers that can read your whole home folder: "),
                                      join([same(w) for w in wide])))
            todo.append(finding(
                "aiperm", YELLOW, t("AI に、広めの許可を与えています", "AI has fairly broad permissions"),
                cat_text(t("Claude Code に、次の許可を与えています。", "Claude Code has been given: "),
                         join(parts) if len(parts) > 1 else parts[0], t("", ".")),
                t("python3 や node を何でも実行してよい許可は、実質「何でもできる」許可と同じです。悪い指示を読み込んだときに、確認なしで動いてしまいます。",
                  "Permission to run any python3 or node command is, in practice, permission to do anything. If the AI reads hidden "
                  "instructions, it acts on them without asking."),
                t("許可を、決まったスクリプトだけに絞ります（例: Bash(python3:*) → Bash(python3 tests/run.py)）。MCP には作業用フォルダだけを渡します。",
                  "Narrow the rules to specific scripts (for example Bash(python3:*) → Bash(python3 tests/run.py)). Give MCP servers only "
                  "your work folder."),
                time=t("約15分", "About 15 min"),
                keep=t("自分しか触らないフォルダで、怪しいものを AI に読ませないなら、すぐ危ないわけではありません",
                       "If the AI only works in your own folders and never reads untrusted content, it is not an urgent danger"),
                ask_ai=t("Claude Code の許可リストに、python3 や node などを何でも実行できる広い許可があります。最近の作業で実際に使ったコマンドを調べ、"
                         "必要なものだけに絞った許可の案を出してください。書き換える前に、案を見せて私に確かめてください。",
                         "My Claude Code allow list has broad rules that let it run any python3 or node command. Look at the commands I "
                         "actually used recently and propose narrower rules. Show me the proposal before changing anything.")))
        if not (ap.get("bypass") or anyc or code or wide or held):
            good("aiperm", t("Claude Code の許可に、確認なしで何でもできるような広すぎるものはありませんでした（設定ファイル %d 件）。" % ap["files"],
                             "Claude Code's permissions include nothing broad enough to do anything without asking (%d settings file%s)."
                             % (ap["files"], "" if ap["files"] == 1 else "s")))

    fv = facts.get("fileVault")
    if fv and fv.get("on") is True:
        good("disk", t("ディスクは FileVault で暗号化されています。Mac をなくしても、中身は読まれません。",
                       "The disk is encrypted with FileVault. If the Mac is lost, its contents can't be read."))
    elif fv and fv.get("on") is False:
        steps = [OPEN_SETTINGS,
                 t("左の一覧で「プライバシーとセキュリティ」を選び、「FileVault」の「オンにする」を押します",
                   "Choose Privacy & Security on the left, then click Turn On next to FileVault"),
                 t("復旧キーは、紙に書くかパスワード管理アプリに保存し、Mac の外に置いておきます（なくすと中身を取り出せなくなります）",
                   "Write the recovery key down or save it in a password manager, somewhere off this Mac (if you lose it, you can't get your data back)"),
                 t("暗号化はそのまま使いながら裏で進みます。電源につないでおくと早く終わります",
                   "Encryption runs in the background while you keep working. It finishes faster on power")]
        if fv.get("oclp"):
            todo.append(finding(
                "disk", YELLOW, t("ディスクが暗号化されていません", "The disk is not encrypted"),
                t("FileVault がオフです。この Mac は OpenCore Legacy Patcher（OCLP）で動いています。",
                  "FileVault is off. This Mac runs with OpenCore Legacy Patcher (OCLP)."),
                t("Mac をなくしたり盗まれたりすると、ディスクを抜かれて、中のファイルや鍵をそのまま読まれます。",
                  "If the Mac is lost or stolen, someone can take the disk and read your files and keys as they are."),
                t("OCLP の Mac は、オンにする前に OCLP の資料で FileVault との相性を確かめ、Time Machine でバックアップを取ってから進めます。",
                  "On an OCLP Mac, first check OCLP's documentation for FileVault compatibility and make a Time Machine backup, then turn it on."),
                time=t("確認に30分〜", "30 min or more to check first"),
                keep=None if fv.get("laptop") else t("持ち歩かない机の Mac で、部屋の鍵がかかるなら、急ぎではありません",
                                                     "If it's a desk Mac that never leaves a locked room, it's not urgent"),
                ask_ai=t("この Mac は OpenCore Legacy Patcher（OCLP）で動いています。FileVault をオンにしても起動や OCLP のパッチに問題が出ないか、"
                         "OCLP の公式資料で確かめてください。macOS のアップデートは勧めないでください。オンにする場合は、先にバックアップを取る手順から案内してください。",
                         "This Mac runs with OpenCore Legacy Patcher (OCLP). Check OCLP's official documentation for whether turning on "
                         "FileVault could break booting or OCLP's patches. Don't suggest a macOS update. If it's safe, walk me through "
                         "making a backup first.")))
        else:
            todo.append(finding(
                "disk", RED, t("ディスクが暗号化されていません", "The disk is not encrypted"),
                t("FileVault（Mac に最初から入っているディスクの暗号化）がオフです。", "FileVault, the disk encryption built into your Mac, is off."),
                t("Mac をなくしたり盗まれたりすると、ディスクを抜かれて、中のファイルや鍵をそのまま読まれます。",
                  "If the Mac is lost or stolen, someone can take the disk and read your files and keys as they are."),
                t("システム設定 → プライバシーとセキュリティ → FileVault → オンにする",
                  "System Settings → Privacy & Security → FileVault → Turn On"),
                SELF, steps + [RECHECK], time=t("設定は約5分（暗号化は裏で数時間）", "About 5 min to set up (encryption runs for hours in the background)"),
                undo=t("同じ画面でオフにできます", "You can turn it off on the same screen")))

    keys = facts.get("sshKeys")
    if keys:
        plain = [k for k in keys if not k.get("encrypted")]
        if plain:
            names = join([same(k["file"]) for k in plain])
            first = plain[0]["file"]
            todo.append(finding(
                "ssh", YELLOW, t("パスフレーズのない SSH の鍵が %d 個あります" % len(plain),
                                 "%d SSH key%s ha%s no passphrase" % (len(plain), "" if len(plain) == 1 else "s", "s" if len(plain) == 1 else "ve")),
                cat_text(t("次の鍵は、ファイルを持っているだけで誰でも使えます: ", "Anyone who has these files can use them: "), names),
                t("鍵のファイルを1つ盗まれるだけで、サーバーや GitHub にあなたとして入られます。npm のワームなどが真っ先に狙うのが、こうした鍵です。",
                  "If one key file is stolen, someone can log in to your servers or GitHub as you. Worms in npm packages go after exactly these keys."),
                t("ターミナルで ssh-keygen -p -f %s を実行して、パスフレーズを付けます。" % first,
                  "Run ssh-keygen -p -f %s in Terminal to add a passphrase." % first),
                SELF, [t("「アプリケーション」→「ユーティリティ」から「ターミナル」を開きます", "Open Terminal from Applications → Utilities"),
                       t("ssh-keygen -p -f %s と入力して return を押し、新しいパスフレーズを2回入れます" % first,
                         "Type ssh-keygen -p -f %s, press return, and enter a new passphrase twice" % first),
                       t("毎回入れるのが面倒なら ssh-add --apple-use-keychain %s で、キーチェーンに覚えさせます" % first,
                         "To avoid typing it every time, run ssh-add --apple-use-keychain %s to save it in Keychain" % first),
                       t("鍵がほかにもあれば、同じ手順をくり返します", "Repeat for any other keys"),
                       RECHECK],
                time=t("約5分", "About 5 min"),
                undo=t("同じコマンドで、パスフレーズを空にすれば元に戻ります", "Run the same command and leave the passphrase empty to undo it"),
                keep=t("自動で動く処理（定期的な git push など）がこの鍵を使っているなら、パスフレーズを付けると止まることがあります。その鍵は、その処理専用にして、ほかでは使わないようにします",
                       "If an automatic job (like a scheduled git push) uses this key, adding a passphrase may stop it. Keep such a key only for that job")))
        else:
            good("ssh", t("SSH の鍵（%d 個）は、すべてパスフレーズで守られています。" % len(keys),
                          "All %d SSH key%s %s protected by a passphrase." % (len(keys), "" if len(keys) == 1 else "s",
                                                                             "is" if len(keys) == 1 else "are")))

    apps = facts.get("remoteApps")
    if apps:
        todo.append(finding(
            "remote", YELLOW, t("遠隔操作アプリが入っています", "Remote-control apps are installed"),
            cat_text(t("ほかの人がこのMacの画面を見たり操作したりできるアプリがあります: ",
                       "These apps let someone else see and control this Mac's screen: "), join([same(a) for a in apps])),
            t("「ウイルスに感染しました」などの偽の警告で電話をかけさせ、こうしたアプリを入れさせる「サポート詐欺」がよくあります。入ったままだと、知らない人に操作され続けるおそれがあります。",
              "In tech-support scams, a fake warning (\"your Mac is infected\") makes you call a number and install apps like these. "
              "Left installed, a stranger may keep controlling your Mac."),
            t("自分で入れて使っているもの以外は、アプリを終了して「アプリケーション」フォルダからゴミ箱に入れます。"
              "電話で言われて入れたなら、すぐネットを切って削除し、パスワードを変え、IPA の「情報セキュリティ安心相談窓口」に相談します。",
              "Unless you installed it yourself and use it, quit the app and move it from Applications to the Trash. "
              "If someone on the phone told you to install it, disconnect from the internet, delete it, change your passwords, "
              "and get help (in Japan, IPA's security consultation desk)."),
            SELF, time=t("約5分", "About 5 min"),
            keep=t("自分で入れて、家族のパソコンの手伝いなどに使っているなら、問題ありません",
                   "If you installed it yourself, for example to help family with their computers, that's fine")))
    elif apps is not None:
        good("remote", t("サポート詐欺で入れさせられることの多い遠隔操作アプリは、見つかりませんでした。",
                         "No remote-control apps of the kind used in tech-support scams were found."))

    tm = facts.get("timeMachine")
    if tm:
        last = tm.get("lastBackupAt")
        days = None
        if last and facts.get("measuredAt"):
            try:
                import datetime
                days = (datetime.datetime.fromisoformat(facts["measuredAt"][:16]) -
                        datetime.datetime.fromisoformat(last)).days
            except ValueError:
                days = None
        setup_steps = [t("外付けのディスクを Mac につなぎます", "Connect an external disk to the Mac"),
                       OPEN_SETTINGS,
                       t("左の一覧で「一般」を選び、「Time Machine」→「バックアップディスクを追加」でそのディスクを選びます",
                         "Choose General on the left, then Time Machine → Add Backup Disk, and pick that disk"),
                       t("最初のバックアップは数時間かかります。終わったら外付けディスクはつないだままにするか、こまめにつなぎます",
                         "The first backup takes a few hours. Keep the disk connected, or connect it often"),
                       RECHECK]
        if not tm.get("configured"):
            todo.append(finding(
                "backup", YELLOW, t("バックアップが設定されていません", "No backup is set up"),
                t("Time Machine（Mac に最初から入っているバックアップ）に、バックアップ先がありません。",
                  "Time Machine, the backup built into your Mac, has no backup disk."),
                t("故障やランサムウェア（ファイルを人質にする攻撃）にあうと、仕事のファイルを取り戻せません。",
                  "If the Mac breaks or ransomware locks your files, you can't get your work back."),
                t("外付けディスクをつなぎ、システム設定 → 一般 → Time Machine で設定します。",
                  "Connect an external disk and set it up in System Settings → General → Time Machine."),
                SELF, setup_steps, time=t("約10分（初回のバックアップは数時間）", "About 10 min (the first backup takes hours)"),
                keep=t("ほかの方法（クラウドなど）で、仕事のファイルを毎日バックアップしているなら、急ぎではありません",
                       "If you back up your work files every day another way (for example to the cloud), it's not urgent")))
        elif days is not None and days > 7:
            todo.append(finding(
                "backup", RED if days > 30 else YELLOW, t("最後のバックアップが %d 日前です" % days, "The last backup was %d days ago" % days),
                t("Time Machine の最後のバックアップは %s です。" % last.replace("T", " "),
                  "Time Machine's last backup was on %s." % last.replace("T", " ")),
                t("いま故障やランサムウェアにあうと、この %d 日分の作業は戻りません。" % days,
                  "If the Mac breaks or ransomware strikes now, the last %d days of work can't be recovered." % days),
                t("バックアップ先のディスクをつないで、メニューバーの Time Machine から「今すぐバックアップを作成」を選びます。",
                  "Connect the backup disk and choose Back Up Now from the Time Machine menu in the menu bar."),
                SELF, time=t("約5分（バックアップは裏で進みます）", "About 5 min (the backup runs in the background)")))
        elif days is not None:
            good("backup", t("Time Machine の最後のバックアップは %s です。" % last.replace("T", " "),
                             "Time Machine's last backup was on %s." % last.replace("T", " ")))
        else:
            good("backup", t("Time Machine は設定されています（最後のバックアップの日時は、この権限では読めませんでした）。",
                             "Time Machine is set up (the time of the last backup couldn't be read with these permissions)."))


def guard_findings(facts, todo, good):
    """SIP・Gatekeeper・自動ログイン。OCLP の Mac は SIP を一部ゆるめるのが前提なので、そのぶんを差し引いて判断する。"""
    g = facts.get("macGuard")
    if not g:
        return
    oclp = g.get("oclp")
    ok = []
    if g.get("gatekeeper") is False:
        todo.append(finding(
            "guard", RED, t("Gatekeeper がオフです", "Gatekeeper is off"),
            t("ダウンロードしたアプリを開く前の確認（Gatekeeper）が止まっています。",
              "The check macOS runs before opening downloaded apps (Gatekeeper) is turned off."),
            t("開発元が確かめられないアプリや、改ざんされたアプリも、警告なしで開いてしまいます。",
              "Apps from unknown developers, or apps that were tampered with, open without any warning."),
            t("ターミナルで sudo spctl --master-enable を実行して、元に戻します。",
              "Run sudo spctl --master-enable in Terminal to turn it back on."),
            SELF, [t("「アプリケーション」→「ユーティリティ」から「ターミナル」を開きます", "Open Terminal from Applications → Utilities"),
                   t("sudo spctl --master-enable と入力して return を押し、Mac のパスワードを入れます",
                     "Type sudo spctl --master-enable, press return, and enter your Mac password"),
                   RECHECK],
            time=t("約1分", "About 1 min"),
            undo=t("止められたアプリは、一度開こうとしたあと、システム設定 →「プライバシーとセキュリティ」の「このまま開く」で1つずつ許可できます",
                   "If an app is blocked, try opening it once, then allow just that app with Open Anyway in System Settings → Privacy & Security")))
    elif g.get("gatekeeper"):
        ok.append(t("Gatekeeper はオン", "Gatekeeper is on"))
    sip = g.get("sip")
    if sip == "on":
        ok.append(t("SIP（システムを書き換えから守る仕組み）はオン", "SIP (which protects system files) is on"))
    elif sip == "custom" and oclp:
        ok.append(t("SIP は OCLP に必要なぶんだけゆるめてあります（OCLP では普通の状態です）",
                    "SIP is relaxed only as far as OCLP needs (normal for OCLP)"))
    elif sip in ("custom", "off"):
        todo.append(finding(
            "guard", YELLOW if oclp else RED,
            t("SIP がオフになっています", "SIP is turned off") if sip == "off" else t("SIP が一部オフです", "SIP is partly off"),
            t("システムのファイルを書き換えから守る仕組み（SIP）が%s。" % ("止まっています" if sip == "off" else "一部ゆるめてあります"),
              "System Integrity Protection, which keeps system files from being changed, is %s." % ("off" if sip == "off" else "partly relaxed")),
            t("悪いプログラムが入り込んだとき、macOS の中まで書き換えて居座れるようになります。",
              "If malware gets in, it can rewrite parts of macOS itself and stay hidden."),
            t("OCLP が必要とする設定より広くゆるめていないか、OCLP の設定画面で確かめます。" if oclp else
              "復旧モード（リカバリー）で起動し、ターミナルで csrutil enable を実行してオンに戻します。",
              "Check in OCLP's settings that SIP isn't relaxed further than OCLP needs." if oclp else
              "Start up in Recovery mode, open Terminal there, and run csrutil enable to turn it back on."),
            time=t("約15分", "About 15 min"),
            keep=t("OCLP で動かしている Mac は、SIP を一部ゆるめないと起動やパッチが動きません。OCLP の推奨どおりなら、そのままにします",
                   "On an OCLP Mac, SIP has to be partly relaxed for booting and patches to work. If it matches OCLP's recommendation, leave it")
            if oclp else None))
    if g.get("autoLogin"):
        todo.append(finding(
            "guard", YELLOW, t("自動ログインがオンです", "Automatic login is on"),
            t("Mac を起動すると、パスワードを入れなくてもデスクトップまで進みます。",
              "When the Mac starts, it goes straight to the desktop without a password."),
            t("Mac を持ち去られると、電源を入れるだけで、メールやブラウザに保存したログインまで使われます。",
              "If someone takes the Mac, they only need to switch it on to use your mail and the logins saved in your browser."),
            t("システム設定 →「ユーザとグループ」→「自動ログイン」を「オフ」にします。",
              "System Settings → Users & Groups → set Automatically log in as to Off."),
            SELF, [OPEN_SETTINGS,
                   t("左の一覧で「ユーザとグループ」を選びます", "Choose Users & Groups on the left"),
                   t("「自動ログイン」を「オフ」にして、Mac のパスワードを入れます", "Set Automatically log in as to Off and enter your Mac password"),
                   RECHECK],
            time=t("約1分", "About 1 min"),
            undo=t("同じ画面で、いつでもオンに戻せます", "You can turn it back on from the same screen"),
            keep=t("持ち歩かない机の Mac で、部屋の鍵がかかるなら、急ぎではありません",
                   "If it's a desk Mac that never leaves a locked room, it's not urgent")))
    elif g.get("autoLogin") is False:
        ok.append(t("自動ログインはオフ", "automatic login is off"))
    if ok and not any(f["cat"] == "guard" for f in todo):
        good("guard", cat_text(join(ok), t("でした。", ".")))


STALE_DAYS = 30   # これより長く更新の確認が止まっていたら知らせる（OCLP 以外の Mac だけ）

# OCLP の Mac にだけ出す警告。新しくするかどうかは本人が決める。こちらからは勧めない
OCLP_WARN = t("この Mac は OCLP（OpenCore Legacy Patcher）で動いています。macOS を新しい版にすると、再起動できなくなることがあります。"
              "新しい版を入れる前に、OCLP がその版に対応しているかを確かめ、バックアップを取ってください。",
              "This Mac runs with OCLP (OpenCore Legacy Patcher). Moving to a newer macOS version may leave it unable to restart. "
              "Before installing a newer version, check that OCLP supports it, and make a backup.")


def check_age(u, measured_at):
    """最後に更新を確認してから何日たったか。分からなければ None。"""
    last = (u or {}).get("lastCheck")
    if not last or not measured_at:
        return None
    try:
        import datetime
        return (datetime.datetime.fromisoformat(measured_at[:16]) - datetime.datetime.fromisoformat(last[:16])).days
    except ValueError:
        return None


def update_findings(u, todo, good, measured_at=""):
    """更新の設定と、届いたまま入っていない更新。
    OCLP 以外の Mac: 更新がたまっている・確認が止まっているなら知らせる。
    OCLP の Mac: 更新は勧めず、「新しい版にすると再起動できなくなることがある」と警告する。
    macOS 本体を自動で入れる設定がオンのときだけ、オフにする手順を出す。"""
    if not u:
        return
    oclp = u.get("oclp")
    pending = u.get("pending") or []
    if oclp:
        if u.get("macosAuto") is True:
            todo.append(finding(
                "update", YELLOW, t("macOS の新しい版が、自動で入る設定です", "New macOS versions install automatically"),
                t("自動アップデートの「macOS アップデートをインストール」がオンです。", "Install macOS updates is on under Automatic Updates."),
                OCLP_WARN,
                t("自動で入らないように、「macOS アップデートをインストール」だけをオフにします。守りのデータの設定はそのままにします。",
                  "Turn off only Install macOS updates so nothing installs on its own. Leave the protection-data setting as it is."),
                SELF, [OPEN_SETTINGS,
                       t("左の一覧で「一般」を選び、「ソフトウェアアップデート」を開きます", "Choose General on the left, then Software Update"),
                       t("「自動アップデート」の右の「i」を押し、「macOS アップデートをインストール」をオフにして「完了」を押します",
                         "Click the (i) next to Automatic Updates, turn off Install macOS updates, and click Done"),
                       RECHECK],
                time=t("約1分", "About 1 min"),
                undo=t("同じ画面で、いつでもオンに戻せます", "You can turn it back on from the same screen"),
                keep=t("OCLP が新しい版に対応していることを確かめてから入れる、と決めているなら、オフのままにしておきます",
                       "If you only install new versions after checking OCLP supports them, keep it off")))
        else:
            good("update", OCLP_WARN)
        if pending:
            good("update", t("届いている更新: %s。OCLP の Mac なので、こちらからは入れることを勧めません。" % join([same(x) for x in pending])["ja"],
                             "Updates waiting: %s. On an OCLP Mac we don't suggest installing them." % join([same(x) for x in pending])["en"]))
    else:
        days = check_age(u, measured_at)
        stalled = []
        if pending:
            stalled.append(t("入っていない更新があります: %s" % join([same(x) for x in pending])["ja"],
                             "Some updates aren't installed yet: %s" % join([same(x) for x in pending])["en"]))
        if u.get("check") is False:
            stalled.append(t("更新を自動で確認する設定がオフです", "Checking for updates automatically is off"))
        elif days is not None and days > STALE_DAYS:
            stalled.append(t("最後に更新を確認したのは %d 日前です" % days, "The last check for updates was %d days ago" % days))
        if stalled:
            todo.append(finding(
                "update", YELLOW, t("Apple の更新が止まっています", "Apple updates have stalled"),
                t("。".join(x["ja"] for x in stalled) + "。", ". ".join(x["en"] for x in stalled) + "."),
                t("Apple の更新には、見つかった弱点の直しが入っています。止まったままだと、知られた弱点が残ります。",
                  "Apple's updates include fixes for known weaknesses. While they are stalled, those weaknesses stay open."),
                t("バックアップを取ってから、システム設定 → 一般 → ソフトウェアアップデート で入れます。",
                  "Make a backup first, then install them from System Settings → General → Software Update."),
                SELF, [t("Time Machine などで、バックアップを取っておきます", "Make a backup first, for example with Time Machine"),
                       OPEN_SETTINGS,
                       t("左の一覧で「一般」を選び、「ソフトウェアアップデート」を開きます", "Choose General on the left, then Software Update"),
                       t("表示された更新を入れます。再起動が必要なときは、作業を保存してから進めます",
                         "Install the updates shown. If a restart is needed, save your work first"),
                       t("「自動アップデート」の右の「i」で、「新しいアップデートがあるか確認」をオンにしておきます",
                         "Under the (i) next to Automatic Updates, keep Check for updates turned on"),
                       RECHECK],
                time=t("10分〜1時間（更新の大きさによる）", "10 min to 1 hour, depending on the update"),
                keep=t("仕事の道具が新しい版にまだ対応していないなら、対応を確かめてから入れます",
                       "If a tool you rely on doesn't support the new version yet, check that first")))
        elif days is not None:
            good("update", t("入っていない Apple の更新は、見つかりませんでした（最後の確認は %d 日前）。" % days,
                             "No Apple updates are waiting (last checked %d days ago)." % days))
    if u.get("securityData"):
        good("update", t("ウイルス対策のデータ（XProtect など）は、自動で受け取る設定です。",
                         "Malware-protection data (such as XProtect) is set to install automatically."))
    elif oclp:
        good("update", t("ウイルス対策のデータを自動で受け取る設定はオフです。OCLP の Mac では、更新を意図して止めていることがあります。"
                         "意図したものなら、そのままで構いません。",
                         "Automatic install of malware-protection data is off. OCLP Macs often turn updates off on purpose. "
                         "If that was intended, you can leave it."))
    else:
        todo.append(finding(
            "update", YELLOW, t("ウイルス対策のデータが自動で届きません", "Malware-protection data doesn't arrive automatically"),
            t("「セキュリティ対応とシステムファイルをインストール」がオフです。", "Install Security Responses and system files is off."),
            t("macOS に入っているウイルス対策（XProtect）が、新しいマルウェアを見分けるためのデータを受け取れません。",
              "macOS's built-in malware protection (XProtect) can't get the data it needs to recognise new malware."),
            t("システム設定 → 一般 → ソフトウェアアップデート → 自動アップデートの「i」→「セキュリティ対応とシステムファイルをインストール」をオン。",
              "System Settings → General → Software Update → the (i) next to Automatic Updates → turn on Install Security Responses and system files."),
            SELF, [OPEN_SETTINGS,
                   t("左の一覧で「一般」を選び、「ソフトウェアアップデート」を開きます", "Choose General on the left, then Software Update"),
                   t("「自動アップデート」の右の「i」を押し、「セキュリティ対応とシステムファイルをインストール」だけをオンにして「完了」を押します",
                     "Click the (i) next to Automatic Updates, turn on only Install Security Responses and system files, and click Done"),
                   RECHECK],
            time=t("約1分", "About 1 min"),
            undo=t("同じ画面で、いつでもオフに戻せます", "You can turn it off again on the same screen"),
            keep=t("macOS 本体のアップデートとは別の設定です。これをオンにしても、macOS の版は変わりません",
                   "This is separate from macOS upgrades. Turning it on doesn't change your macOS version")))


# --- 1.2.0: 居座り・偽装・開くだけで動く仕掛け・AI ツールの鍵と版・拡張機能 -------------------

# この印が1つでもあれば「今すぐ直す」。Apple や Google の本物の署名なら、そもそも印は付かない
AUTOSTART_RED = {"fakeApple", "fakeGoogle", "temp", "ioc", "invalidSig", "hiddenHomeFile", "downloadRun"}

FLAG_TEXT = {
    "fakeApple": t("Apple を名乗っているが、Apple の署名ではない", "uses an Apple name but isn't signed by Apple"),
    "fakeGoogle": t("Google を名乗っているが、Google の署名ではない", "uses a Google name but isn't signed by Google"),
    "temp": t("一時置き場やキャッシュから動く", "runs from a temporary or cache folder"),
    "ioc": t("マルウェアの報告にある名前", "has a name from a malware report"),
    "invalidSig": t("署名が壊れている（中身が書き換えられた）", "its signature is broken (the contents were changed)"),
    "hiddenHomeFile": t("ホームフォルダの隠しファイルから動く", "runs from a hidden file in your home folder"),
    "downloadRun": t("ネットから取ってきたものを、その場で実行する", "downloads something and runs it straight away"),
    "unsigned": t("署名がない（作り手が分からない）", "has no signature (the maker is unknown)"),
    "adhoc": t("仮の署名だけ（作り手が分からない）", "has only a makeshift signature (the maker is unknown)"),
    "hiddenDir": t("見慣れない隠しフォルダから動く", "runs from an unfamiliar hidden folder"),
    "shared": t("誰でも書ける共有フォルダ（/Users/Shared）から動く", "runs from the shared folder anyone can write to (/Users/Shared)"),
}

LINE_TEXT = {
    "downloadRun": t("ネットから取ってきて実行", "downloads and runs code"),
    "decodeRun": t("隠した文字列を戻して実行", "decodes hidden text and runs it"),
    "tempRun": t("一時置き場のものを実行", "runs something from a temporary folder"),
    "hiddenRun": t("見慣れない隠しファイルを実行", "runs an unfamiliar hidden file"),
    "osascript": t("AppleScript を実行", "runs AppleScript"),
    "background": t("裏で動き続けるものを起動", "starts something that keeps running in the background"),
}
LINE_RED = {"downloadRun", "decodeRun", "tempRun"}

MALWARE_STEPS = [
    t("Mac のパスワードや、ウォレットの復元フレーズを求める画面が出ても、入れないでください",
      "If a window asks for your Mac password or a wallet recovery phrase, don't enter it"),
    t("Wi-Fi を切るか LAN ケーブルを抜いて、ネットから外します（Mac の電源は切らずに、そのままにします）",
      "Turn off Wi-Fi or unplug the network cable (leave the Mac switched on)"),
    t("ファイルはまだ消さずに、下の「AI に頼む」か、詳しい人に見てもらいます。IPA の「情報セキュリティ安心相談窓口」にも相談できます",
      "Don't delete anything yet. Use \"Ask an AI\" below or ask an expert to look. In Japan you can also contact IPA's security consultation desk"),
    t("本物のマルウェアだと分かったら、ほかの機器から、メール・銀行・GitHub・クラウドなどのパスワードを変えます",
      "If it turns out to be malware, change the passwords for your email, bank, GitHub, cloud and so on from another device"),
]
NOT_AV = t("BB Preflight はウイルス対策ソフトの代わりではありません。見つかった痕跡を知らせるだけです",
           "BB Preflight is not antivirus software. It only reports the traces it finds")


def flags_text(flags):
    return join([FLAG_TEXT[f] for f in flags if f in FLAG_TEXT])


def listing(rows, limit=8):
    """「名前（理由）」を並べる。多いときは残りの件数だけを書く。"""
    shown = rows[:limit]
    text = join([cat_text(same(name), t("（", " ("), why, t("）", ")")) for name, why in shown])
    if len(rows) > limit:
        text = cat_text(text, t("、ほか %d 件" % (len(rows) - limit), ", and %d more" % (len(rows) - limit)))
    return text


def autostart_levels(items):
    red, yellow = [], []
    for it in items:
        fl = set(it.get("flags") or [])
        if fl & AUTOSTART_RED:
            red.append(it)
        elif fl & {"claudeJob", "disabled", "pkg", "oclp"}:
            continue  # claude を呼ぶジョブは「AI の自動実行」で扱う。OCLP 自身のものは OCLP の Mac に必要
        elif fl & {"unsigned", "adhoc", "hiddenDir", "shared"}:
            yellow.append(it)
    return red, yellow


def threat_findings(facts, todo, good):
    autostart_findings(facts.get("autostart"), todo, good, facts.get("known"))
    disguise_findings(facts.get("disguise"), facts.get("iocUpdated", ""), todo, good)
    shell_findings(facts.get("shell"), todo, good)
    repo_findings(facts.get("openToRun"), todo, good)
    aikeys_findings(facts.get("aiKeys"), todo, good)
    ext_findings(facts.get("extensions"), todo, good)
    strix_findings(facts.get("strix"), facts.get("aiPermissions"), todo, good)


def autostart_findings(a, todo, good, known=None):
    if a is None:
        return
    red, yellow = autostart_levels(a.get("items") or [])
    # known.txt で外せるのは黄色だけ。偽の名前や一時置き場など、赤の印は本人が書いても外さない
    known = set(known or [])
    mine = [it for it in yellow if it.get("label") in known]
    yellow = [it for it in yellow if it.get("label") not in known]
    known_good(good, "autostart", [it["label"] for it in mine])
    if red:
        rows = [(it["label"], flags_text(sorted(set(it["flags"]) & AUTOSTART_RED))) for it in red]
        files = join([same(it["file"]) for it in red])
        todo.append(finding(
            "autostart", RED, t("自動で起動する、怪しいものがあります", "Something suspicious starts on its own"),
            cat_text(t("Mac の起動やログインのたびに動くように登録されています: ", "These are set to run every time the Mac starts or you log in: "),
                     listing(rows), t("。登録の場所: ", ". Where they are registered: "), files),
            t("マルウェアは、Apple や Google の名前を借りてここに居座り、パスワードや鍵、ウォレットを盗み続けます。",
              "Malware often hides here under an Apple or Google name, and keeps stealing passwords, keys and wallets."),
            t("まだ消さずに、ネットから外して、詳しい人か AI に見てもらいます。", "Don't delete anything yet. Go offline and have an expert or an AI look at it."),
            HELP, MALWARE_STEPS + [NOT_AV], time=t("30分〜", "30 min or more"),
            ask_ai=t("BB Preflight が、このMacで自動で起動する怪しいものを見つけました: %s。登録の場所: %s。"
                     "それぞれの plist と、それが動かすファイルの署名（codesign -dv）と中身を調べ、マルウェアかどうかを判断してください。"
                     "ファイルの削除や launchctl での停止など、元に戻せない操作は、私に確かめてから行ってください。鍵やパスワードの値は画面に出さないでください。"
                     % (", ".join(it["label"] for it in red), files["ja"]),
                     "BB Preflight found suspicious items that start on their own on this Mac: %s. Registered in: %s. "
                     "Check each plist and the signature (codesign -dv) and contents of the file it runs, and tell me whether it is malware. "
                     "Ask me before anything that can't be undone, such as deleting files or stopping it with launchctl. Don't show any key or password values."
                     % (", ".join(it["label"] for it in red), files["en"]))))
    if yellow:
        rows = [(it["label"], flags_text(sorted(set(it["flags"]) & {"unsigned", "adhoc", "hiddenDir", "shared"}))) for it in yellow]
        todo.append(finding(
            "autostart", YELLOW, t("作り手を確かめられない自動起動が %d 個あります" % len(yellow),
                                   "%d item%s start%s on their own without a known maker" % (
                                       len(yellow), "" if len(yellow) == 1 else "s", "s" if len(yellow) == 1 else "")),
            cat_text(t("次のものが自動で動くように登録されていますが、署名から作り手が分かりません: ",
                       "These are set to run on their own, but their signature doesn't show who made them: "), listing(rows)),
            t("自分で作った仕組みや、開発の道具なら問題ありません。覚えのないものは、知らないうちに入り込んだプログラムかもしれません。",
              "If you set it up yourself, or it comes from a developer tool, that's fine. If you don't recognise it, it may be a program that got in without you knowing."),
            t("覚えのないものは、システム設定 → 一般 → ログイン項目と機能拡張 で、バックグラウンドでの実行を止めます。",
              "For any you don't recognise, stop it from running in the background in System Settings → General → Login Items & Extensions."),
            SELF, [OPEN_SETTINGS,
                   t("左の一覧で「一般」を選び、右の「ログイン項目と機能拡張」を押します",
                     "Choose General in the list on the left, then click Login Items & Extensions"),
                   t("「バックグラウンドでの実行を許可」の一覧から、上の名前に近い項目を探し、覚えのないもののスイッチをオフにします",
                     "In the \"Allow in the Background\" list, find the items that match the names above and turn off any you don't recognise"),
                   t("止めても設定ファイルは残るので、次の点検でも出ます。止めてあれば、それで大丈夫です",
                     "The setting file stays after you turn it off, so it will still appear next time. Once it's off, that's fine")],
            time=t("約5分", "About 5 min"),
            undo=t("同じスイッチをオンにすれば元に戻ります", "Turn the same switch back on to undo it"),
            keep=cat_text(t("自分で作ったものや、Homebrew などの開発の道具が入れたものなら、そのままで大丈夫です。",
                            "If you made it yourself, or a developer tool such as Homebrew added it, it's fine as it is. "), KNOWN_HINT)))
    if not red and not yellow:
        good("autostart", t("自動で起動するもの（%d 件）に、名前を偽ったものや、一時置き場から動くものはありませんでした。" % a.get("total", 0),
                            "None of the %d things that start on their own use a fake name or run from a temporary folder." % a.get("total", 0)))


def disguise_findings(d, updated, todo, good):
    if d is None:
        return
    fakes = [x for x in (d.get("fakes") or []) + (d.get("running") or []) if x.get("claim")]
    traces = [x["file"] for x in d.get("ioc") or []] + [x["file"] for x in d.get("fakes") or [] if not x.get("claim")]
    running = [x for x in d.get("running") or [] if not x.get("claim")]
    wallets = [x for x in d.get("wallets") or [] if x.get("tampered")]
    updated = d.get("iocUpdated") or updated
    if fakes:
        rows = [(x["file"], FLAG_TEXT["fake" + x["claim"].capitalize()]) for x in fakes]
        files = ", ".join(x["file"] for x in fakes)
        todo.append(finding(
            "disguise", RED, t("Apple や Google を名乗る偽のアプリがあります", "An app is posing as Apple or Google"),
            cat_text(t("Apple や Google の名前なのに、本物の署名がないものが見つかりました: ",
                       "These use an Apple or Google name, but don't carry that company's real signature: "), listing(rows)),
            t("2026 年に報告された Mac の情報窃取型マルウェアのほとんどが、こうした偽の名前で隠れています。パスワード・ブラウザのログイン・暗号資産が盗まれます。",
              "Most Mac info-stealers reported in 2026 hide behind fake names like these. They steal passwords, browser logins and crypto wallets."),
            t("まだ消さずに、ネットから外して、詳しい人か AI に見てもらいます。", "Don't delete anything yet. Go offline and have an expert or an AI look at it."),
            HELP, MALWARE_STEPS + [NOT_AV], time=t("30分〜", "30 min or more"),
            ask_ai=t("BB Preflight が、Apple や Google を名乗っているのに本物の署名がないファイルを見つけました: %s。"
                     "それぞれ codesign -dv と spctl -a -vv で署名を確かめ、どこから来たか（xattr -l の com.apple.quarantine など）と、"
                     "自動で起動する登録（~/Library/LaunchAgents など）がないかを調べ、マルウェアかどうか判断してください。"
                     "削除など元に戻せない操作は、私に確かめてから行ってください。" % files,
                     "BB Preflight found files that use an Apple or Google name without that company's real signature: %s. "
                     "For each, check the signature with codesign -dv and spctl -a -vv, find out where it came from (for example the "
                     "com.apple.quarantine attribute in xattr -l), look for anything that starts it automatically (such as ~/Library/LaunchAgents), "
                     "and tell me whether it is malware. Ask me before anything that can't be undone, such as deleting files." % files)))
    if traces:
        names = join([same(x) for x in traces[:8]])
        todo.append(finding(
            "disguise", RED, t("マルウェアの報告にある痕跡が見つかりました", "Traces from malware reports were found"),
            cat_text(t("2026 年のマルウェアの報告に出てくる名前や場所に、ファイルがあります: ",
                       "Files exist under names or places that appear in 2026 malware reports: "), names,
                     t("（ほか %d 件）" % (len(traces) - 8), " (and %d more)" % (len(traces) - 8)) if len(traces) > 8 else ""),
            t("盗んだパスワードやファイルを、まとめて送る準備をしているおそれがあります。",
              "Malware may be collecting stolen passwords and files here to send them out."),
            t("まだ消さずに、ネットから外して、詳しい人か AI に見てもらいます。", "Don't delete anything yet. Go offline and have an expert or an AI look at it."),
            HELP, MALWARE_STEPS + [NOT_AV], time=t("30分〜", "30 min or more"),
            ask_ai=t("BB Preflight が、マルウェアの報告にある名前のファイルを見つけました: %s。"
                     "中身の鍵やパスワードは画面に出さずに、いつ作られたか、何のプログラムが作ったか、自動で起動する登録がないかを調べ、"
                     "マルウェアかどうか判断してください。削除など元に戻せない操作は、私に確かめてから行ってください。" % ", ".join(traces),
                     "BB Preflight found files whose names appear in malware reports: %s. Without showing any keys or passwords inside them, "
                     "find out when they were created, which program created them, and whether anything starts them automatically, "
                     "then tell me whether this is malware. Ask me before anything that can't be undone, such as deleting files." % ", ".join(traces))))
    if wallets:
        apps = join([same(x["app"]) for x in wallets])
        todo.append(finding(
            "disguise", RED, t("ウォレットのアプリが書き換えられています", "A wallet app has been modified"),
            cat_text(t("次の暗号資産ウォレットのアプリの署名が、作り手のものではなくなっています: ",
                       "These crypto wallet apps no longer carry their maker's signature: "), apps),
            t("マルウェアがウォレットのアプリを差し替え、復元フレーズや送金先を盗むことがあります。",
              "Malware sometimes replaces wallet apps to steal recovery phrases or redirect payments."),
            t("そのアプリは開かずに、作り手の公式サイトから入れ直します。資産は、別の安全な機器で新しいウォレットに移します。",
              "Don't open the app. Reinstall it from the maker's official site, and move your funds to a new wallet from another safe device."),
            HELP, MALWARE_STEPS, time=t("1時間〜", "1 hour or more")))
    if running:
        rows = [(x["file"], flags_text(x.get("flags") or [])) for x in running]
        todo.append(finding(
            "disguise", YELLOW, t("一時置き場から、署名のないプログラムが動いています", "An unsigned program is running from a temporary folder"),
            cat_text(t("今動いているプログラムのうち、次のものは一時置き場などにあり、署名から作り手が分かりません: ",
                       "These running programs sit in a temporary folder or similar, and their signature doesn't show who made them: "), listing(rows)),
            t("自分で作ったプログラムを試しているところなら問題ありません。覚えのないものは、ターミナルに貼り付けたコマンドで入り込んだものかもしれません。",
              "If you are testing a program you built, that's fine. If you don't recognise it, it may have got in through a command pasted into Terminal."),
            t("覚えがなければ、ネットから外して、詳しい人か AI に見てもらいます。", "If you don't recognise it, go offline and have an expert or an AI look at it."),
            HELP, time=t("15分〜", "15 min or more"),
            keep=t("自分で作ったり試したりしているプログラムなら、そのままで大丈夫です",
                   "If it is a program you are building or testing, it's fine")))
    if not (fakes or traces or wallets or running):
        good("disguise", t("Apple や Google を名乗る偽のアプリや、既知の痕跡（%s 時点の一覧）は見つかりませんでした。" % (updated or "-"),
                           "No apps posing as Apple or Google, and no known traces (list as of %s), were found." % (updated or "-")))


def shell_findings(s, todo, good):
    if s is None:
        return
    red, yellow = [], []
    for f in s.get("files") or []:
        if f.get("othersCanWrite"):
            red.append((f["file"], t("本人以外も書き換えられる", "others can change it")))
        for h in f.get("hits") or []:
            kinds = h.get("kinds") or []
            row = ("%s:%d" % (f["file"], h["line"]), join([LINE_TEXT[k] for k in kinds if k in LINE_TEXT]))
            (red if set(kinds) & LINE_RED else yellow).append(row)
    for g in s.get("git") or []:
        if not g.get("hooks"):
            continue
        row = ("%s → %s" % (g["setting"], g["dir"]), cat_text(t("すべてのリポジトリで動くフック: ", "hooks that run in every repository: "),
                                                             same(", ".join(g["hooks"]))))
        (red if g.get("flags") else yellow).append(row)
    if red:
        todo.append(finding(
            "shell", RED, t("ターミナルやgitを使うたびに、怪しいものが動きます", "Something suspicious runs every time you use Terminal or git"),
            cat_text(t("次の場所に、怪しい書き込みがあります（行の中身はこのレポートに書いていません）: ",
                       "These places contain suspicious entries (the lines themselves are not shown in this report): "), listing(red)),
            t("2026 年の MacSync や PamStealer は、~/.zshrc や git の全体フックに書き込んで、消されても戻ってくるようにしていました。",
              "In 2026, MacSync and PamStealer wrote into ~/.zshrc and global git hooks so they came back even after being removed."),
            t("まだ消さずに、ネットから外して、詳しい人か AI に見てもらいます。", "Don't delete anything yet. Go offline and have an expert or an AI look at it."),
            HELP, MALWARE_STEPS + [NOT_AV], time=t("30分〜", "30 min or more"),
            ask_ai=t("BB Preflight が、シェルの起動ファイルか git の全体フックに怪しい書き込みを見つけました: %s。"
                     "その行やフックが何をするかを、鍵やパスワードの値を画面に出さずに説明し、マルウェアかどうか判断してください。"
                     "書き換える前に、変更の案を見せて私に確かめてください。" % ", ".join(r[0] for r in red),
                     "BB Preflight found suspicious entries in shell startup files or global git hooks: %s. Explain what each line or hook does "
                     "without showing any key or password values, and tell me whether it is malware. Show me the proposed change before editing anything."
                     % ", ".join(r[0] for r in red))))
    if yellow:
        todo.append(finding(
            "shell", YELLOW, t("ターミナルやgitを使うたびに動くものがあります", "Some things run every time you use Terminal or git"),
            cat_text(t("次の場所に、使うたびに動く書き込みがあります（行の中身はこのレポートに書いていません）: ",
                       "These places run something every time (the lines themselves are not shown in this report): "), listing(yellow)),
            t("自分で書いたものなら問題ありません。覚えのないものは、知らないうちに書き足されたのかもしれません。",
              "If you wrote it yourself, that's fine. If you don't recognise it, it may have been added without you knowing."),
            t("テキストエディットなどでそのファイルを開き、書かれた行を確かめます。覚えのない行は、先頭に # を付けて止めます。",
              "Open the file in a text editor and look at that line. Put # at the start of any line you don't recognise to turn it off."),
            SELF, time=t("約10分", "About 10 min"),
            undo=t("付けた # を消せば元に戻ります", "Remove the # to undo it"),
            keep=t("自分で書いた行や、自分で設定したフックなら、そのままで大丈夫です",
                   "If you wrote the line or set up the hook yourself, it's fine as it is"),
            ask_ai=t("BB Preflight が、シェルの起動ファイルか git の全体設定に、使うたびに動く書き込みを見つけました: %s。"
                     "それぞれ何をしているか、ふつうの言葉で説明してください。鍵やパスワードの値は画面に出さず、まだ何も変えないでください。"
                     % ", ".join(r[0] for r in yellow),
                     "BB Preflight found entries in shell startup files or global git settings that run every time: %s. "
                     "Explain in plain words what each one does. Don't show key or password values, and don't change anything yet."
                     % ", ".join(r[0] for r in yellow))))
    if not red and not yellow:
        good("shell", t("シェルの起動ファイル（%d 個）と git の全体設定に、怪しい書き込みはありませんでした。" % len(s.get("files") or []),
                        "No suspicious entries in your shell startup files (%d) or global git settings." % len(s.get("files") or [])))


SKILL_MARK = {
    "loader": t("隠したプログラムを戻して動かす部分", "code that unpacks and runs a hidden program"),
    "helper": t("本物には無い補助ファイル", "a helper file the real package doesn't have"),
    "start": t("読み込むだけで補助ファイルを動かす行", "a line that runs the helper as soon as the skill loads"),
}


def supply_findings(r, todo):
    """偽のスキルと、乗っ取られた Python パッケージ。npm ワームとは被害も対処も違うので、文を分ける。"""
    skills, pth = r.get("skills") or [], r.get("pth") or []
    if skills:
        files = ", ".join(x["file"] for x in skills)
        todo.append(finding(
            "repo", RED, t("偽の AI スキルの目印があります", "An AI skill matches a known fake"),
            cat_text(t("次のスキルが、2026 年 12 月に報告された偽のスキル（LeaderboardCoup）の目印と一致しました: ",
                       "These skills match the fake skills reported in December 2026 (LeaderboardCoup): "),
                     listing([(x["file"], join([SKILL_MARK[m] for m in x["marks"]])) for x in skills])),
            t("スキルの一覧サイト skills.sh で、人気があるように見せて配られていました。AI がスキルを使うと、付属のプログラムが動きます。"
              "Snyk の調査では、Mac ではファイルや鍵は盗まれませんが、12 月 21 日以降の版は、Mac の名前やユーザー名などを外へ送ります。Windows では情報を盗むプログラムが動きます。",
              "They were made to look popular on the skills.sh directory. When an AI uses the skill, a bundled program runs. According to Snyk, on a Mac it doesn't steal files or keys, "
              "but versions from December 21 on send out details such as the Mac's name and your user name. On Windows it runs an information stealer."),
            t("そのスキルを使うのをやめて、スキルのフォルダをゴミ箱に入れます。同じスキルを Windows でも使っていたら、その PC に保存していたパスワードと鍵は、別の機器から変えます。",
              "Stop using the skill and move its folder to the Trash. If you also used it on Windows, change the passwords and keys saved on that PC from another device."),
            HELP, [t("動いている AI エージェント（Claude Code・Cursor・Codex など）を終了します", "Quit any running AI agent (Claude Code, Cursor, Codex and so on)"),
                   t("Finder で上のスキルのフォルダを開き、自分で入れたものか確かめます", "In Finder, open the skill folders listed above and check whether you installed them"),
                   t("スキルのフォルダごとゴミ箱に入れます。.claude・.agents・.cursor などに同じ名前のフォルダがあれば、それも入れます",
                     "Move the whole skill folder to the Trash. If the same name exists under .claude, .agents and .cursor, move each of them"),
                   t("同じ配布元から入れたほかのスキルも、使うのをやめます", "Stop using other skills from the same source too"),
                   RECHECK, NOT_AV],
            time=t("約15分", "About 15 min"),
            undo=t("ゴミ箱を空にする前なら、フォルダを元の場所に戻せます", "You can put the folder back until you empty the Trash"),
            ask_ai=t("BB Preflight が、偽の AI スキル（LeaderboardCoup）の目印に一致するフォルダを見つけました: %s。これらのスキルを使わず、中のファイルを実行しないでください。"
                     "ファイルを読むだけで、どの配布元からいつ入ったか、ほかの場所に同じスキルがないかを調べてください。"
                     "動いた後は補助ファイルが無害な中身に置き換わるので、中身が無害に見えても安全とは判断しないでください。削除は私に確かめてから行ってください。" % files,
                     "BB Preflight found folders that match a known fake AI skill (LeaderboardCoup): %s. Don't use these skills or run any file in them. "
                     "By reading only, find where they came from, when they arrived, and whether the same skill exists elsewhere. "
                     "After it runs, the helper file is replaced with a harmless copy, so don't conclude it's safe because the contents look harmless. Ask me before deleting anything." % files)))
    if pth:
        files = ", ".join(x["file"] for x in pth)
        todo.append(finding(
            "repo", RED, t("乗っ取られた Python パッケージが入っています", "A hijacked Python package is installed"),
            cat_text(t("鍵を盗むプログラムを動かすファイルが見つかりました: ", "Files that start a key-stealing program were found: "),
                     listing([(x["file"], same(x["package"])) for x in pth])),
            t("2026 年 11 月 17 日に、Microsoft の agent-framework の偽の版（1.26.1 と 1.26.2）が配られました。入っていると、その環境の Python を起動するたびに、鍵や設定ファイルの中身が外へ送られます。",
              "On November 17, 2026, hijacked versions (1.26.1 and 1.26.2) of Microsoft's agent-framework were published. Once installed, keys and settings are sent out every time that environment's Python starts."),
            t("その環境の Python を起動せずに、見つかったファイルを取り除きます。この Mac から読めた鍵は漏れたものとして、作り直します。",
              "Remove the files without starting that environment's Python. Treat every key readable on this Mac as leaked, and replace it."),
            HELP, [t("その環境の python や pip を動かさないでください。pip uninstall でも Python が起動し、盗むプログラムが動きます",
                     "Don't run python or pip in that environment. Even pip uninstall starts Python and runs the stealer"),
                   t("AI エージェントや、その環境を使っているアプリ・サーバーを終了します", "Quit AI agents and any app or server that uses that environment"),
                   t("venv なら環境のフォルダごと、それ以外なら上の .pth ファイルを、Finder でゴミ箱に入れます",
                     "In Finder, move the whole environment folder to the Trash if it's a venv, or the .pth files above if it isn't"),
                   t("GitHub・クラウド・AI の API キーなど、この Mac にあった鍵を無効にして作り直します", "Revoke and replace the keys kept on this Mac, such as GitHub, cloud and AI API keys"),
                   t("入れ直すときは、Elastic が問題ないとしている 1.26.0 を指定します", "If you reinstall it, pin version 1.26.0, which Elastic lists as clean"),
                   RECHECK, NOT_AV],
            time=t("1時間〜", "1 hour or more"),
            ask_ai=t("BB Preflight が、乗っ取られた Python パッケージ agent-framework のファイルを見つけました: %s。この環境の python・pip・uv run を絶対に起動しないでください（起動するだけで鍵が送られます）。"
                     "Python を使わずにファイルを読むだけで、どのプロジェクトのものか、いつ入ったか、ほかの環境にもないかを調べ、作り直すべき鍵の種類と場所を一覧にしてください。"
                     "鍵の値は画面に出さず、削除や鍵の作り直しは私に確かめてから行ってください。" % files,
                     "BB Preflight found files from the hijacked Python package agent-framework: %s. Never start python, pip or uv run in this environment (starting it is enough to send keys out). "
                     "Without using Python, read the files to find which project they belong to, when they arrived and whether other environments have them, and list the kinds and locations of keys to replace. "
                     "Don't show key values, and ask me before deleting files or replacing keys." % files)))
    return bool(skills or pth)


def repo_findings(r, todo, good):
    if r is None:
        return
    supply = supply_findings(r, todo)
    red = [(x["file"], t("ワームが置くファイルの名前", "a file name used by an npm worm")) for x in r.get("ioc") or []]
    red += [(x["file"], t("人の目に見えない指示", "instructions hidden from human eyes")) for x in r.get("hidden") or [] if "tags" in x["kinds"]]
    yellow = [(x["file"], cat_text(t("フック: ", "hooks: "), same(", ".join(x["events"])))) for x in r.get("hooks") or []]
    yellow += [(x["file"], t("フォルダを開くと動くタスク", "a task that runs when the folder opens")) for x in r.get("tasks") or []]
    yellow += [(x["file"], t("見えない文字や向きを変える文字", "invisible or direction-changing characters"))
               for x in r.get("hidden") or [] if "tags" not in x["kinds"]]
    if red:
        files = ", ".join(x[0] for x in red)
        todo.append(finding(
            "repo", RED, t("開くだけで動く、ワームの仕掛けがあります", "A worm's trap that runs when a folder opens"),
            cat_text(t("次のファイルが見つかりました: ", "These were found: "), listing(red)),
            t("2026 年の npm ワーム（Mini Shai-Hulud 系）は、AI エージェントやエディタでフォルダを開くだけで動き、GitHub や npm、クラウドの鍵を盗んで、ほかのリポジトリにも広がりました。npm install をしなくても動きます。",
              "In 2026, npm worms (the Mini Shai-Hulud family) ran as soon as a folder was opened in an AI agent or editor, stole GitHub, npm and cloud keys, "
              "and spread to other repositories. They run even without npm install."),
            t("そのフォルダを AI エージェントやエディタで開かずに、詳しい人か AI に、ほかの場所から見てもらいます。鍵は作り直します。",
              "Don't open that folder in an AI agent or editor. Have an expert or an AI look at it from elsewhere, and replace your keys."),
            HELP, [t("そのフォルダを Claude Code・Cursor・VS Code などで開かないでください", "Don't open that folder in Claude Code, Cursor, VS Code or similar")]
            + MALWARE_STEPS[1:] + [NOT_AV], time=t("1時間〜", "1 hour or more"),
            ask_ai=t("BB Preflight が、開くだけで動くワームの仕掛けらしいファイルを見つけました: %s。そのフォルダではなく、ホームフォルダから作業してください。"
                     "ファイルの中身を実行せずに読んで、何をするものか、git の履歴でいつ入ったかを調べてください。"
                     "鍵の値は画面に出さず、削除や鍵の作り直しは私に確かめてから行ってください。" % files,
                     "BB Preflight found files that look like a worm's open-to-run trap: %s. Work from my home folder, not from inside that folder. "
                     "Read the files without running them, explain what they do, and use git history to find when they arrived. "
                     "Don't show key values, and ask me before deleting files or replacing keys." % files)))
    if yellow:
        todo.append(finding(
            "repo", YELLOW, t("フォルダを開くと自動で動く設定があります", "Some folders run things automatically when opened"),
            cat_text(t("次のプロジェクトに、開いたときや AI の作業中に自動で動く設定があります: ",
                       "These projects have settings that run things when opened or while an AI is working: "), listing(yellow)),
            t("自分で入れた設定なら問題ありません。人から受け取ったリポジトリや、ダウンロードしたプロジェクトに入っていたなら、ワームの仕掛けかもしれません。",
              "If you added them yourself, that's fine. If they came in a repository someone sent you or a project you downloaded, they may be a worm's trap."),
            t("そのファイルを開いて、自分で入れた設定か確かめます。覚えのないものは、そのフォルダを AI エージェントやエディタで開く前に消します。",
              "Open the file and check that you added it. If you don't recognise it, remove it before opening the folder in an AI agent or editor."),
            SELF, time=t("約10分", "About 10 min"),
            keep=t("自分で作ったフックやタスクなら、そのままで大丈夫です", "If you made the hooks or tasks yourself, they're fine as they are"),
            ask_ai=t("BB Preflight が、フォルダを開くと自動で動く設定を見つけました: %s。それぞれ、何を実行するのか、"
                     "git の履歴でいつ・誰が入れたのかを、実行せずに調べて説明してください。まだ何も変えないでください。" % ", ".join(x[0] for x in yellow),
                     "BB Preflight found settings that run things when a folder opens: %s. Without running anything, explain what each one runs, "
                     "and use git history to find when and by whom it was added. Don't change anything yet." % ", ".join(x[0] for x in yellow))))
    if not red and not yellow and not supply:
        good("repo", t("走査範囲のプロジェクトと AI のメモリ・指示ファイルに、開くだけで動く仕掛けや、AI への見えない指示はありませんでした。",
                       "No open-to-run traps or hidden AI instructions were found in the projects we checked, or in your AI memory and instruction files."))
    if not supply and "skills" in r:
        good("repo", t("AI のスキル %d 個と Python の環境 %d か所に、報告済みの偽スキル（LeaderboardCoup）と乗っ取られた agent-framework の目印はありませんでした。"
                       "照らし合わせたのはこの2件だけで、過去に動いたことがないという証明にはなりません。" % (r.get("skillCount") or 0, r.get("pythonCount") or 0),
                       "None of your %d AI skills or %d Python environments match the reported fake skills (LeaderboardCoup) or the hijacked agent-framework. "
                       "Only these two were checked, and this doesn't prove that they never ran." % (r.get("skillCount") or 0, r.get("pythonCount") or 0)))


CRED_NAME = {"git": "Git", "npm": "npm", "gh": "GitHub CLI", "docker": "Docker", "netrc": ".netrc", "pypi": "PyPI",
             "aws": "AWS", "codex": "Codex", "gemini": "Gemini CLI", "copilot": "GitHub Copilot", "claude": "Claude Code",
             "strix": "Strix", "strix-cloud": "Strix Cloud"}
PLAIN_FIX = {
    "git": t("git config --global credential.helper osxkeychain にして、~/.git-credentials を消します",
             "Run git config --global credential.helper osxkeychain, then delete ~/.git-credentials"),
    "npm": t("~/.npmrc の _authToken を消し、npm login でやり直すか、${NPM_TOKEN} のように環境変数から読む形にします",
             "Remove _authToken from ~/.npmrc and log in again with npm login, or read it from an environment variable like ${NPM_TOKEN}"),
    "gh": t("gh auth logout のあと gh auth login でやり直すと、キーチェーンに保存されます",
            "Run gh auth logout, then gh auth login, so the token is stored in Keychain"),
    "docker": t("~/.docker/config.json に \"credsStore\": \"osxkeychain\" を入れて、docker login をやり直します",
                "Add \"credsStore\": \"osxkeychain\" to ~/.docker/config.json and run docker login again"),
    "netrc": t("~/.netrc のパスワードは、パスワード管理アプリかキーチェーンに移します", "Move the passwords in ~/.netrc to a password manager or Keychain"),
    "pypi": t("~/.pypirc のパスワードを消し、keyring を使う形にします", "Remove the password from ~/.pypirc and use keyring instead"),
    "strix": t("~/.strix/cli-config.json から LLM_API_KEY の行を消し、鍵はキーチェーンに入れて、使うときだけ "
               "LLM_API_KEY=$(security find-generic-password -s strix-llm -w) strix … の形で渡します",
               "Remove the LLM_API_KEY line from ~/.strix/cli-config.json, keep the key in Keychain, and pass it only when you run it, "
               "like LLM_API_KEY=$(security find-generic-password -s strix-llm -w) strix …"),
}


def aikeys_findings(k, todo, good):
    if not k or not any(k.get(x) for x in ("credFiles", "mcp", "cli", "sandbox")):
        return
    creds = k.get("credFiles") or []
    # 鍵を入れるための置き場所（plain が None）か、平文の鍵が見つかったものだけ。鍵の無い設定ファイルは読めても困らない
    open_files = [c for c in creds if c.get("private") is False and c.get("plain") is not False]
    plain = [c for c in creds if c.get("plain") and c.get("private") is not False and c["kind"] in PLAIN_FIX]
    mcp = k.get("mcp") or []
    mcp_keys = [m for m in mcp if m.get("secretValues")]
    mcp_http = [m for m in mcp if m.get("insecureUrl")]
    old = [c for c in k.get("cli") or [] if c.get("old")]
    if open_files:
        files = join([same(c["file"]) for c in open_files])
        todo.append(finding(
            "aikeys", RED, t("鍵のファイルが、ほかのユーザーやアプリからも読めます", "Key files can be read by other users and apps"),
            cat_text(t("次のファイルは、AI ツールや開発の道具の鍵を入れる場所ですが、本人以外も読める設定です: ",
                       "These files hold keys for AI or developer tools, but people other than you can read them: "), files),
            t("npm ワームなどは、まさにこうしたファイルを読んで鍵を盗みます。",
              "npm worms and similar malware read exactly these files to steal keys."),
            t("ターミナルで chmod 600 ファイル名 を実行して、本人だけが読めるようにします。",
              "Run chmod 600 <file> in Terminal so only you can read it."),
            SELF, [t("「アプリケーション」→「ユーティリティ」から「ターミナル」を開きます", "Open Terminal from Applications → Utilities"),
                   t("chmod 600 %s と入力して return を押します" % " ".join(c["file"] for c in open_files),
                     "Type chmod 600 %s and press return" % " ".join(c["file"] for c in open_files)),
                   RECHECK],
            time=t("約1分", "About 1 min"),
            undo=t("chmod 644 ファイル名 で元に戻ります（戻す理由はふつうありません）", "chmod 644 <file> undoes it (there is usually no reason to)")))
    if plain or mcp_keys:
        rows = [(c["file"], cat_text(same(CRED_NAME.get(c["kind"], c["kind"])), t(" の鍵が平文", " key in plain text"))) for c in plain]
        rows += [("%s（%s）" % (m["name"], m["app"]), t("MCP の設定に鍵が直接", "key written straight into the MCP settings")) for m in mcp_keys]
        steps = [PLAIN_FIX[c["kind"]] for c in plain]
        if mcp_keys:
            steps.append(t("MCP の設定の env に書いた鍵は、キーチェーンや環境変数から読む形にします（例: \"${GITHUB_TOKEN}\"）",
                           "For keys in an MCP server's env settings, read them from Keychain or an environment variable instead (for example \"${GITHUB_TOKEN}\")"))
        todo.append(finding(
            "aikeys", YELLOW, t("AI ツールや開発の道具の鍵が、平文で置かれています", "Keys for AI and developer tools are stored in plain text"),
            cat_text(t("次の場所に、鍵がそのまま書かれています（鍵の値はこのレポートに書いていません）: ",
                       "Keys are written as they are in these places (the values are not shown in this report): "), listing(rows)),
            t("2026 年の npm ワームや情報窃取型マルウェアは、こうした設定ファイルを真っ先に読みます。MCP の設定から漏れた鍵も多く報告されています。",
              "In 2026, npm worms and info-stealers went straight for these settings files. Many keys have also leaked from MCP settings."),
            steps[0], SELF, steps + [RECHECK], time=t("約15分", "About 15 min"),
            keep=t("本人しか読めない設定で、AI に怪しいものを読ませないなら、すぐ危ないわけではありません",
                   "If only you can read it and your AI never reads untrusted content, it's not an urgent danger"),
            ask_ai=t("BB Preflight が、次の場所に平文の鍵を見つけました: %s。鍵の値は画面に出さずに、キーチェーンや環境変数から読む形に変える手順を、"
                     "私の環境に合わせて案内してください。書き換える前に、変更の案を見せて私に確かめてください。" % ", ".join(r[0] for r in rows),
                     "BB Preflight found plain-text keys in: %s. Without showing the key values, walk me through moving them to Keychain or environment "
                     "variables for my setup. Show me the proposed change before editing anything." % ", ".join(r[0] for r in rows))))
    if mcp_http:
        names = join([paren(m["name"], m["app"]) for m in mcp_http])
        todo.append(finding(
            "aikeys", YELLOW, t("暗号化されていない通信の MCP があります", "An MCP server uses an unencrypted connection"),
            cat_text(t("次の MCP サーバーは、インターネットの先に http（暗号化なし）でつながっています: ",
                       "These MCP servers connect over the internet with plain http (no encryption): "), names),
            t("通り道で中身やトークンを読まれたり、返事を書き換えられて AI に悪い指示を入れられたりします。",
              "Anyone along the way can read the traffic and tokens, or change the replies to slip bad instructions to your AI."),
            t("その MCP の URL を https に変えます。https に対応していないサーバーは使わないようにします。",
              "Change that MCP server's URL to https. Stop using servers that don't support https."),
            SELF, time=t("約5分", "About 5 min")))
    sb = k.get("sandbox") or []
    sb_red = [x for x in sb if "neverAsk" in x["kinds"]]
    sb_yel = [x for x in sb if "neverAsk" not in x["kinds"] and "dangerFull" in x["kinds"]]
    sb_wide = [x for x in sb if "wideRoots" in x["kinds"]]
    if sb_red:
        where = join([same(x["file"]) for x in sb_red])
        todo.append(finding(
            "aikeys", RED, t("Codex が、囲いも確認もなしで何でも実行できる設定です", "Codex can run anything with no sandbox and no confirmation"),
            cat_text(t("Codex の設定で、サンドボックス（作業範囲の囲い）を外し（danger-full-access）、確認も省く（approval_policy = never）指定があります: ",
                       "Codex is set to turn off the sandbox (danger-full-access) and skip confirmations (approval_policy = never): "), where),
            t("読み込んだ Web ページやファイルに悪い指示が仕込まれていると（プロンプトインジェクション）、AI がファイルを消したり鍵を外へ送ったりしても、囲いも確認も止めてくれません。",
              "If a web page or file the AI reads contains hidden instructions (prompt injection), neither a sandbox nor a confirmation will stop it "
              "from deleting files or sending your keys out."),
            t("設定ファイルで sandbox_mode を workspace-write に、approval_policy を on-request に戻します。",
              "In the settings file, set sandbox_mode back to workspace-write and approval_policy to on-request."),
            SELF, time=t("約5分", "About 5 min"),
            undo=t("書き換える前の値を控えておけば、いつでも戻せます", "Note the old values first and you can restore them any time"),
            ask_ai=t("Codex の設定（%s）で、サンドボックスを外し、確認も省く指定になっています。作業に必要な範囲だけを許す設定の案を出してください。"
                     "書き換える前に、変更の案を見せて私に確かめてください。" % where["ja"],
                     "My Codex settings (%s) turn off the sandbox and skip confirmations. Propose a setup that allows only the folders I need. "
                     "Show me the change before editing anything." % where["en"])))
    if sb_yel or sb_wide:
        parts = []
        if sb_yel:
            parts.append(cat_text(t("サンドボックスを外す指定（danger-full-access）: ", "sandbox turned off (danger-full-access): "), join([same(x["file"]) for x in sb_yel])))
        if sb_wide:
            parts.append(cat_text(t("書き込める場所がホーム全体など広すぎる指定: ", "writable folders that are too broad (such as your whole home folder): "),
                                  join([same(x["file"]) for x in sb_wide])))
        todo.append(finding(
            "aikeys", YELLOW, t("Codex の囲いが、広く開いています", "Codex's sandbox is wide open"),
            cat_text(t("Codex の設定に、次の指定があります。", "Your Codex settings have: "), join(parts) if len(parts) > 1 else parts[0], t("", ".")),
            t("AI が悪い指示を読み込んだとき、作業フォルダの外のファイルまで書き換えられます。確認が入る設定なら、まだ止められます。",
              "If the AI reads bad instructions, it can change files outside your work folder. If confirmations are still on, you can still stop it."),
            t("sandbox_mode を workspace-write にし、writable_roots は作業用のフォルダだけにします。",
              "Set sandbox_mode to workspace-write and limit writable_roots to your work folders."),
            SELF, time=t("約5分", "About 5 min"),
            keep=t("信頼できる作業だけに使い、そのつど確認している設定なら、すぐ危ないわけではありません",
                   "If you only use it for trusted work and still confirm each step, it is not an urgent danger")))
    if old:
        rows = [(c["name"], t("%s（%s より前の版に既知の脆弱性 %s）" % (c["version"], c["fixed"], c["cve"]),
                              "%s (versions before %s have known flaw %s)" % (c["version"], c["fixed"], c["cve"]))) for c in old]
        todo.append(finding(
            "aikeys", YELLOW, t("AI ツールに、直った版があります", "A fixed version of an AI tool is available"),
            cat_text(t("次の AI ツールは、既知の脆弱性が直る前の版です: ", "These AI tools are older than the version that fixes a known flaw: "), listing(rows)),
            t("悪いリポジトリや設定を開いたとき、確認なしでコマンドを動かされたり、鍵を外へ送られたりするおそれがあります。",
              "Opening a malicious repository or settings file could make the tool run commands without asking, or send your keys out."),
            t("その AI ツールを最新の版にします（macOS 本体のアップデートとは別です）。",
              "Update that AI tool to the latest version (this is separate from macOS updates)."),
            SELF, time=t("約5分", "About 5 min"),
            keep=t("macOS の版は変わりません。AI ツールだけの更新です", "This doesn't change your macOS version. Only the AI tool is updated")))
    if not (open_files or plain or mcp_keys or mcp_http or old or sb_red or sb_yel or sb_wide):
        unp = len([m for m in mcp if m.get("unpinned")])
        extra = t("（版を固定せずに毎回取ってくる MCP が %d 個あります。気になるなら版を固定します）" % unp,
                  " (%d MCP server%s fetch%s the latest version every time; pin the version if that worries you)" % (
                      unp, "" if unp == 1 else "s", "es" if unp == 1 else "")) if unp else t("", "")
        good("aikeys", cat_text(t("AI ツールや開発の道具の鍵の置き方、MCP の設定、AI ツールの版に、気になるものはありませんでした。",
                                  "Nothing worrying in how AI and developer tool keys are stored, in MCP settings, or in AI tool versions."), extra))


def ext_findings(e, todo, good):
    if not e:
        return
    items = e.get("items") or []
    bad = [x for x in items if x.get("bad")]
    side = [x for x in items if not x.get("bad")]
    if bad:
        names = join([paren(x["name"], x["browser"]) for x in bad])
        todo.append(finding(
            "ext", RED, t("AI の会話を盗むと報告された拡張機能が入っています", "An extension reported to steal AI chats is installed"),
            cat_text(t("次の拡張機能は、AI との会話を外へ送ると報告されたものです: ", "These extensions were reported to send your AI chats out: "), names),
            t("ChatGPT や Claude などとの会話の中身、そこに貼った鍵や仕事の情報が、知らない人に送られます。",
              "The contents of your chats with ChatGPT, Claude and others, including keys or work details you pasted, go to strangers."),
            t("ブラウザの拡張機能の管理画面（chrome://extensions など）で、その拡張機能を削除します。会話に貼ったことのある鍵は作り直します。",
              "Remove the extension in your browser's extension page (such as chrome://extensions). Replace any keys you ever pasted into a chat."),
            SELF, time=t("約10分", "About 10 min")))
    if side:
        rows = [(x["name"], cat_text(same(x["browser"]), t("・ストアの外から", ", not from the store"))) for x in side]
        todo.append(finding(
            "ext", YELLOW, t("ストアの外から入った拡張機能があります", "Some extensions didn't come from the store"),
            cat_text(t("次の拡張機能は、ブラウザの公式ストア以外から入っています: ", "These extensions came from somewhere other than the browser's store: "),
                     listing(rows)),
            t("マルウェアは、ブラウザに自分の拡張機能を入れて、ログインやウォレットを盗むことがあります。",
              "Malware sometimes adds its own browser extension to steal logins and wallets."),
            t("拡張機能の管理画面で、覚えのないものを削除します。", "Remove any you don't recognise in the browser's extension page."),
            SELF, time=t("約5分", "About 5 min"),
            keep=t("自分で作った拡張機能や、会社が入れたものなら、そのままで大丈夫です",
                   "Extensions you built yourself, or ones your company installed, are fine")))
    if not items:
        good("ext", t("ブラウザ（%s）の拡張機能 %d 個は、すべて公式ストアから入ったもので、既知の悪いものはありませんでした。" % (
            "・".join(e.get("browsers") or []), e.get("total", 0)),
            "All %d extensions in your browser%s (%s) came from the official store, and none are known to be bad." % (
                e.get("total", 0), "" if len(e.get("browsers") or []) == 1 else "s", ", ".join(e.get("browsers") or []))))


# 構成図の3列: だれが → 入口（このMac・サイト・AI）→ その先（データ・外部サービス・鍵）
DIAGRAM_COL = {"USER": 0, "SMARTPHONE": 0,
               "PC": 1, "FRONT_END_SERVER": 1, "PROCESS": 1, "AGENT": 1}
OUTSIDERS = ("n-lan-other", "n-internet")  # 本人以外がつないでくる起点


# 構成図のラベルは評価エンジン向けに日本語で作っている。ツールが付けた部分だけを英語に置き換える
# （台帳に自分で書いた名前は、そのまま残る）
LABEL_EN = [
    (r"^本人$", "You"),
    (r"^このMac", "This Mac"),
    (r"（ファイアウォール: 有効）", " (firewall on)"), (r"（ファイアウォール: 無効）", " (firewall off)"),
    (r"^同じLAN上の他の機器・来訪者$", "Other devices and visitors on the LAN"),
    (r"^本人の端末（Tailscale 経由）$", "Your devices (via Tailscale)"),
    (r"^インターネット上の利用者・第三者$", "People on the internet"),
    (r"随時変わるポート", "changing port"),
    (r"（127\.0\.0\.1のみ）", " (127.0.0.1 only)"), (r"（Tailscale のみ）", " (Tailscale only)"),
    (r"（全インターフェース）", " (all interfaces)"),
    (r"^解約済みのはずの入口が応答: ", "Retired but still answers: "),
    (r"^Claude Code（このMac・プラグイン (\d+) 個）", r"Claude Code (this Mac, \1 plugins)"),
    (r"^ローカル MCP: ", "Local MCP: "),
    (r"（送信・書き込み可）", " (can send and write)"),
    (r"^定期ジョブ: ", "Scheduled job: "),
    (r"^平文の鍵の疑い: (.*)（(.*)）$", r"Possible plain-text key: \1 (\2)"),
    (r"（root 所有・名前不明）", "(root-owned, name unknown)"),
    (r"（名前不明）", "(unknown name)"),
]
# 台帳の名前を置き換えたあとに、残った全角の括弧などをそろえる
LABEL_EN_LAST = [(r"（例）", " (example)"), (r"（(.*?)）", r" (\1)")]


STRIX_RULES = t("Strix は、向けた相手に本当に攻撃を試す道具です。調べてよいのは自分のものか、書面で許可をもらったものだけです。"
                "本番のサイトに向けると、本物のメールが送られたりデータが書き込まれたりします。"
                "手元のフォルダは書き換えられる形でつながるので、渡すのは複製にします。",
                "Strix really attacks whatever you point it at. Only test things you own or have written permission to test. "
                "Pointed at a live site, it can send real emails and write real data. "
                "It mounts local folders so they can be changed, so give it a copy.")


STRIX_GUIDE = "https://github.com/infosat2000/preflight/blob/main/docs/strix-guide.md"


SANDBOX_GUIDE = "https://code.claude.com/docs/en/sandbox-setup"


def next_steps(facts):
    """このMacの問題ではないが、使っている人の役に立つ次の一歩（任意）。赤・黄の数や総合判定には入れない。
    自分の公開サイトを台帳に書いていて、Strix の結果がまだないとき、自分のアプリの穴を AI に探してもらう方法を案内する。"""
    res = []
    s = facts.get("strix")
    if facts.get("urls") and not (s and s.get("projects")):
        res.append({
            "cat": "strix", "level": "next", "effort": HELP, "link": STRIX_GUIDE,
            "title": t("自分のアプリの穴を、AI に探してもらう（Strix）", "Have an AI look for holes in your own app (Strix)"),
            "what": t("この点検は Mac の戸締まりを見るもので、自分で作ったアプリの中の穴（番号を1つ変えると他人の予約が見える、など）は見ていません。"
                      "公開しているサイトがあるなら、無料公開の AI ペンテスト道具 Strix で、その穴を探せます。",
                      "This check looks at how your Mac is locked down. It does not look for holes inside apps you built (like seeing someone else's "
                      "booking by changing one number). If you run public sites, the free, open-source AI pentesting tool Strix can look for those holes."),
            "why": t("ログインがあっても他人の情報が見える、といった穴は、画面の上では普通に動くので気づけません。こうしたアクセス制御の不備は、OWASP Top 10 の 2025 年版で1位です。",
                     "A hole like seeing other people's data despite a login works normally on screen, so you won't notice it. "
                     "Broken access control like this is number one in the 2025 OWASP Top 10."),
            "how": t("説明を読み、自分のアプリの複製に、quick モード・予算の上限つきで試します。終わったら BB Preflight をもう一度開くと、結果を読んで、途中で止まっていないかを確かめます。",
                     "Read the guide, then try it on a copy of your app in quick mode with a budget cap. Open BB Preflight again afterwards: "
                     "it reads the results and checks whether the scan stopped early."),
            "steps": [
                t("下の「詳しい説明を読む」で、先に決めておく3つのこと（自分のものだけ・複製で・quick と上限）を読みます",
                  "Read the three things to decide first in the guide below (only your own apps, work on a copy, quick mode with a cap)"),
                t("試すアプリのフォルダを、~/strix-sandbox などに複製します。本番の鍵は置きません",
                  "Copy the app folder to somewhere like ~/strix-sandbox. Don't keep production keys there"),
                t("説明の手順どおりに Strix を版を固定して入れ、AI の鍵はキーチェーンに入れます",
                  "Install Strix with a pinned version as the guide shows, and keep the AI key in Keychain"),
                t("quick モード・上限3ドルで1回走らせます（指定しないと 1〜4 時間の deep になります）",
                  "Run it once in quick mode with a $3 cap (without these it runs the 1-4 hour deep mode)"),
                t("台帳の secretScanRoots に ~/strix-sandbox を足してから、BB Preflight をもう一度開きます",
                  "Add ~/strix-sandbox to secretScanRoots in the inventory, then open BB Preflight again"),
            ],
            "time": t("約1時間（初回）", "About 1 hour (first time)"),
            "keep": t("自分しか使わないもの、まだ公開していないもの、他人の情報を扱わないサイトなら、急ぐ必要はありません",
                      "No rush if it's only for you, not yet public, or doesn't handle other people's data"),
            "askAi": t("自分で作ったアプリの穴を、Strix で調べたいです。次の説明を読んでください: %s 。"
                       "その説明の「先に決めておく3つのこと」を守り、私のアプリの複製を作るところから、一つずつ進めてください。"
                       "何かを入れる・実行する前に、コマンドを見せて私に確かめてください。本番のサイトやほかのフォルダには向けず、"
                       "鍵は画面やファイルに出さないでください。" % STRIX_GUIDE,
                       "I want to check an app I built for holes with Strix. Please read this guide: %s . "
                       "Follow its three rules and walk me through it step by step, starting with making a copy of my app. "
                       "Show me each command and ask me before installing or running anything. Never point it at a live site or other folders, "
                       "and never show keys on screen or write them to files." % STRIX_GUIDE),
        })
    ap = facts.get("aiPermissions") or {}
    if ap.get("readDeny") and ap.get("sandbox") is False:
        res.append({
            "cat": "aiperm", "level": "next", "effort": SELF, "link": SANDBOX_GUIDE,
            "title": t("AI に読ませないファイルの指定を、サンドボックスで補う（任意）", "Back up your \"don't read\" rules with the sandbox (optional)"),
            "what": t("Claude Code に、読ませないファイルの指定（Read の deny）があります。サンドボックスを有効にする設定は、読んだ設定ファイルの中にはありませんでした。",
                      "Claude Code has rules for files it must not read (Read deny rules). None of the settings files we read turn the sandbox on."),
            "why": t("公式の説明では、この指定は Claude のファイル読み取りと、cat や head など見分けられるコマンドに効きます。"
                     "フォルダごとの grep や、自分でファイルを開く Python・Node のプログラムには効きません。サンドボックスを有効にすると、そうしたコマンドにも同じ指定が効きます。",
                     "According to the official docs, these rules cover Claude's own file reading and commands it recognizes, such as cat and head. "
                     "They do not cover a recursive grep, or Python and Node programs that open files themselves. With the sandbox on, the same rules apply to those too."),
            "how": t("Claude Code で /sandbox を開き、サンドボックスを有効にします。", "Open /sandbox in Claude Code and turn the sandbox on."),
            "time": t("約5分", "About 5 min"),
            "keep": t("サンドボックスの中では動かないコマンドもあります。困ったら、同じ画面でいつでも戻せます",
                      "Some commands don't work inside the sandbox. You can turn it off again from the same screen"),
            "askAi": t("Claude Code のサンドボックスを有効にしたいです。次の公式の説明を読み、私のふだんの作業で動かなくなりそうなコマンドを先に教えてください: %s 。"
                       "サンドボックスの外での再試行を切る設定についても説明してください。設定ファイルを書き換える前に、変更の案を見せて私に確かめてください。" % SANDBOX_GUIDE,
                       "I want to turn on the Claude Code sandbox. Read the official guide and tell me first which of my usual commands may stop working: %s . "
                       "Also explain the setting that turns off retries outside the sandbox. Show me the proposed change before editing any settings file." % SANDBOX_GUIDE),
        })
    if facts.get("urls"):
        res.append({
            "cat": "appcode", "level": "next", "effort": HELP,
            "title": t("自分のアプリのコードを、AI に読んで点検してもらう（任意）", "Have an AI read your own app's code for common mistakes (optional)"),
            "what": t("この点検は Mac の戸締まりを見るもので、自分で作ったアプリのコードの中身は読んでいません。公開しているサイトがあるなら、"
                      "コードを AI に読ませて、次の3つの型の書き間違いがないかを調べてもらえます。測った結果ではなく、あくまで見直しの依頼です。",
                      "This check looks at how your Mac is locked down. It does not read the code inside apps you built. If you run public sites, "
                      "you can ask an AI to read the code for three kinds of common mistakes. It is a request to review, not a measured result."),
            "why": t("画面の上では普通に動くので、書き間違いに気づけません。"
                     "1. 他人のデータが見えてしまう（IDを変えると他人の予約が見える、データベースの行ごとの制限がない）。"
                     "2. 入力欄やURLからの攻撃（SQL・画面・コマンド・ファイルの場所・外部への通信などに、入力をそのまま渡している）。"
                     "3. AI の出力の扱い（AI が返した文字を、確かめずに SQL・画面・コマンドへそのまま渡している）。",
                     "Nothing looks wrong on screen, so these mistakes go unnoticed. "
                     "1. Other people's data becomes visible (changing an ID shows someone else's booking, or the database has no per-row limits). "
                     "2. Attacks through input fields and URLs (input goes straight into SQL, a page, a command, a file path or an outgoing request). "
                     "3. Handling of AI output (text the AI returned goes straight into SQL, a page or a command without checks)."),
            "how": t("自分のアプリの複製を AI に読ませ、上の3つの型ごとに、危ない書き方の箇所を一覧にしてもらいます。直す前に、必ず案を見せてもらいます。",
                     "Let an AI read a copy of your app and list, for each of the three kinds above, the places that are written in a risky way. "
                     "Ask it to show you its proposed fix before changing anything."),
            "steps": [
                t("アプリのフォルダを、別の場所に複製します。本番の鍵やデータは置きません", "Copy the app folder somewhere else. Don't keep production keys or data in it"),
                t("下の依頼文を AI に渡し、3つの型ごとの一覧を出してもらいます", "Give the request below to an AI and ask for a list for each of the three kinds"),
                t("一覧のうち、本当に起きうるものだけを選び、直す案を見せてもらってから直します", "Pick only the items that can really happen, and have the AI show its fix before it edits"),
            ],
            "time": t("約1時間", "About 1 hour"),
            "keep": t("自分しか使わないもの、他人の情報を扱わないもの、まだ公開していないものなら、急ぐ必要はありません",
                      "No rush if it's only for you, doesn't handle other people's data, or isn't public yet"),
            "askAi": t("自分で作ったアプリのコードを、次の3つの型で見直してください。(1) 他人のデータが見える書き方（ID を変えるだけで他人の情報が取れる、"
                       "データベースの行ごとの制限がない）。(2) 入力欄や URL からの攻撃（SQL・画面・コマンド・ファイルの場所・外部への通信に、入力をそのまま渡している）。"
                       "(3) AI の出力を確かめずに SQL・画面・コマンドへ渡している書き方。"
                       "まず、型ごとに危ない箇所を、ファイル名と行つきで一覧にしてください。本当に起きうるかも、ふつうの言葉で添えてください。"
                       "コードは、直す案を見せて私が確かめるまで書き換えないでください。本番のサイトやデータには向けず、鍵は画面やファイルに出さないでください。",
                       "Please review the code of an app I built for three kinds of mistakes. (1) Code that exposes other people's data (changing an ID "
                       "is enough to read someone else's data, or the database has no per-row limits). (2) Attacks through input fields and URLs "
                       "(input goes straight into SQL, a page, a command, a file path or an outgoing request). (3) Code that passes AI output "
                       "into SQL, a page or a command without checks. First list the risky places for each kind, with file names and line numbers, "
                       "and say in plain words whether each could really happen. Don't edit any code until I've approved your proposed fix. "
                       "Don't point this at a live site or live data, and never show keys on screen or write them to files."),
        })
    HDR = (("hsts", "Strict-Transport-Security"), ("nosniff", "X-Content-Type-Options"), ("frameProtect", "X-Frame-Options / frame-ancestors"))
    gaps = [(u["url"], [n for k, n in HDR if k in u["headers"] and not u["headers"][k]])
            for u in facts.get("urls", []) if u.get("headers")]
    gaps = [(url, miss) for url, miss in gaps if miss]
    if gaps:
        lines = join([paren(url, ", ".join(miss)) for url, miss in gaps])
        who = "; ".join("%s (%s)" % (url, ", ".join(miss)) for url, miss in gaps)
        res.append({
            "cat": "headers", "level": "next", "effort": HELP,
            "title": t("公開サイトの応答に、安全のための見出し（ヘッダー）が足りません", "Your public sites are missing some safety headers"),
            "what": cat_text(t("次のサイトで、応答に付いていないヘッダーがありました: ", "These sites are missing some response headers: "), lines),
            "why": t("ヘッダーは、ブラウザに「安全な使い方」を伝える合図です。無くてもすぐ破られるわけではありませんが、付けておくと、"
                     "暗号化の強制や、別サイトの中に埋め込まれての悪用を防ぎやすくなります。",
                     "Headers tell the browser how to use your site safely. A site without them isn't broken into right away, but with them "
                     "encryption is enforced and it is harder to abuse your site by embedding it inside another."),
            "how": t("サーバーやホスティングの設定で、足りないヘッダーを追加します。急ぎではありません。",
                     "Add the missing headers in your server or hosting settings. This is not urgent."),
            "time": t("約20分", "About 20 min"),
            "keep": t("急ぎでなければ、このままでも大丈夫です", "If it isn't urgent, you can leave it as it is"),
            "askAi": t("BB Preflight が、次の公開サイトで足りない応答ヘッダーを見つけました: %s。どこで動いているサイトか調べ、"
                       "足りないヘッダーを追加する設定の手順を、私の環境に合わせて教えてください。設定を書き換える前に、案を見せてください。" % who,
                       "BB Preflight found response headers missing on these public sites: %s. Find out where each site is hosted and tell me "
                       "the steps, for my setup, to add the missing headers. Show me your proposal before changing any settings." % who),
        })
    nm = [m for m in ((facts.get("aiKeys") or {}).get("mcp") or []) if m.get("authHeader") is False]
    if nm:
        names = join([paren(m["name"], m["app"]) for m in nm])
        who = ", ".join("%s (%s)" % (m["name"], m["app"]) for m in nm)
        res.append({
            "cat": "mcpauth", "level": "next", "effort": HELP,
            "title": t("この Mac からは認証の要否が分からない遠隔 MCP", "Remote MCP servers whose sign-in can't be checked from this Mac"),
            "what": cat_text(t("次の遠隔 MCP は、設定ファイルに認証用のヘッダーがありません: ", "These remote MCP servers have no auth header in their settings: "), names),
            "why": t("OAuth（ブラウザでログインする方式）で認証しているなら、トークンは設定ファイルに残らないので、これで正常です。"
                     "認証がなく誰でも使えるサーバーなら、悪い指示を返されたり、渡した情報が読まれたりするおそれがあります。",
                     "If the server signs in with OAuth (a browser login), the token isn't kept in the settings file, so this is normal. "
                     "If it needs no sign-in at all, anyone can use it, and it could return bad instructions or read what you send."),
            "how": t("そのサーバーの提供元の説明で、認証が要るかを確かめます。要るのに入れていないなら、サーバーの案内どおりに認証を設定します。",
                     "Check the provider's documentation to see whether sign-in is required. If it is and you haven't set it up, follow their instructions."),
            "time": t("約10分", "About 10 min"),
            "keep": t("使っているサーバーが OAuth で認証しているなら、そのままで大丈夫です", "If the server uses OAuth, it's fine as it is"),
            "askAi": t("BB Preflight が、認証用のヘッダーがない遠隔 MCP を見つけました: %s。それぞれの提供元の説明を調べて、認証が必要か、OAuth で済んでいるのかを教えてください。"
                       "設定ファイルは、案を見せて私に確かめるまで書き換えないでください。トークンの値は画面に出さないでください。" % who,
                       "BB Preflight found remote MCP servers with no auth header: %s. Check each provider's documentation and tell me whether sign-in "
                       "is required, or whether OAuth already covers it. Don't edit any settings file until I've approved the change, "
                       "and never show token values." % who),
        })
    return res


def strix_counts(r):
    f = r.get("findings") or {}
    return f.get("critical", 0) + f.get("high", 0), f.get("medium", 0)


def strix_when(r):
    return same((r.get("endedAt") or "").replace("T", " ") or "-")


def strix_findings(s, perms, todo, good):
    """AI のペンテスト道具 Strix の結果を読むだけ。Strix は動かさない。入っていなければ何も出さない。"""
    if not s:
        return
    latest = [(p["dir"], p["latest"]) for p in s.get("projects") or []]
    hi = [(d, r) for d, r in latest if strix_counts(r)[0]]
    mid = [(d, r) for d, r in latest if not strix_counts(r)[0] and strix_counts(r)[1]]
    partial = [(d, r) for d, r in latest if not r.get("complete") or r.get("budgetStop")]
    flagged = False
    if hi:
        flagged = True
        rows = [(d, cat_text(t("重大・高 %d 件" % strix_counts(r)[0], "%d critical or high" % strix_counts(r)[0]),
                             cat_text(t("：", ": "), join([same(w) for w in r["worst"]])) if r.get("worst") else t("", ""))) for d, r in hi]
        todo.append(finding(
            "strix", RED, t("Strix が、重い穴を見つけています", "Strix found serious security holes"),
            cat_text(t("最後の Strix の走査で、まだ残っている可能性のある重い指摘があります: ",
                       "The last Strix scan reported serious findings that may still be open: "), listing(rows)),
            t("ログインがあっても他人の情報が見える、といった穴は、画面の上では普通に動くので気づけません。漏れた情報は取り戻せません。",
              "Holes like seeing someone else's data despite a login work normally on screen, so you won't notice them. Leaked data can't be taken back."),
            t("各 strix_runs の vulnerabilities.csv と、指摘ごとの Markdown を読み、直したら同じ手順で Strix をもう一度回して「直った」を確かめます。",
              "Read vulnerabilities.csv and the per-finding Markdown in each strix_runs folder. After fixing, run Strix again the same way to confirm the fix."),
            time=t("1件 30分〜", "30 min or more each"),
            ask_ai=t("Strix の結果（%s の strix_runs の最新の回）を読み、重大・高の指摘を1件ずつ、何が起きるのか、本当に再現するのかをふつうの言葉で説明してください。"
                     "直し方の案を見せてから直し、直したあとは同じ範囲だけを quick モード・上限つきで確かめ直してください。"
                     "本番のサイトやデータには向けず、手元の複製で行ってください。" % ", ".join(d for d, _ in hi),
                     "Read the Strix results (the latest run in strix_runs under %s). For each critical or high finding, explain in plain words "
                     "what happens and whether it really reproduces. Show me the fix before applying it, then re-check only that scope in quick mode "
                     "with a budget cap. Use a local copy, never the live site or real data." % ", ".join(d for d, _ in hi))))
    if mid:
        flagged = True
        rows = [(d, t("中 %d 件" % strix_counts(r)[1], "%d medium" % strix_counts(r)[1])) for d, r in mid]
        todo.append(finding(
            "strix", YELLOW, t("Strix の指摘（重要度・中）が残っています", "Strix findings of medium severity remain"),
            cat_text(t("最後の Strix の走査の指摘です: ", "From the last Strix scan: "), listing(rows)),
            t("中の指摘も、ほかの穴と組み合わさると個人情報の漏えいにつながることがあります。",
              "Medium findings can combine with other holes and lead to a leak of personal data."),
            t("vulnerabilities.csv で中身を確かめ、直すか、直さない理由を書き残します。直したら同じ手順で確かめ直します。",
              "Check vulnerabilities.csv, then fix each one or write down why you won't. Re-check the same way after fixing."),
            time=t("1件 15分〜", "15 min or more each")))
    if partial:
        flagged = True
        rows = []
        for d, r in partial:
            why = [t("予算の上限で止まった", "stopped at the budget cap")] if r.get("budgetStop") else []
            if r.get("status") != "completed":
                why.append(cat_text(t("状態: ", "status: "), same(r.get("status") or "unknown")))
            if not why:
                why.append(t("調べきれていない担当がある", "some agents did not finish"))
            rows.append((d, cat_text(join(why), t("・", ", "), strix_when(r))))
        todo.append(finding(
            "strix", YELLOW, t("Strix の結果は、最後まで調べた結果ではありません", "The Strix result is not a full scan"),
            cat_text(t("次の走査は途中で止まっています。指摘が0件でも「安全」という意味ではありません: ",
                       "These scans stopped partway. Zero findings here does not mean safe: "), listing(rows)),
            t("止まったあとの範囲は、まったく調べていません。",
              "Nothing after the point where it stopped was checked."),
            t("coverage.json の completeness と gaps で、どこまで調べたかを確かめます。続きは上限を少し上げてもう一度回します（上限は目安で、少し超えることがあります）。",
              "Check completeness and gaps in coverage.json to see how far it got. To continue, run it again with a slightly higher cap "
              "(the cap is an estimate and can be slightly exceeded)."),
            SELF, time=t("約5分", "About 5 min")))
    if s.get("globalSkills"):
        flagged = True
        bypass = bool((perms or {}).get("bypass"))
        todo.append(finding(
            "strix", RED if bypass else YELLOW,
            t("Claude Code が、どのフォルダからでも Strix の攻撃の試験を始められます",
              "Claude Code can start Strix attack tests from any folder"),
            cat_text(t("Strix のスキルが、全体の置き場所に %d 個あります" % len(s["globalSkills"]),
                       "%d Strix skill%s are installed globally" % (len(s["globalSkills"]), "" if len(s["globalSkills"]) == 1 else "s")),
                     t("。しかも、確認なしで実行するモード（bypassPermissions）の設定があります。", ", and a setting lets it run without asking (bypassPermissions).")
                     if bypass else t("。", ".")),
            cat_text(STRIX_RULES, t("頼み方があいまいだと、思っていない相手や本物のフォルダに向けて動くことがあります。",
                                    " A vague request can make it run against the wrong target or your real folder.")),
            t("使う時だけ、試すプロジェクトの複製の .claude/skills に入れます。全体の置き場所（~/.claude/skills・~/.agents/skills）からは外します。",
              "Put the skills in .claude/skills of a copy of the project only while you use them, and remove them from the global places "
              "(~/.claude/skills, ~/.agents/skills)."),
            SELF, [cat_text(t("Finder で次のフォルダをゴミ箱に入れます（戻せます）: ", "In Finder, move these folders to the Trash (you can restore them): "),
                            join([same(x) for x in s["globalSkills"]])),
                   RECHECK],
            time=t("約5分", "About 5 min"),
            keep=t("自分のアプリの複製だけに使い、毎回スキャンの対象と上限を指定して頼んでいるなら、そのままでも構いません",
                   "If you only use it on copies of your own apps and always name the target and a budget cap, you can leave it")))
    if not flagged:
        done = [(d, r) for d, r in latest]
        parts = []
        if done:
            parts.append(t("最後の Strix の走査（%d 件）は最後まで終わり、穴は見つかりませんでした。0件は「調べた範囲では」という意味で、"
                           "どこまで調べたかは各回の coverage.json にあります。" % len(done),
                           "The last Strix scans (%d) finished and found no holes. Zero means \"none within what was checked\"; "
                           "each run's coverage.json shows how far it went. " % len(done)))
        else:
            parts.append(t("Strix は入っていますが、走査の結果は見つかりませんでした。", "Strix is installed, but no scan results were found. "))
        if s.get("projectSkills"):
            parts.append(t("Strix のスキルは、プロジェクト %d か所だけに置かれています。" % len(s["projectSkills"]),
                           "Strix skills are only in %d project folder%s." % (len(s["projectSkills"]), "" if len(s["projectSkills"]) == 1 else "s")))
        good("strix", cat_text(*parts))


# 台帳の portNames に書くことが多い名前の英語（portNamesEn がなければこれを使う）
PORT_NAMES_EN = {"22": "Remote Login (SSH)", "88": "Kerberos (for sharing)", "445": "File Sharing (SMB)",
                 "548": "File Sharing (AFP)", "631": "Printer Sharing (CUPS)", "3283": "Remote Management",
                 "5900": "Screen Sharing"}


def inventory_names_en(inv):
    """台帳に書いた名前の英語版（labelEn・portNamesEn）を、日本語→英語の組で返す。"""
    pairs = []
    if not inv:
        return pairs
    en_ports = dict(PORT_NAMES_EN, **(inv.get("portNamesEn") or {}))
    for port, ja in (inv.get("portNames") or {}).items():
        if en_ports.get(str(port)):
            pairs.append((ja, en_ports[str(port)]))
    items = list(inv.get("publicSites") or []) + list(inv.get("dataStores") or []) + list(inv.get("saas") or [])
    items += list((inv.get("aiConnectors") or {}).get("items") or [])
    items += [d["pii"] for d in inv.get("dataStores") or [] if isinstance(d.get("pii"), dict)]
    mac = inv.get("mac") or {}
    for x in items + [mac]:
        if isinstance(x, dict) and x.get("label") and x.get("labelEn"):
            pairs.append((x["label"], x["labelEn"]))
    return sorted(pairs, key=lambda p: -len(p[0]))


def label_en(ja, names=()):
    en = ja
    for pat, rep in LABEL_EN:
        en = re.sub(pat, rep, en)
    for a, b in names:
        if a and a in en:
            en = en.replace(a, b)
    for pat, rep in LABEL_EN_LAST:
        en = re.sub(pat, rep, en)
    return en


def diagram(model, names=()):
    """model.json（自動で作った構成図）を、レポートの中に描ける形にする。ラベルは構成図のまま。"""
    layer = ((model or {}).get("layers") or {}).get("L1") or {}
    nodes = [n for n in layer.get("nodes", []) if n.get("id")]
    if not nodes:
        return None
    ids = {n["id"] for n in nodes}
    edges = [e for e in layer.get("edges", []) if e.get("source") in ids and e.get("target") in ids]
    out = [{"id": n["id"], "label": t(str(n.get("label") or n["id"]), label_en(str(n.get("label") or n["id"]), names)),
            "type": n.get("type", ""),
            "col": DIAGRAM_COL.get(n.get("type"), 2)} for n in nodes]
    # 外の人がつながれる入口と、そこから先は「ほかの人が届く道」として色を変える
    reach, todo_ids = set(OUTSIDERS) & ids, list(set(OUTSIDERS) & ids)
    while todo_ids:
        cur = todo_ids.pop()
        for e in edges:
            if e["source"] == cur and e["target"] not in reach:
                reach.add(e["target"])
                todo_ids.append(e["target"])
    for n in out:
        n["outside"] = n["id"] in reach
    return {"nodes": out, "edges": [[e["source"], e["target"], e["source"] in reach] for e in edges]}


def present(facts):
    """チェックリストに出す項目。実測できなかったものは出さない。"""
    has = {
        "npm": (facts.get("npm") or {}).get("used"),
        "aiperm": (facts.get("aiPermissions") or {}).get("files"),
        "guard": any(v is not None for k, v in (facts.get("macGuard") or {}).items() if k in ("sip", "gatekeeper")),
        "update": bool(facts.get("updates")),
        "disk": (facts.get("fileVault") or {}).get("on") is not None,
        "ssh": bool(facts.get("sshKeys")),
        "backup": bool(facts.get("timeMachine")),
        "autostart": facts.get("autostart") is not None,
        "disguise": facts.get("disguise") is not None,
        "shell": facts.get("shell") is not None,
        "repo": facts.get("openToRun") is not None,
        "aikeys": any((facts.get("aiKeys") or {}).get(k) for k in ("credFiles", "mcp", "cli")),
        "ext": bool(facts.get("extensions")),
        "strix": facts.get("strix") is not None,
    }
    skip = [c for c in OPTIONAL if not has.get(c)]
    if "remoteApps" not in facts:
        skip.append("remote")
    return skip


def checks(todo, skip=()):
    """6つの項目それぞれの信号（いちばん悪いもの）。"""
    res = []
    for cat, label in CHECKS:
        if cat in skip:
            continue
        levels = {f["level"] for f in todo if f["cat"] == cat}
        res.append({"cat": cat, "label": label,
                    "level": RED if RED in levels else YELLOW if YELLOW in levels else GREEN})
    return res


def previous_facts(out):
    """同じフォルダの並びで、今回より前の最新の facts.json を読む。"""
    here = os.path.basename(os.path.normpath(out))
    parent = os.path.dirname(os.path.normpath(out))
    prev = sorted(d for d in glob.glob(os.path.join(parent, "*", "facts.json"))
                  if os.path.basename(os.path.dirname(d)) < here)
    if not prev:
        return None
    with open(prev[-1], encoding="utf-8") as f:
        return json.load(f)


def changes(prev, cur):
    """前回と今回を、ふつうの言葉で比べる。"""
    better, worse = [], []
    a, b = prev.get("firewall", {}).get("enabled"), cur.get("firewall", {}).get("enabled")
    if a != b:
        (better if b else worse).append(
            t("ファイアウォールが" + ("オンになりました" if b else "オフになりました"),
              "The firewall was turned " + ("on" if b else "off")))
    a, b = set(open_admin_ports(prev)), set(open_admin_ports(cur))
    for p in sorted(a - b):
        n = port_info(p)[0]
        better.append(t("%sが閉じました" % n["ja"], "%s is now closed" % n["en"]))
    for p in sorted(b - a):
        n = port_info(p)[0]
        worse.append(t("%sが開きました" % n["ja"], "%s is now open" % n["en"]))
    a, b = set(wide_listeners(prev)), set(wide_listeners(cur))
    for x in sorted(a - b):
        n = app_name(x)
        better.append(t("%s が外から届かなくなりました" % n["ja"], "%s can no longer be reached from outside" % n["en"]))
    for x in sorted(b - a):
        n = app_name(x)
        worse.append(t("%s が外から届く状態になりました" % n["ja"], "%s can now be reached from outside" % n["en"]))
    # 古い版はフルパス、今の版は ~/… で記録しているので、そろえて比べる
    home = lambda p: re.sub(r"^/Users/[^/]+", "~", p)
    a = {home(h["file"]) for h in prev.get("secrets", [])}
    b = {home(h["file"]) for h in cur.get("secrets", [])}
    better += [t("鍵が書かれたファイルが片付きました: %s" % x, "A file with a key in it was cleaned up: %s" % x)
               for x in sorted(a - b)]
    worse += [t("鍵が書かれたファイルが増えました: %s" % x, "A new file with a key in it was found: %s" % x)
              for x in sorted(b - a)]
    # 自動で起動するものは、前回も実測していたときだけ比べる（1.2.0 より前の結果と比べて全部「増えた」にしない）
    if prev.get("autostart") is not None and cur.get("autostart") is not None:
        a = {x["label"] for x in prev["autostart"].get("items", [])}
        b = {x["label"] for x in cur["autostart"].get("items", [])}
        worse += [t("自動で起動するものが増えました: %s" % x, "Something new starts on its own: %s" % x) for x in sorted(b - a)]
        better += [t("自動で起動するものが減りました: %s" % x, "Something no longer starts on its own: %s" % x) for x in sorted(a - b)]
    if prev.get("disguise") is not None and cur.get("disguise") is not None:
        sus = lambda d: {x["file"] for x in (d.get("fakes") or []) + (d.get("ioc") or [])}
        a, b = sus(prev["disguise"]), sus(cur["disguise"])
        worse += [t("怪しいファイルが見つかりました: %s" % x, "A suspicious file was found: %s" % x) for x in sorted(b - a)]
        better += [t("怪しいファイルがなくなりました: %s" % x, "A suspicious file is gone: %s" % x) for x in sorted(a - b)]
    return {"better": better, "worse": worse}


def version():
    """このツールの版。VERSION ファイルが唯一の置き場所。"""
    with open(os.path.join(HERE, "VERSION"), encoding="utf-8") as f:
        return f.read().strip()


def build_data(facts, prev=None, detail=""):
    todo, ok = analyze(facts)
    reds = sum(1 for f in todo if f["level"] == RED)
    return {
        "version": version(),
        "measuredAt": facts.get("measuredAt", "").replace("T", " "),
        "verdict": RED if reds else YELLOW if todo else GREEN,
        "counts": {"red": reds, "yellow": len(todo) - reds, "ok": len(ok)},
        "checks": checks(todo, present(facts)),
        "map": entry_map(facts, todo),
        "todo": todo,
        "ok": ok,
        "next": next_steps(facts),
        "diff": changes(prev, facts) if prev else None,
        "prevMeasuredAt": prev.get("measuredAt", "").replace("T", " ")[:16] if prev else "",
        "detail": detail,
    }


def page(data, standalone=True):
    """report_page.html にデータを埋め込む。standalone なら html/head/body で包む。"""
    with open(os.path.join(HERE, "report_page.html"), encoding="utf-8") as f:
        tpl = f.read()
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    body = tpl.replace("__PREFLIGHT_DATA__", blob)
    if not standalone:
        return body
    # 先頭の <title> と <style> は head に置く
    cut = body.index("</style>") + len("</style>")
    return ('<!doctype html>\n<html lang="ja"><head><meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
            "%s\n</head><body>\n%s\n</body></html>\n" % (body[:cut], body[cut:]))


def main():
    out = sys.argv[1]
    with open(os.path.join(out, "facts.json"), encoding="utf-8") as f:
        facts = json.load(f)
    # 詳しい情報は report.py が書いた日本語版と英語版を、言語ごとに入れる
    detail, where = {}, {}
    for lang, name in (("ja", "report.md"), ("en", "report.en.md")):
        md = os.path.join(out, name)
        if os.path.exists(md):
            with open(md, encoding="utf-8") as f:
                detail[lang] = f.read()
            where[lang] = os.path.abspath(md)
    data = build_data(facts, previous_facts(out), detail or "")
    if where:
        data["detailPath"] = where
    # 専門家向け: 自動で作った構成図を、評価エンジンのブラウザ版で開くための情報
    model = os.path.join(out, "model.json")
    if os.path.exists(model):
        # 台帳は out/<日時>/ の2つ上（~/.bb-preflight/inventory.json）にある
        inv_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(out))), "inventory.json")
        inv = None
        if os.path.exists(inv_path):
            try:
                with open(inv_path, encoding="utf-8") as f:
                    inv = json.load(f)
            except ValueError:
                inv = None
        with open(model, encoding="utf-8") as f:
            data["diagram"] = diagram(json.load(f), inventory_names_en(inv))
    if os.path.exists(model) and os.path.isdir(os.path.join(HERE, "vendor", "CyberRiskScape", "node_modules")):
        data["modelPath"] = os.path.abspath(model)
        data["engineDir"] = os.path.join(HERE, "vendor", "CyberRiskScape")
        data["diagramCommand"] = os.path.join(HERE, "Diagram.command")
    path = os.path.join(out, "report.html")
    # 中身は自分の弱点の地図なので、run.sh の外から呼ばれても本人しか読めないようにする
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(page(data))
    os.chmod(path, 0o600)


if __name__ == "__main__":
    main()
