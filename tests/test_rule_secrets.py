"""許可ルールに残った認証情報と、サンドボックスの案内（1.5.0）。
見本の鍵は、公開リポジトリの検査に当たらないよう、実行時に組み立てる。"""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import collect  # noqa: E402
import easy_report  # noqa: E402

TOK = "q8Zr" * 6
GH = "ghp_" + "a1B2" * 9
PW = "hQ7" + "kk29z"


class RuleSecretsTest(unittest.TestCase):
    def test_finds_typed_secrets(self):
        for rule in (
                "Bash(API_KEY=%s node x)" % TOK, "Bash(export OPENAI_API_KEY='%s':*)" % TOK, "Bash(gh auth %s)" % GH,
                'Bash(curl -H "Authorization: Bearer %s" https://a.example)' % TOK, 'Bash(curl -H \\"x-api-key: %s\\" u)' % TOK,
                "Bash(psql postgres://me:%s@db.host/x)" % PW, "Bash(tool --password %s)" % PW, "Bash(tool --password=%s *)" % PW,
                "Bash(PGPASSWORD=%s psql:*)" % PW, "Bash(curl -u me:%s https://a)" % PW, "Bash(mytool --token %s)" % TOK,
                "Bash(curl -d '{\"password\":\"%s\"}' x)" % PW):
            self.assertTrue(collect.rule_secrets(rule), rule.replace(TOK, "T").replace(PW, "P").replace(GH, "G"))

    def test_ignores_variables_samples_and_names(self):
        for rule in (
                "Bash(NODE_ENV=production npm run build)", "Bash(MAX_TOKENS=1000 python3 x.py)",
                'Bash(curl -H "Authorization: Bearer $TOKEN" x)', "Bash(tool --password *)", "Bash(API_KEY=${KEY} x)",
                "Bash(API_KEY=$(security find-generic-password -s abc123 -w) x)", "Bash(TOKEN=`cat /tmp/token1234567890`)",
                "Bash(SSH_PRIVATE_KEY=/Users/k/.ssh/id_ed25519 x)", "Bash(--api-key your-api-key-1234567890)",
                "Bash(PGPASSWORD=postgres psql:*)", "Bash(docker run -u 1000:1000 x)",
                "Bash(grep -r 'password' src/components/Login1.tsx)", "Read(~/.ssh/**)", "WebFetch(domain:example.com)",
                "Bash(security find-generic-password -s MyService2 -w)", "Bash(git log --grep secret 1234567890abcdef1234)",
                "Bash(node -e 'const token = process.env.CLOUDFLARE_API_TOKEN2')", "mcp__x__get_token",
                "Bash(npm i @scope/pkg@1.2.3)", "Bash(gh secret set CLOUDFLARE_API_TOKEN --body *)"):
            self.assertEqual(collect.rule_secrets(rule), set(), rule)


class AiPermissionSecretsTest(unittest.TestCase):
    def setUp(self):
        self.home, self.tmp = collect.HOME, tempfile.mkdtemp()
        collect.HOME = self.tmp

    def tearDown(self):
        collect.HOME = self.home
        shutil.rmtree(self.tmp)

    def settings(self, conf, rel=".claude/settings.json"):
        fp = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(conf, f)

    def facts(self):
        return {"aiPermissions": collect.ai_permissions([os.path.join(self.tmp, "work")]), "urls": []}

    def test_values_never_reach_facts_or_report(self):
        # python3 -c は「広い許可」にも当たる。どちらの経路でも値を出さない
        self.settings({"permissions": {"allow": ["Bash(python3:*)", "Bash(API_KEY=%s python3 -c *)" % TOK, "Bash(python3 *%s)" % GH],
                                       "ask": ["Bash(curl -u me:%s https://a.example)" % PW]}}, "work/app/.claude/settings.local.json")
        f = self.facts()
        s = f["aiPermissions"]["secrets"]
        self.assertEqual([(x["file"], x["count"], x["kinds"]) for x in s],
                         [("~/work/app/.claude/settings.local.json", 3, ["github", "password", "token"])])
        data = easy_report.build_data(f, None)
        out = json.dumps(f, ensure_ascii=False) + json.dumps(data, ensure_ascii=False, default=str)
        for v in (TOK, GH, PW):
            self.assertNotIn(v, out)
        self.assertIn("鍵やパスワードが書かれたまま", out)

    def test_settings_above_the_scan_folder(self):
        self.settings({"permissions": {"allow": ["Bash(API_KEY=%s python3 -c *)" % TOK]}}, "work/.claude/settings.local.json")
        ap = collect.ai_permissions([os.path.join(self.tmp, "work/app/src")])
        self.assertEqual([x["count"] for x in ap["secrets"]], [1])

    def test_level_follows_git_tracking(self):
        def level(tracked):
            ap = {"files": 1, "bypass": [], "broad": [], "mcpWide": [],
                  "secrets": [{"file": "~/a", "kinds": ["token"], "count": 1, "private": True, "gitIgnored": not tracked, "gitTracked": tracked}]}
            d = easy_report.build_data({"aiPermissions": ap}, None)
            return [x["level"] for x in d["todo"] if x["cat"] == "aiperm"], json.dumps(d["ok"], ensure_ascii=False)
        self.assertEqual(level(True)[0], ["red"])
        self.assertEqual(level(False)[0], ["yellow"])
        self.assertNotIn("広すぎるものはありませんでした", level(False)[1])

    def test_sandbox_next_step(self):
        def shown():
            return [x["cat"] for x in easy_report.next_steps(self.facts())]
        self.settings({"permissions": {"allow": []}})
        self.assertEqual(shown(), [])
        self.settings({"permissions": {"deny": ["Read(./.env)"]}})
        self.assertEqual(shown(), ["aiperm"])
        self.settings({"sandbox": {"enabled": True}}, ".claude/settings.local.json")
        self.assertEqual(shown(), [])

    def test_broken_shapes_do_not_stop(self):
        for conf in ([], {"permissions": []}, {"permissions": {"allow": "x"}}, {"sandbox": "on", "permissions": {"deny": [1, None]}}):
            self.settings(conf)
            self.assertEqual(self.facts()["aiPermissions"]["secrets"], [])


if __name__ == "__main__":
    unittest.main()
