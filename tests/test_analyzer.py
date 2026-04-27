import unittest

from engine.analyzer import FileAnalyzer


class FileAnalyzerTests(unittest.TestCase):
    def test_python_taint_flow_reaches_sql_sink(self):
        sample = """
from flask import request

user_id = request.args.get("id")
query = f"SELECT * FROM users WHERE id = {user_id}"
cursor.execute(query)
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="sample.py", language="python")
        self.assertTrue(
            any(finding["id"] == "INJ-001" and finding["source"] in {"ast", "taint"} for finding in findings),
            findings,
        )

    def test_javascript_taint_flow_reaches_query_sink(self):
        sample = """
const userId = req.query.id;
const sql = `SELECT * FROM users WHERE id = ${userId}`;
db.query(sql);
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="sample.js", language="javascript")
        self.assertTrue(
            any(finding["id"] == "INJ-001" and finding["source"] == "taint" for finding in findings),
            findings,
        )

    def test_secret_detection_includes_column(self):
        sample = 'token = "AKIAABCDEFGHIJKLMNOP"'
        findings = FileAnalyzer().analyze_code(sample, filepath="secrets.py", language="python")
        self.assertTrue(any(finding["id"] == "SECRET-001" for finding in findings), findings)
        secret_finding = next(finding for finding in findings if finding["id"] == "SECRET-001")
        self.assertEqual(secret_finding["column"], sample.index("AKIA") + 1)

    def test_python_semantic_analysis_flags_sensitive_route_without_auth(self):
        sample = """
from flask import Flask
app = Flask(__name__)

@app.route("/admin/users", methods=["GET"])
def admin_users():
    return "ok"
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="routes.py", language="python")
        self.assertTrue(any(finding["id"] == "SEM-ROUTE-001" for finding in findings), findings)

    def test_config_semantic_analysis_covers_dockerfile_yaml_and_terraform(self):
        dockerfile = """
FROM python:3.12
EXPOSE 22
RUN pip install -r requirements.txt
"""
        docker_findings = FileAnalyzer().analyze_code(dockerfile, filepath="Dockerfile", language="dockerfile")
        docker_ids = {finding["id"] for finding in docker_findings}
        self.assertIn("SEM-DOCKER-USER-001", docker_ids, docker_findings)
        self.assertIn("SEM-DOCKER-PORT-001", docker_ids, docker_findings)

        manifest = """
apiVersion: v1
kind: Pod
metadata:
  name: risky
spec:
  hostNetwork: true
  containers:
    - name: app
      securityContext:
        privileged: true
        runAsUser: 0
  volumes:
    - name: host
      hostPath:
        path: /var/run/docker.sock
---
kind: ClusterRoleBinding
roleRef:
  name: cluster-admin
"""
        yaml_findings = FileAnalyzer().analyze_code(manifest, filepath="deployment.yaml", language="yaml")
        yaml_ids = {finding["id"] for finding in yaml_findings}
        self.assertIn("SEM-K8S-001", yaml_ids, yaml_findings)
        self.assertIn("SEM-K8S-002", yaml_ids, yaml_findings)
        self.assertIn("SEM-K8S-003", yaml_ids, yaml_findings)
        self.assertIn("SEM-K8S-004", yaml_ids, yaml_findings)
        self.assertIn("SEM-K8S-005", yaml_ids, yaml_findings)

        terraform = """
resource "aws_security_group" "bad" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public" {
  acl = "public-read"
}

resource "aws_db_instance" "db" {
  storage_encrypted = false
}
"""
        tf_findings = FileAnalyzer().analyze_code(terraform, filepath="main.tf", language="terraform")
        tf_ids = {finding["id"] for finding in tf_findings}
        self.assertIn("SEM-TF-001", tf_ids, tf_findings)
        self.assertIn("SEM-TF-003", tf_ids, tf_findings)
        self.assertIn("SEM-TF-004", tf_ids, tf_findings)

    def test_service_config_and_compose_semantic_analysis(self):
        service_cfg = """
protected-mode no
bind 0.0.0.0
authorization: disabled
xpack.security.enabled: false
ssl = off
tls_disable = true
"""
        cfg_findings = FileAnalyzer().analyze_code(service_cfg, filepath="redis.conf", language="ini")
        cfg_ids = {finding["id"] for finding in cfg_findings}
        self.assertIn("SEM-SVC-001", cfg_ids, cfg_findings)
        self.assertIn("SEM-SVC-002", cfg_ids, cfg_findings)
        self.assertIn("SEM-SVC-003", cfg_ids, cfg_findings)
        self.assertIn("SEM-SVC-005", cfg_ids, cfg_findings)
        self.assertIn("SEM-SVC-008", cfg_ids, cfg_findings)
        self.assertIn("SEM-SVC-011", cfg_ids, cfg_findings)

        compose = """
services:
  app:
    privileged: true
    network_mode: host
    user: root
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    cap_add:
      - SYS_ADMIN
    ports:
      - "2375:2375"
"""
        compose_findings = FileAnalyzer().analyze_code(compose, filepath="docker-compose.yml", language="yaml")
        compose_ids = {finding["id"] for finding in compose_findings}
        self.assertIn("SEM-COMPOSE-001", compose_ids, compose_findings)
        self.assertIn("SEM-COMPOSE-002", compose_ids, compose_findings)
        self.assertIn("SEM-COMPOSE-003", compose_ids, compose_findings)
        self.assertIn("SEM-COMPOSE-004", compose_ids, compose_findings)
        self.assertIn("SEM-COMPOSE-005", compose_ids, compose_findings)
        self.assertIn("SEM-COMPOSE-006", compose_ids, compose_findings)

    def test_java_semantic_analysis_flags_spring_security_issues(self):
        sample = """
@RestController
@RequestMapping("/admin")
class AdminController {
    @GetMapping("/users")
    public String users() {
        return "ok";
    }
}

http.csrf().disable();
@CrossOrigin(origins = "*")
class CorsController {}
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="AdminController.java", language="java")
        ids = {finding["id"] for finding in findings}
        self.assertIn("SEM-JAVA-ROUTE-001", ids, findings)
        self.assertIn("SEM-JAVA-CSRF-001", ids, findings)
        self.assertIn("SEM-JAVA-CORS-001", ids, findings)

    def test_react_and_nestjs_semantic_analysis_flags_frontend_and_guard_issues(self):
        sample = """
@Controller('/admin')
export class AdminController {
  @Get('/users')
  list() {
    return [];
  }
}

app.enableCors({ origin: true, credentials: true });

export function Profile(props) {
  localStorage.setItem('token', props.token);
  return <div dangerouslySetInnerHTML={{ __html: props.html }} />;
}
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="admin.controller.tsx", language="typescript")
        ids = {finding["id"] for finding in findings}
        self.assertIn("SEM-NEST-ROUTE-001", ids, findings)
        self.assertIn("SEM-NEST-CORS-001", ids, findings)
        self.assertIn("SEM-REACT-STORAGE-001", ids, findings)
        self.assertIn("SEM-REACT-XSS-001", ids, findings)

    def test_php_semantic_analysis_flags_route_mass_assignment_and_debug(self):
        sample = """
<?php
Route::get('/admin/users', function () { return 'ok'; });
class User extends Model {
    protected $guarded = [];
}
ini_set('display_errors', 1);
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="routes.php", language="php")
        ids = {finding["id"] for finding in findings}
        self.assertIn("SEM-PHP-ROUTE-001", ids, findings)
        self.assertIn("SEM-PHP-MASS-001", ids, findings)
        self.assertIn("SEM-PHP-DEBUG-001", ids, findings)

    def test_ruby_semantic_analysis_flags_auth_and_permit_bang(self):
        sample = """
class AdminController < ApplicationController
  skip_before_action :authenticate_user!

  def index
    render plain: "ok"
  end
end

params.require(:user).permit!
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="admin_controller.rb", language="ruby")
        ids = {finding["id"] for finding in findings}
        self.assertIn("SEM-RB-AUTH-001", ids, findings)
        self.assertIn("SEM-RB-MASS-001", ids, findings)

    def test_csharp_go_and_mobile_semantic_analysis(self):
        csharp = """
[Route("admin")]
class AdminController {
    [HttpGet("users")]
    public IActionResult Users() {
        return Ok();
    }
}

app.UseDeveloperExceptionPage();
options.AllowAnyOrigin();
"""
        cs_findings = FileAnalyzer().analyze_code(csharp, filepath="AdminController.cs", language="csharp")
        cs_ids = {finding["id"] for finding in cs_findings}
        self.assertIn("SEM-CS-ROUTE-001", cs_ids, cs_findings)
        self.assertIn("SEM-CS-DEBUG-001", cs_ids, cs_findings)
        self.assertIn("SEM-CS-CORS-001", cs_ids, cs_findings)

        go = """
package main

import _ "net/http/pprof"

func main() {
    router.GET("/admin/users", listUsers)
    router.Use(cors.Default())
}
"""
        go_findings = FileAnalyzer().analyze_code(go, filepath="main.go", language="go")
        go_ids = {finding["id"] for finding in go_findings}
        self.assertIn("SEM-GO-ROUTE-001", go_ids, go_findings)
        self.assertIn("SEM-GO-CORS-001", go_ids, go_findings)
        self.assertIn("SEM-GO-PPROF-001", go_ids, go_findings)

        manifest = """
<manifest package="com.example.app">
  <application android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true">
    <activity android:name=".MainActivity" android:exported="true" />
  </application>
</manifest>
"""
        xml_findings = FileAnalyzer().analyze_code(manifest, filepath="AndroidManifest.xml", language="xml")
        xml_ids = {finding["id"] for finding in xml_findings}
        self.assertIn("SEM-MOBILE-001", xml_ids, xml_findings)
        self.assertIn("SEM-MOBILE-002", xml_ids, xml_findings)
        self.assertIn("SEM-MOBILE-003", xml_ids, xml_findings)
        self.assertIn("SEM-MOBILE-004", xml_ids, xml_findings)

        plist = """
<plist version="1.0">
  <dict>
    <key>NSAppTransportSecurity</key>
    <dict>
      <key>NSAllowsArbitraryLoads</key>
      <true/>
    </dict>
  </dict>
</plist>
"""
        plist_findings = FileAnalyzer().analyze_code(plist, filepath="Info.plist", language="xml")
        plist_ids = {finding["id"] for finding in plist_findings}
        self.assertIn("SEM-MOBILE-005", plist_ids, plist_findings)

    def test_vue_angular_and_electron_semantic_analysis(self):
        sample = """
const routes = [
  { path: '/admin/settings', component: SettingsView },
  { path: '/billing/users', component: BillingUsers, canActivate: [authGuard] },
];

const angularRoutes = [
  { path: 'admin/users', component: AdminUsersComponent },
];

const win = new BrowserWindow({
  webPreferences: {
    nodeIntegration: true,
    contextIsolation: false,
    webSecurity: false,
  },
});

export default {
  template: `<div v-html="htmlBody"></div>`,
};

this.sanitizer.bypassSecurityTrustHtml(rawHtml);
"""
        findings = FileAnalyzer().analyze_code(sample, filepath="frontend.ts", language="typescript")
        ids = {finding["id"] for finding in findings}
        self.assertIn("SEM-VUE-XSS-001", ids, findings)
        self.assertIn("SEM-VUE-ROUTE-001", ids, findings)
        self.assertIn("SEM-NG-XSS-001", ids, findings)
        self.assertIn("SEM-NG-ROUTE-001", ids, findings)
        self.assertIn("SEM-ELECTRON-001", ids, findings)
        self.assertIn("SEM-ELECTRON-002", ids, findings)
        self.assertIn("SEM-ELECTRON-003", ids, findings)

    def test_kotlin_swift_and_github_actions_semantic_analysis(self):
        kotlin = """
val webView = WebView(context)
webView.settings.javaScriptEnabled = true
webView.settings.setAllowFileAccess(true)
webView.addJavascriptInterface(bridge, "bridge")
builder.hostnameVerifier { _, _ -> true }
override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) { handler.proceed() }
"""
        kotlin_findings = FileAnalyzer().analyze_code(kotlin, filepath="MainActivity.kt", language="kotlin")
        kotlin_ids = {finding["id"] for finding in kotlin_findings}
        self.assertIn("SEM-MOBILE-CODE-001", kotlin_ids, kotlin_findings)
        self.assertIn("SEM-MOBILE-CODE-002", kotlin_ids, kotlin_findings)
        self.assertIn("SEM-MOBILE-CODE-003", kotlin_ids, kotlin_findings)
        self.assertIn("SEM-MOBILE-CODE-006", kotlin_ids, kotlin_findings)

        swift = """
let url = URL(string: "http://api.example.com")!
completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
webView.loadHTMLString(htmlBody, baseURL: nil)
"""
        swift_findings = FileAnalyzer().analyze_code(swift, filepath="Client.swift", language="swift")
        swift_ids = {finding["id"] for finding in swift_findings}
        self.assertIn("SEM-IOS-CODE-001", swift_ids, swift_findings)
        self.assertIn("SEM-IOS-CODE-002", swift_ids, swift_findings)
        self.assertIn("SEM-IOS-CODE-003", swift_ids, swift_findings)

        workflow = """
on:
  pull_request_target:
jobs:
  test:
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: true
      - uses: third-party/example-action@v2
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
"""
        workflow_findings = FileAnalyzer().analyze_code(workflow, filepath=".github/workflows/build.yml", language="yaml")
        workflow_ids = {finding["id"] for finding in workflow_findings}
        self.assertIn("SEM-CI-001", workflow_ids, workflow_findings)
        self.assertIn("SEM-CI-002", workflow_ids, workflow_findings)
        self.assertIn("SEM-CI-003", workflow_ids, workflow_findings)
        self.assertIn("SEM-CI-004", workflow_ids, workflow_findings)
        self.assertIn("SEM-CI-005", workflow_ids, workflow_findings)


if __name__ == "__main__":
    unittest.main()
