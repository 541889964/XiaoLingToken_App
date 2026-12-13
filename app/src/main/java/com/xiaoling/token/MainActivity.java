package com.xiaoling.token;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * 小灵 Token 助手：root / Shizuku 环境提取智谱 token，本地探针校验通过后再上传官网。
 * 主 App（小灵 Pro）只从官网读取 token，不内置本挖掘能力。
 */
public class MainActivity extends AppCompatActivity {

    private static final String PREFS = "miner_prefs";

    private TextView tvStatus, tvStage, tvLog;
    private EditText etName, etPwd;
    private Button btnMine, btnUpload;
    private LinearLayout remoteList;

    private String minedToken = "";
    private boolean busy = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvStatus = findViewById(R.id.tvStatus);
        tvStage = findViewById(R.id.tvStage);
        tvLog = findViewById(R.id.tvLog);
        etName = findViewById(R.id.etName);
        etPwd = findViewById(R.id.etPwd);
        btnMine = findViewById(R.id.btnMine);
        btnUpload = findViewById(R.id.btnUpload);
        remoteList = findViewById(R.id.remoteList);
        TextView btnRefresh = findViewById(R.id.btnRefresh);

        SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
        etName.setText(sp.getString("name", ""));

        btnMine.setOnClickListener(v -> mineAndValidate());
        btnUpload.setOnClickListener(v -> uploadToSite());
        btnRefresh.setOnClickListener(v -> refreshRemote());

        refreshStatus();
        refreshRemote();
    }

    private void refreshStatus() {
        new Thread(() -> {
            boolean zhipu = TokenMiner.packageInstalled(this, TokenMiner.ZHIPU_PACKAGE);
            boolean root = TokenMiner.rootAvailable();
            boolean shizuku = TokenMiner.packageInstalled(this, TokenMiner.SHIZUKU_PACKAGE);
            String text = "智谱清言：" + (zhipu ? "已安装" : "未安装") +
                    "\nroot：" + (root ? "可用" : "不可用") +
                    "\nShizuku：" + (shizuku ? "已安装" : "未安装");
            runOnUiThread(() -> tvStatus.setText(text));
        }, "miner-status").start();
    }

    private void setStage(String s) {
        runOnUiThread(() -> tvStage.setText(s));
    }

    private void log(String s) {
        runOnUiThread(() -> tvLog.append(s + "\n"));
    }

    private void mineAndValidate() {
        if (busy) return;
        busy = true;
        btnMine.setEnabled(false);
        new Thread(() -> {
            try {
                setStage("正在申请 root 权限…");
                if (!TokenMiner.rootAvailable()) {
                    fail("未获得 root：请先授权 root 后重试（Shizuku 通道预留中）");
                    return;
                }
                setStage("已获取 root，正在读取智谱私有目录…");
                String xml = TokenMiner.execRoot(
                        "cat /data/data/" + TokenMiner.ZHIPU_PACKAGE + "/shared_prefs/*.xml 2>/dev/null");
                String token = TokenMiner.extractToken(xml);
                if (token.isEmpty()) {
                    fail("私有目录里没找到 token（请确认已登录智谱清言）");
                    return;
                }
                setStage("已提取 token，正在本地校验…");
                boolean ok = TokenMiner.validate(token);
                if (ok) {
                    minedToken = token;
                    setStage("✓ 校验通过，可以上传官网");
                    log("✓ 校验通过，token 有效，可上传官网。");
                    runOnUiThread(() -> btnUpload.setEnabled(true));
                } else {
                    fail("校验未通过：token 可能已失效，请重新登录智谱后再试");
                }
            } catch (Exception e) {
                fail("提取异常：" + e.getMessage());
            } finally {
                busy = false;
                runOnUiThread(() -> btnMine.setEnabled(true));
            }
        }, "token-mine").start();
    }

    private void uploadToSite() {
        if (busy || minedToken.isEmpty()) {
            toast("请先提取并校验 token");
            return;
        }
        busy = true;
        btnUpload.setEnabled(false);
        new Thread(() -> {
            try {
                String name = etName.getText().toString().trim();
                String pwd = etPwd.getText().toString().trim();
                getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putString("name", name).apply();

                setStage("正在上传到官网…");
                log("正在上传到官网…");
                JSONObject payload = TokenMiner.buildUploadPayload(minedToken, name, pwd);
                TokenMiner.uploadToSite(payload);
                String kind = pwd.isEmpty() ? "明文共享" : "加密·需密码解锁";
                setStage("✓ 已上传官网（" + kind + "）");
                log("✓ 已上传官网" + (pwd.isEmpty() ? "（明文共享）" : "（加密·需密码解锁）") +
                        (name.isEmpty() ? "" : "，名称：" + name) + "。");
                refreshRemote();
            } catch (Exception e) {
                fail("上传异常：" + e.getMessage());
            } finally {
                busy = false;
                runOnUiThread(() -> btnUpload.setEnabled(true));
            }
        }, "token-upload").start();
    }

    private void refreshRemote() {
        new Thread(() -> {
            try {
                JSONArray tokens = TokenMiner.fetchRemoteTokens();
                runOnUiThread(() -> renderRemote(tokens));
            } catch (Exception e) {
                runOnUiThread(() -> renderRemote(null));
            }
        }, "token-remote").start();
    }

    private void renderRemote(JSONArray tokens) {
        remoteList.removeAllViews();
        if (tokens == null || tokens.length() == 0) {
            TextView empty = new TextView(this);
            empty.setText("官网暂无共享 token");
            empty.setTextColor(0x99F0D6C6);
            empty.setTextSize(12);
            empty.setPadding(0, 12, 0, 0);
            remoteList.addView(empty);
            return;
        }
        SimpleDateFormat fmt = new SimpleDateFormat("MM-dd HH:mm", Locale.ROOT);
        for (int i = 0; i < tokens.length(); i++) {
            JSONObject o = tokens.optJSONObject(i);
            if (o == null) continue;
            String name = o.optString("name", "");
            boolean pwd = o.optBoolean("token_pwd", false);
            long time = o.optLong("time", 0);
            TextView row = new TextView(this);
            String meta = (pwd ? "有密码 · 需解锁" : "无密码 · 可直连") +
                    (time > 0 ? " · " + fmt.format(new Date(time)) : "");
            row.setText((name.isEmpty() ? "未命名" : name) + "\n" + meta);
            row.setTextSize(13);
            row.setTextColor(0xF2F6F8);
            row.setPadding(0, 10, 0, 10);
            remoteList.addView(row);
        }
    }

    private void fail(String msg) {
        setStage("✗ " + msg);
        log("✗ " + msg);
        toast(msg);
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }
}
