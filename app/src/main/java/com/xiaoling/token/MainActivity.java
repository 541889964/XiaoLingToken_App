package com.xiaoling.token;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONObject;

/**
 * 小灵 Token 助手：root / Shizuku 环境下提取智谱 token，本地校验通过后再上传云端。
 * 主 App（小灵 Pro）只从官网读取 token，不内置本挖掘能力。
 */
public class MainActivity extends AppCompatActivity {

    private static final String PREFS = "miner_prefs";

    private TextView tvStatus, tvLog;
    private EditText etName, etPwd, etUrl;
    private Button btnMine, btnUpload;

    private String minedToken = "";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvStatus = findViewById(R.id.tvStatus);
        tvLog = findViewById(R.id.tvLog);
        etName = findViewById(R.id.etName);
        etPwd = findViewById(R.id.etPwd);
        etUrl = findViewById(R.id.etUrl);
        btnMine = findViewById(R.id.btnMine);
        btnUpload = findViewById(R.id.btnUpload);

        SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
        etName.setText(sp.getString("name", ""));
        etUrl.setText(sp.getString("url", ""));

        refreshStatus();

        btnMine.setOnClickListener(v -> mineAndValidate());
        btnUpload.setOnClickListener(v -> uploadToCloud());
    }

    private void refreshStatus() {
        boolean zhipu = TokenMiner.packageInstalled(this, TokenMiner.ZHIPU_PACKAGE);
        boolean root = TokenMiner.rootAvailable();
        boolean shizuku = TokenMiner.packageInstalled(this, TokenMiner.SHIZUKU_PACKAGE);
        tvStatus.setText("智谱清言：" + (zhipu ? "已安装" : "未安装") +
                "\nroot：" + (root ? "可用" : "不可用") +
                "\nShizuku：" + (shizuku ? "已安装" : "未安装"));
    }

    private void mineAndValidate() {
        log("开始提取…");
        new Thread(() -> {
            try {
                if (!TokenMiner.rootAvailable()) {
                    postLog("✗ 无 root：当前只能走 root 提取；Shizuku 提权通道预留中。");
                    return;
                }
                String xml = TokenMiner.execRoot(
                        "cat /data/data/" + TokenMiner.ZHIPU_PACKAGE + "/shared_prefs/*.xml 2>/dev/null");
                String token = TokenMiner.extractToken(xml);
                if (token.isEmpty()) {
                    postLog("✗ 没在私有目录找到 token（未登录智谱？）");
                    return;
                }
                postLog("已提取 token，正在本地校验…");
                boolean ok = TokenMiner.validate(token);
                if (ok) {
                    minedToken = token;
                    postLog("✓ 校验通过，token 有效，可以上传云端。");
                    runOnUiThread(() -> btnUpload.setEnabled(true));
                } else {
                    minedToken = "";
                    postLog("✗ 校验未通过：token 可能已失效，请重新登录智谱后再试。");
                    runOnUiThread(() -> btnUpload.setEnabled(false));
                }
            } catch (Exception e) {
                postLog("✗ 提取异常：" + e.getMessage());
            }
        }, "token-mine").start();
    }

    private void uploadToCloud() {
        if (minedToken.isEmpty()) {
            toast("请先提取并校验 token");
            return;
        }
        String name = etName.getText().toString().trim();
        String pwd = etPwd.getText().toString().trim();
        String url = etUrl.getText().toString().trim();
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString("name", name).putString("url", url).apply();

        log("正在上传到云端…");
        new Thread(() -> {
            try {
                JSONObject payload = TokenMiner.buildUploadPayload(minedToken, name, pwd);
                boolean ok = TokenMiner.upload(url, payload);
                if (ok) {
                    postLog("✓ 已上传" + (pwd.isEmpty() ? "（明文共享）" : "（加密·需密码解锁）") +
                            (name.isEmpty() ? "" : "，名称：" + name) + "。");
                } else {
                    postLog("✗ 上传失败：云端接口未返回成功状态。");
                }
            } catch (Exception e) {
                postLog("✗ 上传异常：" + e.getMessage());
            }
        }, "token-upload").start();
    }

    private void log(String s) {
        tvLog.append(s);
        tvLog.append("\n");
    }

    private void postLog(String s) {
        runOnUiThread(() -> log(s));
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }
}
