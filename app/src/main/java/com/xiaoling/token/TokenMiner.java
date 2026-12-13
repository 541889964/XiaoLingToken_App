package com.xiaoling.token;

import android.content.Context;
import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Token 挖掘 / 校验 / 上传核心逻辑（独立辅助 App，不进主 App）。
 *
 * 链路：
 * 1. root（或 Shizuku 提权）读取智谱清言私有 shared_prefs，正则提取 atoken（eyJ 开头的 JWT）；
 * 2. 本地带签名请求官方流式接口做一次探针：HTTP 200 视为有效，401/403 视为失效；
 * 3. 校验通过后才允许上传到云端接口。
 *
 * 上传时可给 token 起名；密码可留空（明文共享），也可设密码（XOR 加密后上传 token_enc）。
 */
public final class TokenMiner {

    public static final String ZHIPU_PACKAGE = "com.zhipuai.qingyan";
    public static final String SHIZUKU_PACKAGE = "moe.shizuku.privileged.api";

    private static final String ASSISTANT_ID = "65940acff94777010aa6b796";
    private static final String SECRET = "8a1317a7468aa3ad86e997d08f3f31cb";
    private static final String STREAM_API =
            "https://chatglm.cn/chatglm/backend-api/assistant/stream";

    private static final Pattern AT_TOKEN = Pattern.compile(
            "atoken[\"']?\\s*(?:name=[\"'][^\"']*[\"'])?[^>]*>(eyJ[A-Za-z0-9._-]+)");
    private static final Pattern JWT = Pattern.compile("(eyJ[A-Za-z0-9._-]+)");

    private TokenMiner() {
    }

    public static boolean packageInstalled(Context ctx, String pkg) {
        try {
            ctx.getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean rootAvailable() {
        String[] paths = {"/system/bin/su", "/system/xbin/su", "/system/sbin/su",
                "/sbin/su"};
        for (String p : paths) if (new java.io.File(p).exists()) return true;
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
            boolean ok = p.waitFor(4, java.util.concurrent.TimeUnit.SECONDS) && p.exitValue() == 0;
            p.destroy();
            return ok;
        } catch (Exception e) {
            return false;
        }
    }

    /** root 执行 shell 命令；Shizuku 提权路径在 UI 标注，后续可接 Shizuku API */
    public static String execRoot(String cmd) throws Exception {
        Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
        if (!p.waitFor(8, java.util.concurrent.TimeUnit.SECONDS)) {
            p.destroy();
            throw new Exception("命令超时");
        }
        BufferedReader br = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line).append('\n');
        String err = readStream(p.getErrorStream());
        if (p.exitValue() != 0 && err.isEmpty()) throw new Exception("root 执行失败");
        return sb.toString();
    }

    private static String readStream(InputStream in) {
        try {
            BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String l;
            while ((l = br.readLine()) != null) sb.append(l).append('\n');
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** 从 shared_prefs 文本里提取 token；优先 atoken 字段，兜底任意 JWT */
    public static String extractToken(String xml) {
        if (xml == null || xml.isEmpty()) return "";
        Matcher m = AT_TOKEN.matcher(xml);
        if (m.find()) return m.group(1);
        Matcher j = JWT.matcher(xml);
        return j.find() ? j.group(1) : "";
    }

    /** 本地校验：带签名探针请求官方接口，2xx 视为有效 */
    public static boolean validate(String token) {
        if (token == null || token.isEmpty()) return false;
        HttpURLConnection c = null;
        try {
            JSONObject body = new JSONObject();
            body.put("assistant_id", ASSISTANT_ID);
            body.put("conversation_id", "");
            body.put("chat_type", "user_chat");
            JSONArray msgs = new JSONArray();
            JSONObject mo = new JSONObject();
            mo.put("role", "user");
            JSONArray content = new JSONArray();
            JSONObject co = new JSONObject();
            co.put("type", "text");
            co.put("text", "ping");
            content.put(co);
            mo.put("content", content);
            msgs.put(mo);
            body.put("messages", msgs);
            body.put("is_networking", false);
            JSONObject meta = new JSONObject();
            meta.put("selected_model", "glm-5.4");
            meta.put("reasoning_effort", "max");
            meta.put("platform", "pc");
            body.put("meta_data", meta);

            c = (HttpURLConnection) new URL(STREAM_API).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(20000);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            c.setRequestProperty("Accept", "text/event-stream");
            applySign(c, token);
            byte[] payload = body.toString().getBytes(StandardCharsets.UTF_8);
            try (java.io.OutputStream os = c.getOutputStream()) {
                os.write(payload);
            }
            int status = c.getResponseCode();
            return status >= 200 && status < 300;
        } catch (Exception e) {
            return false;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** 组装上传报文：密码为空走明文 token；非空走 XOR 加密 token_enc */
    public static JSONObject buildUploadPayload(String token, String name, String password) throws Exception {
        JSONObject out = new JSONObject();
        out.put("name", name == null ? "" : name.trim());
        out.put("time", System.currentTimeMillis());
        if (password == null || password.trim().isEmpty()) {
            out.put("token", token);
            out.put("token_pwd", false);
        } else {
            out.put("token_enc", encrypt(token, password.trim()));
            out.put("token_pwd", true);
        }
        return out;
    }

    /** 上传到云端接口，2xx 视为成功 */
    public static boolean upload(String url, JSONObject payload) throws Exception {
        if (url == null || url.isEmpty()) throw new Exception("未配置云端上传地址");
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(10000);
        c.setReadTimeout(15000);
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        byte[] body = payload.toString().getBytes(StandardCharsets.UTF_8);
        try (java.io.OutputStream os = c.getOutputStream()) {
            os.write(body);
        }
        int status = c.getResponseCode();
        c.disconnect();
        return status >= 200 && status < 300;
    }

    // ---------------- 签名 ----------------

    private static void applySign(HttpURLConnection c, String token) {
        String dev = deviceId(token);
        String ts = perturbedTimestamp();
        String nonce = UUID.randomUUID().toString();
        String sign = md5(ts + "-" + nonce + "-" + SECRET);
        c.setRequestProperty("Authorization", "Bearer " + token);
        c.setRequestProperty("User-Agent", "okhttp/4.9.1 DeviceId/" + dev);
        c.setRequestProperty("X-Device-Id", dev);
        c.setRequestProperty("X-App-Platform", "android");
        c.setRequestProperty("X-App-Version", "3.8.9");
        c.setRequestProperty("X-Timestamp", ts);
        c.setRequestProperty("X-Nonce", nonce);
        c.setRequestProperty("X-Sign", sign);
        c.setRequestProperty("X-Request-Id", nonce.replace("-", ""));
    }

    private static String deviceId(String token) {
        try {
            String[] seg = token.split("\\.");
            if (seg.length < 2) return "";
            String p = seg[1];
            while (p.length() % 4 != 0) p += "=";
            byte[] dec = Base64.getUrlDecoder().decode(p);
            JSONObject j = new JSONObject(new String(dec, StandardCharsets.UTF_8));
            return j.optString("device_id", "");
        } catch (Exception e) {
            return "";
        }
    }

    private static String perturbedTimestamp() {
        String ts = String.valueOf(System.currentTimeMillis());
        java.util.List<Character> sb = new java.util.ArrayList<>();
        for (char ch : ts.toCharArray()) sb.add(ch);
        sb.remove(sb.size() - 2);
        int sum = 0;
        for (char ch : sb) sum += ch - '0';
        sb.add(ts.length() - 2, String.valueOf(sum % 10).charAt(0));
        StringBuilder out = new StringBuilder();
        for (char ch : sb) out.append(ch);
        return out.toString();
    }

    private static String md5(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] d = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** XOR + SHA256 密钥流，base64 输出；与主 App 解密口径一致 */
    private static String encrypt(String token, String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] key = md.digest(password.getBytes(StandardCharsets.UTF_8));
        byte[] data = token.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) out[i] = (byte) (data[i] ^ key[i % key.length]);
        return Base64.encodeToString(out, Base64.NO_WRAP);
    }
}
