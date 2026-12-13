package com.xiaoling.token;

import android.content.Context;
import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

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

    // 官网静态站点通过 GitHub Contents API 回写 config.json（静态 Pages 本身不能收 POST）
    private static final String GH_OWNER = "541889964";
    private static final String GH_REPO = "xiaolingpro-site";
    private static final String GH_PATH = "config.json";
    private static final String SITE_CONFIG =
            "https://541889964.github.io/xiaolingpro-site/config.json";
    // 注意：PAT 由 local.properties / CI 环境变量注入 BuildConfig，不写进源码；APK 内仍可被反编译提取
    private static final String GH_TOKEN = BuildConfig.GH_TOKEN;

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

    /** 从 shared_prefs 文本里提取 token：与原参考一致，先取 atoken 后 > 与 < 之间的 eyJ，兜底任意 JWT */
    public static String extractToken(String xml) {
        if (xml == null || xml.isEmpty()) return "";
        int s = xml.indexOf("atoken");
        while (s != -1) {
            int gt = xml.indexOf('>', s);
            if (gt != -1) {
                int lt = xml.indexOf('<', gt + 1);
                if (lt != -1) {
                    String tok = xml.substring(gt + 1, lt).trim();
                    if (tok.startsWith("eyJ")) return tok;
                }
            }
            s = xml.indexOf("atoken", s + 6);
        }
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

    /** 拉取官网当前共享 token 列表（公开只读，无需鉴权） */
    public static JSONArray fetchRemoteTokens() throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(SITE_CONFIG).openConnection();
        c.setConnectTimeout(10000);
        c.setReadTimeout(15000);
        c.setRequestMethod("GET");
        int code = c.getResponseCode();
        String resp = readStream(code >= 400 ? c.getErrorStream() : c.getInputStream());
        c.disconnect();
        if (code < 200 || code >= 300) throw new Exception("官网读取失败 HTTP " + code);
        JSONObject root = new JSONObject(new JSONTokener(resp));
        JSONObject ai = root.optJSONObject("ai");
        JSONArray tokens = ai == null ? null : ai.optJSONArray("tokens");
        return tokens == null ? new JSONArray() : tokens;
    }

    /**
     * 默认直传官网：通过 GitHub Contents API 把校验过的 token 写入 config.json 的 ai.tokens。
     * 同名条目覆盖，新名字追加；加密条目不参与本机探针。
     */
    public static void uploadToSite(JSONObject payload) throws Exception {
        String api = "https://api.github.com/repos/" + GH_OWNER + "/" + GH_REPO
                + "/contents/" + GH_PATH;

        // 1. 读取现有 config.json（取 sha + base64 内容）
        JSONObject cur = githubGet(api);
        String sha = cur.optString("sha");
        String b64 = cur.optString("content").replaceAll("\\s", "");
        String cfg = new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
        JSONObject root = new JSONObject(new org.json.JSONTokener(cfg));

        JSONObject ai = root.optJSONObject("ai");
        if (ai == null) {
            ai = new JSONObject();
            root.put("ai", ai);
        }
        JSONArray tokens = ai.optJSONArray("tokens");
        if (tokens == null) tokens = new JSONArray();

        String name = payload.optString("name", "");
        boolean replaced = false;
        for (int i = 0; i < tokens.length(); i++) {
            JSONObject o = tokens.optJSONObject(i);
            if (o != null && name.equals(o.optString("name", ""))) {
                tokens.put(i, payload);
                replaced = true;
                break;
            }
        }
        if (!replaced) tokens.put(payload);
        ai.put("tokens", tokens);

        // 2. 重新编码并回写
        byte[] newCfg = root.toString(2).getBytes(StandardCharsets.UTF_8);
        String newB64 = Base64.getEncoder().encodeToString(newCfg);
        JSONObject body = new JSONObject();
        body.put("sha", sha);
        body.put("content", newB64);
        body.put("message", "token share: " + (name.isEmpty() ? "anonymous" : name));

        int status = githubPut(api, body);
        if (status < 200 || status >= 300) throw new Exception("官网回写失败 HTTP " + status);
    }

    /** 自定义云端接口兜底（默认不使用） */
    public static boolean upload(String url, JSONObject payload) throws Exception {
        if (url == null || url.isEmpty()) throw new Exception("未配置自定义云端上传地址");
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

    private static JSONObject githubGet(String api) throws Exception {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(api).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(15000);
            c.setRequestMethod("GET");
            c.setRequestProperty("Authorization", "Bearer " + GH_TOKEN);
            c.setRequestProperty("Accept", "application/vnd.github+json");
            int status = c.getResponseCode();
            String resp = readStream(status >= 400 ? c.getErrorStream() : c.getInputStream());
            if (status < 200 || status >= 300) throw new Exception("GitHub 读取失败 HTTP " + status);
            return new JSONObject(new org.json.JSONTokener(resp));
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static int githubPut(String api, JSONObject body) throws Exception {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(api).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(15000);
            c.setRequestMethod("PUT");
            c.setDoOutput(true);
            c.setRequestProperty("Authorization", "Bearer " + GH_TOKEN);
            c.setRequestProperty("Accept", "application/vnd.github+json");
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
            try (java.io.OutputStream os = c.getOutputStream()) {
                os.write(out);
            }
            return c.getResponseCode();
        } finally {
            if (c != null) c.disconnect();
        }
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
        return Base64.getEncoder().encodeToString(out);
    }
}
