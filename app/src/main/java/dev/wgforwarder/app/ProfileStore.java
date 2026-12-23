package dev.wgforwarder.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.UUID;
import java.util.ArrayList;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.Arrays;
import java.nio.file.Files;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class ProfileStore {
    static final String PREFS = "settings";
    private static final String KEY_ALIAS = "wireguard_config_key_v1";
    private final Context context;
    private final SharedPreferences prefs;

    ProfileStore(Context context) {
        this.context = context.getApplicationContext();
        prefs = this.context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        migrateProfileSwitches();
    }

    SharedPreferences prefs() { return prefs; }

    private SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) store.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build());
        return generator.generateKey();
    }

    private File secretFile(String id) {
        return new File(context.getNoBackupFilesDir(), "profile_" + id + ".bin");
    }

    JSONArray profiles() {
        try { return new JSONArray(prefs.getString("profiles", "[]")); }
        catch (Exception e) { return new JSONArray(); }
    }

    String selectedId() { return prefs.getString("selected", ""); }
    void select(String id) { prefs.edit().putString("selected", id).apply(); }

    String profileName(String id) {
        JSONArray arr = profiles();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject entry = arr.optJSONObject(i);
            if (entry != null && id.equals(entry.optString("id"))) return entry.optString("name");
        }
        return "";
    }

    // A profile is switched on when its "enabled" flag is set.
    boolean isProfileEnabled(String id) {
        JSONArray arr = profiles();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject entry = arr.optJSONObject(i);
            if (entry != null && id.equals(entry.optString("id"))) return enabled(entry);
        }
        return false;
    }

    private static boolean enabled(JSONObject entry) {
        return entry.optBoolean("enabled", false);
    }

    // Profiles saved before per-profile switches existed take the old all-profiles
    // connection state once, so an upgrade keeps running what was running.
    private void migrateProfileSwitches() {
        if (prefs.getBoolean("profileSwitchesMigrated", false)) return;
        boolean wasRunning = prefs.getBoolean("desiredRunning", false);
        JSONArray arr = profiles();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject entry = arr.optJSONObject(i);
            if (entry == null || entry.has("enabled")) continue;
            try { entry.put("enabled", wasRunning); } catch (Exception ignored) { }
        }
        prefs.edit().putString("profiles", arr.toString())
                .putBoolean("profileSwitchesMigrated", true).apply();
    }

    static final int DEFAULT_PROXY_PORT = 1080;

    boolean proxyEnabled() { return prefs.getBoolean("proxyEnabled", false); }

    int proxyPort() { return prefs.getInt("proxyPort", DEFAULT_PROXY_PORT); }

    void setProxy(boolean enabled, int port) {
        if (port < 1024 || port > 65535) throw new IllegalArgumentException("프록시 포트는 1024~65535 사이로 입력하세요.");
        prefs.edit().putBoolean("proxyEnabled", enabled).putInt("proxyPort", port).apply();
    }

    int enabledProfileCount() {
        JSONArray arr = profiles();
        int count = 0;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject entry = arr.optJSONObject(i);
            if (entry != null && enabled(entry)) count++;
        }
        return count;
    }

    // Switches one profile, or every profile when id is null.
    void setProfileEnabled(String id, boolean on) {
        JSONArray arr = profiles();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject entry = arr.optJSONObject(i);
            if (entry == null) continue;
            try {
                boolean target = id == null || id.equals(entry.optString("id"));
                entry.put("enabled", target ? on : enabled(entry));
            } catch (Exception ignored) { }
        }
        prefs.edit().putString("profiles", arr.toString()).apply();
    }

    private static void validateConfig(String text) {
        if (text == null || text.isEmpty() || text.length() > 65536) {
            throw new IllegalArgumentException("설정은 1~65536자여야 합니다.");
        }
        String section = "";
        boolean interfaceSection = false;
        boolean peerSection = false;
        boolean privateKey = false;
        boolean publicKey = false;
        for (String original : text.split("\\R")) {
            String line = original.trim();
            if (line.startsWith("#") || line.startsWith(";") || line.isEmpty()) continue;
            if (line.equalsIgnoreCase("[Interface]")) {
                section = "Interface";
                interfaceSection = true;
                continue;
            }
            if (line.equalsIgnoreCase("[Peer]")) {
                section = "Peer";
                peerSection = true;
                continue;
            }
            if (line.startsWith("[")) { section = ""; continue; }
            int equal = line.indexOf('=');
            if (equal < 0) continue;
            String keyName = line.substring(0, equal).trim();
            String value = line.substring(equal + 1).trim();
            if (section.equals("Interface") && keyName.equalsIgnoreCase("PrivateKey") && !value.isEmpty()) {
                privateKey = true;
            }
            if (section.equals("Peer") && keyName.equalsIgnoreCase("PublicKey") && !value.isEmpty()) {
                publicKey = true;
            }
        }
        if (!interfaceSection || !peerSection || !privateKey || !publicKey) {
            throw new IllegalArgumentException("[Interface]/PrivateKey와 [Peer]/PublicKey가 필요한 WireGuard 설정입니다.");
        }
    }

    private void encryptedWrite(String id, String text) throws Exception {
        byte[] plaintext = text.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = cipher.getIV();
        byte[] ciphertext = cipher.doFinal(plaintext);
        File target = secretFile(id);
        File pending = new File(context.getNoBackupFilesDir(), "profile_" + id + ".tmp");
        try (FileOutputStream out = new FileOutputStream(pending)) {
            out.write(iv);
            out.write(ciphertext);
            out.getFD().sync();
        }
        try {
            Files.move(pending.toPath(), target.toPath(),
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } finally {
            if (pending.exists()) pending.delete();
        }
    }

    void addProfile(String name, String text) throws Exception {
        assignUnassignedRulesToSelected();
        if (profiles().length() >= 50) throw new IllegalStateException("프로필은 최대 50개까지 등록할 수 있습니다.");
        validateConfig(text);
        String id = UUID.randomUUID().toString();
        encryptedWrite(id, text);
        JSONArray arr = profiles();
        JSONObject entry = new JSONObject();
        entry.put("id", id);
        entry.put("name", name.trim().isEmpty() ? "Home" : name.trim());
        entry.put("enabled", false);
        arr.put(entry);
        prefs.edit().putString("profiles", arr.toString()).putString("selected", id).apply();
    }

    void updateSelected(String name, String text) throws Exception {
        String id = selectedId();
        if (id.isEmpty()) throw new IllegalStateException("수정할 프로필을 먼저 선택하세요.");
        validateConfig(text);
        encryptedWrite(id, text);
        JSONArray arr = profiles();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject entry = arr.optJSONObject(i);
            if (entry != null && id.equals(entry.optString("id"))) {
                entry.put("name", name.trim().isEmpty() ? "Home" : name.trim());
                prefs.edit().putString("profiles", arr.toString()).apply();
                return;
            }
        }
        throw new IllegalStateException("프로필 목록에서 선택한 항목을 찾지 못했습니다.");
    }

    String configText() throws Exception {
        String id = selectedId();
        if (id.isEmpty()) throw new IllegalStateException("WireGuard 프로필을 가져오세요.");
        return decryptConfig(id);
    }

    String configText(String id) throws Exception {
        if (id == null || id.isEmpty() || profileName(id).isEmpty()) {
            throw new IllegalStateException("WireGuard 프로필을 찾을 수 없습니다.");
        }
        return decryptConfig(id);
    }

    void assignUnassignedRulesToSelected() {
        String fallback = selectedId();
        if (fallback.isEmpty()) {
            JSONArray saved = profiles();
            if (saved.length() > 0) fallback = saved.optJSONObject(0).optString("id");
        }
        if (fallback.isEmpty()) return;
        JSONArray old = rules();
        JSONArray updated = new JSONArray();
        boolean changed = false;
        for (int i = 0; i < old.length(); i++) {
            JSONObject item = old.optJSONObject(i);
            if (item == null) continue;
            if (item.optString("profileId").isEmpty()) {
                try { item.put("profileId", fallback); changed = true; }
                catch (Exception ignored) { }
            }
            updated.put(item);
        }
        if (changed) saveRules(updated);
    }

    JSONArray rulesForProfile(String profileId) {
        assignUnassignedRulesToSelected();
        JSONArray all = rules();
        JSONArray filtered = new JSONArray();
        for (int i = 0; i < all.length(); i++) {
            JSONObject item = all.optJSONObject(i);
            if (item != null && profileId.equals(item.optString("profileId"))) filtered.put(item);
        }
        return filtered;
    }

    void deleteSelected() {
        String id = selectedId();
        if (id.isEmpty()) return;
        JSONArray old = profiles();
        JSONArray updated = new JSONArray();
        for (int i = 0; i < old.length(); i++) {
            JSONObject p = old.optJSONObject(i);
            if (p != null && !id.equals(p.optString("id"))) updated.put(p);
        }
        if (secretFile(id).exists() && !secretFile(id).delete()) {
            // A failed deletion must not silently discard the profile entry.
            return;
        }
        String next = updated.length() > 0 ? updated.optJSONObject(0).optString("id") : "";
        JSONArray oldRules = rules();
        JSONArray keptRules = new JSONArray();
        for (int i = 0; i < oldRules.length(); i++) {
            JSONObject rule = oldRules.optJSONObject(i);
            if (rule != null && !id.equals(rule.optString("profileId"))) keptRules.put(rule);
        }
        prefs.edit().putString("profiles", updated.toString())
                .putString("selected", next)
                .putString("rules", keptRules.toString()).apply();
    }

    JSONArray rules() {
        try { return new JSONArray(prefs.getString("rules", "[]")); }
        catch (Exception e) { return new JSONArray(); }
    }
    void saveRules(JSONArray rules) { prefs.edit().putString("rules", rules.toString()).apply(); }
    static JSONObject rule(String name, int local, String targetHost, int targetPort, boolean enabled) {
        return rule(name, "127.0.0.1", local, targetHost, targetPort, enabled, "tcp", "");
    }
    static JSONObject rule(String name, int local, String targetHost, int targetPort,
                           boolean enabled, String mode, String tlsHost) {
        return rule(name, "127.0.0.1", local, targetHost, targetPort, enabled, mode, tlsHost);
    }
    static JSONObject rule(String name, String localAddress, int local, String targetHost, int targetPort,
                           boolean enabled, String mode, String tlsHost) {
        return rule(name, localAddress, local, targetHost, targetPort, enabled, mode, tlsHost, new ArrayList<>());
    }
    static JSONObject rule(String name, String localAddress, int local, String targetHost, int targetPort,
                           boolean enabled, String mode, String tlsHost, List<String> allowedDomains) {
        JSONObject o = new JSONObject();
        try {
            o.put("name", name);
            o.put("localAddress", localAddress);
            o.put("localPort", local);
            o.put("targetHost", targetHost);
            o.put("targetPort", targetPort);
            o.put("enabled", enabled);
            o.put("mode", mode);
            o.put("tlsHost", tlsHost);
            o.put("allowedDomains", new JSONArray(allowedDomains));
        } catch (Exception ignored) { }
        return o;
    }

    // Explicit backup is portable across devices: it is encrypted with a user
    // passphrase rather than the non-exportable Android Keystore key.
    byte[] backup(char[] password) throws Exception {
        assignUnassignedRulesToSelected();
        JSONObject document = new JSONObject();
        document.put("version", 2);
        JSONArray saved = profiles();
        JSONArray exported = new JSONArray();
        int selectedIndex = -1;
        for (int i = 0; i < saved.length(); i++) {
            JSONObject item = saved.getJSONObject(i);
            String id = item.getString("id");
            if (id.equals(selectedId())) selectedIndex = i;
            JSONObject entry = new JSONObject();
            entry.put("name", item.optString("name"));
            entry.put("config", decryptConfig(id));
            exported.put(entry);
        }
        document.put("profiles", exported);
        document.put("selectedIndex", selectedIndex);
        JSONArray exportedRules = new JSONArray();
        JSONArray savedRules = rules();
        for (int i = 0; i < savedRules.length(); i++) {
            JSONObject source = savedRules.optJSONObject(i);
            if (source == null) continue;
            JSONObject copy = new JSONObject(source.toString());
            String profileId = copy.optString("profileId", "");
            int profileIndex = -1;
            for (int p = 0; p < saved.length(); p++) {
                if (saved.getJSONObject(p).optString("id").equals(profileId)) {
                    profileIndex = p;
                    break;
                }
            }
            if (profileIndex < 0) profileIndex = selectedIndex >= 0 ? selectedIndex : 0;
            if (profileIndex >= saved.length()) throw new IllegalStateException("포워딩 규칙의 프로필을 찾을 수 없습니다.");
            copy.remove("profileId");
            copy.put("profileIndex", profileIndex);
            exportedRules.put(copy);
        }
        document.put("rules", exportedRules);
        document.put("autoStart", prefs.getBoolean("autoStart", false));
        document.put("autoReconnect", prefs.getBoolean("autoReconnect", true));
        document.put("proxyEnabled", proxyEnabled());
        document.put("proxyPort", proxyPort());
        byte[] plaintext = document.toString().getBytes(StandardCharsets.UTF_8);
        try { return BackupCodec.encrypt(plaintext, password); }
        finally { Arrays.fill(plaintext, (byte) 0); }
    }

    private String decryptConfig(String id) throws Exception {
        File file = secretFile(id);
        if (!file.isFile()) throw new IllegalStateException("프로필 암호화 파일이 없습니다.");
        byte[] all = Files.readAllBytes(file.toPath());
        if (all.length < 29) throw new IllegalStateException("프로필 암호화 파일이 손상되었습니다.");
        byte[] iv = Arrays.copyOfRange(all, 0, 12);
        byte[] data = Arrays.copyOfRange(all, 12, all.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(data), StandardCharsets.UTF_8);
    }

    void restore(byte[] backup, char[] password) throws Exception {
        byte[] plaintext = BackupCodec.decrypt(backup, password);
        JSONObject document;
        try { document = new JSONObject(new String(plaintext, StandardCharsets.UTF_8)); }
        finally { Arrays.fill(plaintext, (byte) 0); }
        int backupVersion = document.getInt("version");
        if (backupVersion != 1 && backupVersion != 2) throw new IllegalArgumentException("지원하지 않는 백업 버전입니다.");
        JSONArray incoming = document.getJSONArray("profiles");
        JSONArray forwarding = document.getJSONArray("rules");
        if (incoming.length() > 50 || forwarding.length() > 100) {
            throw new IllegalArgumentException("백업 항목 수가 너무 많습니다.");
        }
        int selectedIndex = document.getInt("selectedIndex");
        if (selectedIndex < -1 || selectedIndex >= incoming.length()) {
            throw new IllegalArgumentException("잘못된 선택 프로필입니다.");
        }
        // Validate the entire backup before replacing any saved settings.
        Set<String> listeners = new HashSet<>();
        for (int i = 0; i < incoming.length(); i++) {
            JSONObject item = incoming.getJSONObject(i);
            validateConfig(item.getString("config"));
            if (item.getString("name").length() > 200) throw new IllegalArgumentException("프로필 이름이 너무 깁니다.");
        }
        for (int i = 0; i < forwarding.length(); i++) {
            JSONObject r = forwarding.getJSONObject(i);
            int local = r.getInt("localPort");
            int target = r.getInt("targetPort");
            String host = r.getString("targetHost");
            String localAddress = r.optString("localAddress", "127.0.0.1").trim();
            if (localAddress.isEmpty()) localAddress = "127.0.0.1";
            String mode = r.optString("mode", "tcp");
            if ((local != 443 && (local < 1024 || local > 65535)) || target < 1 || target > 65535 || !validIPv4(host) ||
                    !validLoopbackIPv4(localAddress) ||
                    (!"tcp".equals(mode) && !"http-https".equals(mode))) {
                throw new IllegalArgumentException("백업에 잘못된 포워딩 규칙이 있습니다.");
            }
            if (backupVersion >= 2) {
                int profileIndex = r.optInt("profileIndex", -1);
                if (profileIndex < 0 || profileIndex >= incoming.length()) {
                    throw new IllegalArgumentException("포워딩 규칙의 프로필 연결이 잘못되었습니다.");
                }
            }
            r.put("localAddress", localAddress);
            if ("http-https".equals(mode) && !validTLSHost(r.optString("tlsHost"))) {
                throw new IllegalArgumentException("백업에 잘못된 HTTPS 도메인이 있습니다.");
            }
            if (r.has("allowedDomains")) {
                JSONArray domains = r.optJSONArray("allowedDomains");
                if (domains == null || domains.length() > DomainList.MAX
                        || ("http-https".equals(mode) && domains.length() > 0)) {
                    throw new IllegalArgumentException("백업에 잘못된 허용 도메인 목록이 있습니다.");
                }
                for (int d = 0; d < domains.length(); d++) {
                    Object item = domains.get(d);
                    if (!(item instanceof String) || !DomainList.valid(DomainList.normalize((String) item))) {
                        throw new IllegalArgumentException("백업에 잘못된 허용 도메인이 있습니다.");
                    }
                }
            }
            if (r.getBoolean("enabled") && !listeners.add(localAddress + ":" + local)) {
                throw new IllegalArgumentException("백업에 중복 로컬 IP/포트가 있습니다.");
            }
        }
        boolean autoStart = document.getBoolean("autoStart");
        boolean autoReconnect = document.getBoolean("autoReconnect");
        boolean proxyEnabled = document.optBoolean("proxyEnabled", false);
        int proxyPort = document.optInt("proxyPort", DEFAULT_PROXY_PORT);
        if (proxyPort < 1024 || proxyPort > 65535) throw new IllegalArgumentException("백업에 잘못된 프록시 포트가 있습니다.");

        // Stage all encrypted profile files before changing SharedPreferences.
        List<String> newIds = new ArrayList<>();
        JSONArray newProfiles = new JSONArray();
        try {
            for (int i = 0; i < incoming.length(); i++) {
                JSONObject item = incoming.getJSONObject(i);
                String id = UUID.randomUUID().toString();
                newIds.add(id);
                encryptedWrite(id, item.getString("config"));
                JSONObject entry = new JSONObject();
                entry.put("id", id);
                entry.put("name", item.getString("name"));
                entry.put("enabled", false);
                newProfiles.put(entry);
            }
            JSONArray previous = profiles();
            String selected = selectedIndex < 0 ? "" : newIds.get(selectedIndex);
            JSONArray restoredRules = new JSONArray();
            for (int i = 0; i < forwarding.length(); i++) {
                JSONObject copy = new JSONObject(forwarding.getJSONObject(i).toString());
                int profileIndex = backupVersion >= 2 ? copy.optInt("profileIndex", -1)
                        : (selectedIndex >= 0 ? selectedIndex : (newIds.isEmpty() ? -1 : 0));
                copy.remove("profileIndex");
                if (profileIndex < 0 || profileIndex >= newIds.size()) {
                    throw new IllegalArgumentException("포워딩 규칙에 연결할 프로필이 없습니다.");
                }
                copy.put("profileId", newIds.get(profileIndex));
                restoredRules.put(copy);
            }
            boolean success = prefs.edit()
                    .putString("profiles", newProfiles.toString())
                    .putString("selected", selected)
                    .putString("rules", restoredRules.toString())
                    .putBoolean("autoStart", autoStart)
                    .putBoolean("autoReconnect", autoReconnect)
                    .putBoolean("proxyEnabled", proxyEnabled)
                    .putInt("proxyPort", proxyPort)
                    .putBoolean("desiredRunning", false)
                    .remove("lastError")
                    .commit();
            if (!success) throw new IllegalStateException("설정 저장에 실패했습니다.");
            for (int i = 0; i < previous.length(); i++) {
                JSONObject old = previous.optJSONObject(i);
                if (old != null) secretFile(old.optString("id")).delete();
            }
        } catch (Exception err) {
            // Staged files can be discarded; the previous settings remain intact
            // until the preferences commit has succeeded.
            for (String id : newIds) secretFile(id).delete();
            throw err;
        }
    }

    static boolean validLoopbackIPv4(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4 || !"127".equals(parts[0])) return false;
        try {
            for (String part : parts) {
                if (!part.matches("[0-9]{1,3}")) return false;
                int value = Integer.parseInt(part);
                if (value < 0 || value > 255 || !part.equals(Integer.toString(value))) return false;
            }
            return true;
        } catch (NumberFormatException bad) { return false; }
    }

    private static boolean validIPv4(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) return false;
        try {
            int first = Integer.parseInt(parts[0]);
            if (first == 0 || first == 127 || first >= 224) return false;
            for (String part : parts) {
                if (!part.matches("[0-9]{1,3}")) return false;
                int n = Integer.parseInt(part);
                if (n > 255) return false;
            }
            return true;
        } catch (NumberFormatException bad) { return false; }
    }

    private static boolean validTLSHost(String host) {
        return host.length() <= 253 && !host.matches("[0-9.]+") &&
                host.matches("(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$");
    }

}
