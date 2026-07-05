package projectsindsa;

import java.io.*;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Instant;
import java.util.*;

public class MaliciousURLChecker {
    private final Bloomfilters bloom;
    private final String filePath;
    private final Set<String> maliciousSet = Collections.synchronizedSet(new HashSet<>());//Stores all dangerous URLs
    private final Set<String> seenSet = Collections.synchronizedSet(new HashSet<>());// Stores all checked URLs

    private static final int MALICIOUS_THRESHOLD = 70;
    private static final int SUSPICIOUS_THRESHOLD = 40;
 // Suspicious keyword list with risk scores
    private static final Map<String, Integer> KEYWORD_SCORES = new LinkedHashMap<>();
    static {
        KEYWORD_SCORES.put("login", 40);
        KEYWORD_SCORES.put("signin", 40);
        KEYWORD_SCORES.put("verify", 40);
        KEYWORD_SCORES.put("account", 30);
        KEYWORD_SCORES.put("bank", 30);
        KEYWORD_SCORES.put("pay", 30);
        KEYWORD_SCORES.put("payment", 30);
        KEYWORD_SCORES.put("update", 20);
        KEYWORD_SCORES.put("confirm", 20);
        KEYWORD_SCORES.put("secure", 20);
        KEYWORD_SCORES.put("download", 20);
        KEYWORD_SCORES.put("install", 20);
        KEYWORD_SCORES.put("patch", 20);
        KEYWORD_SCORES.put("credential", 35);
        KEYWORD_SCORES.put("token", 25);
        KEYWORD_SCORES.put("redirect", 15);
        KEYWORD_SCORES.put("exploit", 40);
        KEYWORD_SCORES.put("malware", 40);
        KEYWORD_SCORES.put("sql", 30);
        KEYWORD_SCORES.put("xss", 30);
        KEYWORD_SCORES.put("ransom", 50);
    }
 // Constructor initializes Bloom filter, ensures file exists, and loads previous URL data.
    public MaliciousURLChecker(String filePath, int expectedElements, double falsePositiveRate) {
        this.filePath = filePath;
        this.bloom = new Bloomfilters(expectedElements, falsePositiveRate);
        ensureFileExists();//checks if the files are present and creates if not present 
        loadFromFile();//load saved URLs into memory
    }
 // Ensure the storage file exists; create parent directories and file if missing.
    private void ensureFileExists() {
        File f = new File(filePath);
        try {
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            if (!f.exists()) f.createNewFile();
        } catch (IOException e) {
            System.out.println("Could not create malicious URLs file: " + e.getMessage());
        }
    }
 // Load previously saved URLs: add seen URLs to seenSet and malicious URLs to bloom & maliciousSet.
    private void loadFromFile() {
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.trim().isEmpty()) continue;
                String[] parts = line.split("\t");
                String url = (parts.length >= 2) ? parts[1].trim() : parts[0].trim();
                if (url.isEmpty()) continue;

                seenSet.add(url);
                if (parts.length >= 1 && "MALICIOUS".equalsIgnoreCase(parts[0].trim())) {
                    maliciousSet.add(url);
                    bloom.add(url);// adding if it is malicious in the file 
                }
            }
        } catch (IOException e) {
            System.out.println(" Could not load malicious URLs: " + e.getMessage());
        }
    }

    private synchronized void persistURL(String status, String normalizedUrl, int score) {
        if (normalizedUrl == null || normalizedUrl.isEmpty()) return;

        boolean firstTime = seenSet.add(normalizedUrl); // true if not seen before

        if ("MALICIOUS".equalsIgnoreCase(status)) { // if URL is labeled MALICIOUS
            maliciousSet.add(normalizedUrl); // adds to maliciousSet and BitSet
            bloom.add(normalizedUrl);
        }

        if (firstTime) { // only write the URL to the file if it doesn't exists 
            try (FileWriter fw = new FileWriter(filePath, true);
                 BufferedWriter bw = new BufferedWriter(fw);
                 PrintWriter out = new PrintWriter(bw)) {
                String ts = Instant.now().toString();
                out.println(status + "\t" + normalizedUrl + "\t" + score + "\t" + ts);
            } catch (IOException e) {
                System.out.println("Failed to persist URL: " + e.getMessage());
            }
        }
    }

    public CheckResult isMalicious(String rawUrl) {
        String normalized = normalize(rawUrl);// we are normalizing the input url (getting it in its url form  )
        if (normalized == null) {
            return new CheckResult(0, "INVALID URL", rawUrl, false, Collections.emptyList());
        }// if normalization fails it returns invalid url

        List<String> reasons = new ArrayList<>();// storing the reasons why it is malicious 

        if (seenSet.contains(normalized)) {
            reasons.add("URL already in the database");
        }

        if (maliciousSet.contains(normalized) || bloom.contains(normalized)) {// it checks if it is in bloom filter or 
            return new CheckResult(100, " MALICIOUS (in the database)", normalized, true, reasons);//in the malicious data set 
        }

        String lower = normalized.toLowerCase(Locale.ROOT);// changes the case to lower
        int score = 0;
        for (Map.Entry<String, Integer> e : KEYWORD_SCORES.entrySet()) {// iterates through the map keyword_score
            String kw = e.getKey();
            if (lower.contains(kw)) {
                score += e.getValue();
                reasons.add("Contains suspicious words: '" + kw + "' (+" + e.getValue() + ")");
                // adding the reason why it is suspicious 
            }
        }
        // Exception Handling 
        try {
            URI u = new URI(normalized);// using a Uniform Resource Identifier 
            String host = u.getHost() == null ? "" : u.getHost();
            if (!host.isEmpty()) { // here we are adding the other reasons also 
                if (host.matches("^(\\d{1,3}\\.){3}\\d{1,3}$")) {
                    score += 25;
                    reasons.add("Host is an IP address (+25)");
                }
                if (host.length() > 30) {
                    score += 5;
                    reasons.add("Long domain name (+5)");
                }
                int dots = host.length() - host.replace(".", "").length();
                if (dots >= 3) {
                    score += 5;
                    reasons.add("Many subdomains (+5)");
                }
            }
        } catch (URISyntaxException ignored) {}// it catches URI syntax exception 
        // the program ignores it we already handle that in normalize()

        int pathLen = Math.max(0, normalized.length() - (normalized.indexOf('/', normalized.indexOf("://") + 3)));//Calculating path length
        if (pathLen > 80) {
            score += 5;
            reasons.add("Long path length (+5)");
        }

        score = Math.min(Math.max(score, 0), 100);// lets the score be to 0 to 100

        String message;// updating the final message
        if (score >= MALICIOUS_THRESHOLD) {
            message = " MALICIOUS";
            persistURL("MALICIOUS", normalized, score);
        } else if (score >= SUSPICIOUS_THRESHOLD) {
            message = "SUSPICIOUS";
            persistURL("SUSPICIOUS", normalized, score);
        } else {
            message = "SAFE";
            persistURL("SAFE", normalized, score);
        }

        return new CheckResult(score, message, normalized, true, reasons);
    }

    private String normalize(String raw) {
        if (raw == null) return null;
        raw = raw.trim();// trims extra spaces
        if (raw.isEmpty()) return null;
        try {
            URI uri = new URI(raw);// checks every part of url
            if (uri.getScheme() == null) uri = new URI("http://" + raw);
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost();
            int port = uri.getPort();
            String path = uri.getRawPath();
            String query = uri.getRawQuery();
            if (host == null) {
                String authority = uri.getRawAuthority();//gets middle string of URL
                if (authority != null) {
                    int at = authority.lastIndexOf('@');//index of @
                    host = (at >= 0) ? authority.substring(at + 1) : authority;
                    int colon = host.indexOf(':');
                    if (colon >= 0) {
                        try {
                            port = Integer.parseInt(host.substring(colon + 1));//stores port number after the .com string
                            host = host.substring(0, colon);//stores main string of url
                        } catch (NumberFormatException ignored) {}
                    }
                }
            }
            if (host == null) return null;
            host = host.toLowerCase(Locale.ROOT);
            if (path == null || path.isEmpty()) path = "/";
            else path = new URI(path).normalize().getPath();
            if (path.length() > 1 && path.endsWith("/")) path = path.substring(0, path.length() - 1);
            StringBuilder sb = new StringBuilder();// manipulates the string
            sb.append(scheme).append("://").append(host);
            if (port != -1) sb.append(":").append(port);
            sb.append(path);
            if (query != null && !query.isEmpty()) sb.append("?").append(query);
            return sb.toString();
        } catch (URISyntaxException e) { return null; }
    }
}