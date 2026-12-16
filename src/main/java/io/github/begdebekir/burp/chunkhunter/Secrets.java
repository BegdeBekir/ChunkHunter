package io.github.begdebekir.burp.chunkhunter;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Secret and endpoint detection rules, reused from SecretSweep (same patterns, entropy and placeholder filtering, redaction). */
public final class Secrets {
    private Secrets() {}

    public enum Sev { HIGH, MEDIUM, LOW, INFO }

    /** group = capture group holding the secret value (0 = whole match). */
    public record Rule(String name, Sev severity, Pattern pattern, int group, boolean entropyCheck) {}

    public record Match(Rule rule, String value, int index) {}

    private static Rule r(String name, Sev sev, String regex) {
        return new Rule(name, sev, Pattern.compile(regex), 0, false);
    }

    private static Rule r(String name, Sev sev, String regex, int group, boolean entropy) {
        return new Rule(name, sev, Pattern.compile(regex), group, entropy);
    }

    public static final List<Rule> RULES = List.of(
            r("AWS access key ID", Sev.HIGH, "\\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16})\\b", 1, false),
            r("AWS secret access key", Sev.HIGH, "(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"`]([A-Za-z0-9/+=]{40})['\"`]", 1, true),
            r("Google API key", Sev.MEDIUM, "\\bAIza[0-9A-Za-z_\\-]{35}\\b"),
            r("Google OAuth client secret", Sev.HIGH, "\\bGOCSPX-[0-9A-Za-z_\\-]{28}\\b"),
            r("Google service account key", Sev.HIGH, "\"type\"\\s*:\\s*\"service_account\""),
            r("Firebase database URL", Sev.INFO, "\\bhttps://[a-z0-9-]+\\.firebaseio\\.com\\b"),
            r("Stripe secret key", Sev.HIGH, "\\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\\b"),
            r("Stripe publishable key", Sev.INFO, "\\bpk_live_[0-9a-zA-Z]{20,}\\b"),
            r("Slack token", Sev.HIGH, "\\bxox[abposr]-[0-9A-Za-z-]{10,}\\b"),
            r("Slack webhook", Sev.MEDIUM, "https://hooks\\.slack\\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{20,}"),
            r("Discord webhook", Sev.MEDIUM, "https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/\\d+/[A-Za-z0-9_-]{50,}"),
            r("GitHub token", Sev.HIGH, "\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\\b"),
            r("GitHub fine-grained token", Sev.HIGH, "\\bgithub_pat_[A-Za-z0-9_]{60,}\\b"),
            r("GitLab token", Sev.HIGH, "\\bglpat-[A-Za-z0-9_\\-]{20}\\b"),
            r("npm token", Sev.HIGH, "\\bnpm_[A-Za-z0-9]{36}\\b"),
            r("AI provider API key (project / service-account key)", Sev.HIGH, "\\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\\-]{20,}T3BlbkFJ[A-Za-z0-9_\\-]{20,}\\b"),
            r("AI provider API key", Sev.HIGH, "\\bsk-ant-(?:api|admin)\\d{2}-[A-Za-z0-9_\\-]{80,}\\b"),
            r("Twilio API key", Sev.HIGH, "\\bSK[0-9a-fA-F]{32}\\b"),
            r("SendGrid API key", Sev.HIGH, "\\bSG\\.[A-Za-z0-9_\\-]{22}\\.[A-Za-z0-9_\\-]{43}\\b"),
            r("Mailgun API key", Sev.HIGH, "\\bkey-[0-9a-zA-Z]{32}\\b"),
            r("Mailchimp API key", Sev.HIGH, "\\b[0-9a-f]{32}-us\\d{1,2}\\b"),
            r("Shopify access token", Sev.HIGH, "\\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\\b"),
            r("Square access token", Sev.HIGH, "\\bEAAA[A-Za-z0-9_\\-]{60}\\b"),
            r("PayPal Braintree token", Sev.HIGH, "access_token\\$production\\$[0-9a-z]{16}\\$[0-9a-f]{32}"),
            r("Heroku API key", Sev.HIGH, "(?i)heroku.{0,30}?\\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\b", 1, false),
            r("Azure storage connection string", Sev.HIGH, "DefaultEndpointsProtocol=https?;AccountName=[^;\\s]+;AccountKey=[A-Za-z0-9+/=]{40,}"),
            r("Azure SAS token", Sev.MEDIUM, "[?&]sv=\\d{4}-\\d{2}-\\d{2}&[^\\s\"'<>]{0,300}?sig=[A-Za-z0-9%+/=]{30,}"),
            r("Private key", Sev.HIGH, "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
            r("Database connection string with password", Sev.HIGH, "\\b(?:mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql|sqlserver)://[^\\s:'\"/@]+:[^\\s'\"@]{3,}@[^\\s'\"]+"),
            r("Basic auth credentials in URL", Sev.MEDIUM, "\\bhttps?://[A-Za-z0-9._%+-]{2,}:[^\\s'\"@/]{3,}@[A-Za-z0-9.-]+\\.[a-z]{2,}"),
            r("Telegram bot token", Sev.HIGH, "\\b(\\d{8,10}:AA[0-9A-Za-z_\\-]{33})\\b", 1, false),
            r("Sentry DSN", Sev.LOW, "https://[0-9a-f]{32}@(?:o\\d+\\.)?(?:ingest\\.)?(?:[a-z]{2}\\.)?sentry\\.io/\\d+"),
            r("Mapbox secret token", Sev.HIGH, "\\bsk\\.eyJ[A-Za-z0-9_\\-]{20,}\\.[A-Za-z0-9_\\-]{20,}\\b"),
            r("Algolia admin API key", Sev.HIGH, "(?i)algolia.{0,40}?(?:admin|write)[_-]?(?:api)?[_-]?key['\"`]?\\s*[:=]\\s*['\"`]([a-f0-9]{32})['\"`]", 1, false),
            r("Datadog API key", Sev.HIGH, "(?i)(?:dd|datadog)[_-]?(?:api|app)[_-]?key['\"`]?\\s*[:=]\\s*['\"`]([a-f0-9]{32}|[a-f0-9]{40})['\"`]", 1, false),
            r("New Relic key", Sev.HIGH, "\\bNR(?:AK|AA|II|JS)-[A-Z0-9]{27}\\b"),
            r("Cloudinary URL", Sev.HIGH, "\\bcloudinary://\\d{6,}:[A-Za-z0-9_\\-]{20,}@[a-z0-9_\\-]+"),
            r("DigitalOcean token", Sev.HIGH, "\\bdo[opr]_v1_[a-f0-9]{64}\\b"),
            r("Dropbox access token", Sev.HIGH, "\\bsl\\.[A-Za-z0-9_\\-]{130,}"),
            r("HashiCorp Vault token", Sev.HIGH, "\\bhv[sbr]\\.[A-Za-z0-9_\\-]{24,}\\b"),
            r("Postman API key", Sev.HIGH, "\\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\\b"),
            r("PyPI upload token", Sev.HIGH, "\\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\\-]{50,}"),
            r("Docker Hub personal access token", Sev.HIGH, "\\bdckr_pat_[A-Za-z0-9_\\-]{27}\\b"),
            r("Linear API key", Sev.HIGH, "\\blin_api_[A-Za-z0-9]{40}\\b"),
            r("Atlassian API token", Sev.HIGH, "\\bATATT3[A-Za-z0-9_\\-=]{150,}"),
            r("HubSpot private app token", Sev.HIGH, "\\bpat-(?:na|eu)1-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b"),
            r("Hugging Face token", Sev.HIGH, "\\bhf_[A-Za-z]{34}\\b"),
            r("Supabase service-role key", Sev.HIGH, "(?i)service[_-]?role[_-]?(?:key)?['\"`]?\\s*[:=]\\s*['\"`](eyJ[A-Za-z0-9_\\-]{10,}\\.eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,})['\"`]", 1, false),
            r("Okta API token", Sev.HIGH, "(?i)(?:okta|ssws)[^\\n]{0,30}?\\b(00[A-Za-z0-9_\\-]{40})\\b", 1, false),
            r("Twilio account SID + auth token", Sev.HIGH, "\\bAC[0-9a-f]{32}\\b[^\\n]{0,80}?\\b([0-9a-f]{32})\\b", 1, true),
            r("JSON Web Token", Sev.INFO, "\\beyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b"),
            r("Generic secret assignment", Sev.LOW,
                    "(?i)\\b[\\w-]*(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|passw(?:or)?d)[\\w-]*['\"`]?\\s*[:=]\\s*['\"`]([A-Za-z0-9_\\-+/=.]{16,128})['\"`]",
                    1, true),
            r("Internal IP address", Sev.INFO, "\\b(?:10\\.(?:\\d{1,3}\\.){2}\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3})\\b"),
            r("Source map reference", Sev.INFO, "//[#@] sourceMappingURL=(?!data:)(\\S+\\.map)", 1, false));

    private static final Set<String> PLACEHOLDERS = Set.of("password", "secret", "changeme", "example", "placeholder", "your_api_key",
            "xxxxxxxx", "undefined", "null", "test", "sample", "dummy", "redacted", "<secret>", "abcdefghijklmnop", "1234567890123456");

    public static List<Match> scan(String text, int maxPerRule) {
        List<Match> out = new ArrayList<>();
        if (text == null || text.isEmpty()) return out;
        for (Rule rule : RULES) {
            Matcher m = rule.pattern().matcher(text);
            Set<String> seen = new LinkedHashSet<>();
            int count = 0;
            while (m.find() && count < maxPerRule) {
                String v = m.group(rule.group());
                if (v == null || !seen.add(v)) continue;
                if (rule.entropyCheck() && !looksRandom(v)) continue;
                if (rule.name().equals("Internal IP address") && v.matches(".*\\.(0|255)$")) continue;
                out.add(new Match(rule, v, m.start(rule.group())));
                count++;
            }
        }
        return out;
    }

    static boolean looksRandom(String v) {
        String l = v.toLowerCase(Locale.ROOT);
        for (String p : PLACEHOLDERS) if (l.contains(p)) return false;
        if (l.chars().distinct().count() < 8) return false;
        if (v.matches("[a-z_\\-]+") || v.matches("[A-Z_\\-]+")) return false;        // identifiers / constants
        if (v.matches("(?i)[a-z]+(_[a-z]+)+")) return false;
        return entropy(v) >= 3.3;
    }

    public static double entropy(String s) {
        int[] counts = new int[128];
        int n = 0;
        for (char c : s.toCharArray()) if (c < 128) { counts[c]++; n++; }
        double e = 0;
        for (int c : counts) {
            if (c == 0) continue;
            double p = (double) c / n;
            e -= p * (Math.log(p) / Math.log(2));
        }
        return e;
    }

    public static String redact(String v) {
        if (v.length() <= 12) return v.substring(0, Math.min(4, v.length())) + "…";
        return v.substring(0, 8) + "…" + v.substring(v.length() - 4);
    }

    // -------------------------------------------------------------- endpoints

    static final Pattern QUOTED_PATH = Pattern.compile("[\"'`](/(?:[a-zA-Z0-9_\\-.~%]+/?)+(?:\\?[^\"'`\\s<>]{0,200})?)[\"'`]");
    static final Pattern FULL_URL = Pattern.compile("[\"'`](https?://[a-zA-Z0-9.\\-]+(?::\\d+)?(?:/[^\"'`\\s<>]{0,300})?)[\"'`]");
    static final Pattern API_PATH = Pattern.compile("[\"'`]((?:api|v\\d|graphql|rest|internal|admin)/[a-zA-Z0-9_\\-./{}:]+)[\"'`]");
    static final Pattern STATIC = Pattern.compile("(?i)\\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|mp4|mp3)(\\?.*)?$");

    /** Paths and URLs referenced from JavaScript/HTML (static assets removed). */
    public static Set<String> endpoints(String text, int max) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null) return out;
        for (Pattern p : new Pattern[]{FULL_URL, QUOTED_PATH, API_PATH}) {
            Matcher m = p.matcher(text);
            while (m.find() && out.size() < max) {
                String e = m.group(1);
                if (e.length() < 3 || e.startsWith("//") || STATIC.matcher(e).find()) continue;
                if (e.matches("/[a-z]{1,3}") || e.contains("/node_modules/") || e.equals("/")) continue;
                if (p == FULL_URL && e.matches("(?i)https?://(www\\.)?(w3\\.org|schema\\.org|reactjs\\.org|github\\.com/facebook|fb\\.me|mozilla\\.org|apache\\.org|jquery\\.com).*")) continue;
                out.add(p == API_PATH ? "/" + e : e);
            }
        }
        return out;
    }
}
