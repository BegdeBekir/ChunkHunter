package io.github.begdebekir.burp.secretsweep;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Set;

public class SelfTest {
    // Test values are assembled at runtime so that no token-shaped literal exists in the source
    // (keeps GitHub push protection and other secret scanners quiet).
    static String j(String... parts) {
        return String.join("", parts);
    }

    static boolean found(String text, String rule) {
        return Secrets.scan(text, 10).stream().anyMatch(m -> m.rule().name().equals(rule));
    }

    public static void main(String[] args) {
        String aws = j("AK", "IA", "Q3EGRZ7XJ4K2P9TB");
        T.check("AWS key id", found("var k='" + aws + "';", "AWS access key ID"));
        T.check("Google API key", found(j("key: \"AI", "za", "SyD8f3kLm2Qx9Zr7Vb1Nc4Ht6Yp0Wj5Ue2A\""), "Google API key"));
        T.check("Stripe secret", found(j("sk", "_live_", "51HxYzQaBcDeFgHiJkLmNoPq"), "Stripe secret key"));
        T.check("Slack token", found(j("xo", "xb-", "1234567890-0987654321-AbCdEfGhIjKlMnOp"), "Slack token"));
        T.check("GitHub token", found(j("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"), "GitHub token"));
        T.check("Private key", found(j("-----BEGIN RSA PRI", "VATE KEY-----\nMIIE"), "Private key"));
        T.check("DB connection string", found(j("mongodb", "+srv://admin:S3cr3tP4ss@cluster0.example.net/db"), "Database connection string with password"));
        T.check("Generic secret with entropy", found("const apiKey = \"" + j("q8Zr", "Lm2X", "v7Np4", "Tb9Wc1Kd") + "\";", "Generic secret assignment"));
        T.check("Generic placeholder ignored", !found("apiKey: \"YOUR_API_KEY_PLACEHOLDER\"", "Generic secret assignment"));
        T.check("Generic identifier ignored", !found("password: \"password_reset_form_field\"", "Generic secret assignment"));
        T.check("Internal IP", found("upstream 10.12.4.7:8080", "Internal IP address"));
        T.check("Source map", found("//# sourceMappingURL=app.min.js.map", "Source map reference"));
        T.check("inline source map ignored", !found("//# sourceMappingURL=data:application/json;base64,eyJ2", "Source map reference"));
        T.check("plain text has no findings", Secrets.scan("<html><body>Hello world, nothing to see here.</body></html>", 10).isEmpty());

        T.eq("redaction", "AKIAQ3EG…P9TB", Secrets.redact(aws));
        T.check("entropy of random > entropy of word", Secrets.entropy("q8ZrLm2Xv7Np4Tb9") > Secrets.entropy("aaaaaaaabbbbbbbb"));

        String js = "fetch('/api/v2/users/' + id); const u = \"https://internal.example.com/admin/export?x=1\"; "
                + "axios.get(`/graphql`); img.src='/static/logo.png'; route('api/orders/{id}/refund'); var x = '/a';";
        Set<String> e = Secrets.endpoints(js, 100);
        T.check("relative API path", e.contains("/api/v2/users/"));
        T.check("full URL", e.contains("https://internal.example.com/admin/export?x=1"));
        T.check("template literal path", e.contains("/graphql"));
        T.check("unquoted-prefix API path", e.contains("/api/orders/{id}/refund"));
        T.check("static assets skipped", !e.contains("/static/logo.png"));
        T.check("tiny paths skipped", !e.contains("/a"));
        List<Secrets.Match> many = Secrets.scan(("AK" + "IAQ3EGRZ7XJ4K2P9T").repeat(1) + "B " + aws, 10);
        T.check("duplicates collapsed", many.stream().filter(m -> m.rule().name().startsWith("AWS")).count() == 1);
        T.check("Telegram bot token", found(j("bot = '7712345678:", "AA", "Fq3Zt9Lm2Xv7Np4Tb9Wc1Kd8Rs6Hy0JgE'"), "Telegram bot token"));
        T.check("Sentry DSN", found(j("dsn: 'https://", "4f9a1c2b3d4e5f60718293a4b5c6d7e8", "@o123456.ingest.sentry.io/4504'"), "Sentry DSN"));
        T.check("DigitalOcean token", found(j("do", "p_v1_", "a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0a1b2"), "DigitalOcean token"));
        T.check("Docker Hub PAT", found(j("dckr", "_pat_", "Xq3Zt9Lm2Xv7Np4Tb9Wc1Kd8Rs6"), "Docker Hub personal access token"));
        T.check("Hugging Face token", found(j("h", "f_", "QxZrLmXvNpTbWcKdRsHyJgEaBcDeFgHiJk"), "Hugging Face token"));
        T.check("Vault token", found(j("VAULT_TOKEN=h", "vs.", "CAESIJq3Zt9Lm2Xv7Np4Tb9Wc1K"), "HashiCorp Vault token"));
        T.check("Postman key", found(j("PM", "AK-", "64a1b2c3d4e5f6a7b8c9d0e1", "-", "0123456789abcdef0123456789abcdef01"), "Postman API key"));
        T.check("Cloudinary URL", found(j("cloudinary", "://123456789012345:", "Aq3Zt9Lm2Xv7Np4Tb9Wc1Kd8", "@demo-cloud"), "Cloudinary URL"));
        T.check("Datadog key in config", found(j("DD_API_KEY: \"", "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "\""), "Datadog API key"));
        T.check("plain hex without context is not a Datadog key", !found("hash: \"0f1e2d3c4b5a69788796a5b4c3d2e1f0\"", "Datadog API key"));
        T.check("over 50 rules", Secrets.RULES.size() > 50);
        T.done();
    }
}
