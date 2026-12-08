package io.github.begdebekir.burp.secretsweep;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** SecretSweep — finds leaked secrets and hidden endpoints in responses (passive, zero extra traffic). */
public class SecretSweepExtension implements BurpExtension {
    static final String NAME = "SecretSweep";
    static final String BG = "Credentials and tokens shipped to the browser (JavaScript bundles, config files, API responses) can be harvested by anyone. "
            + "Leaked cloud or payment keys often lead directly to data breaches or financial loss.";
    static final String FIX = "Remove the secret from client-side code and responses, revoke and rotate it immediately, and load secrets from a server-side "
            + "secret store. Restrict publishable keys by referrer/domain.";
    static final Set<MimeType> SCANNED = Set.of(MimeType.SCRIPT, MimeType.HTML, MimeType.JSON, MimeType.PLAIN_TEXT, MimeType.XML,
            MimeType.YAML, MimeType.UNRECOGNIZED, MimeType.AMBIGUOUS);
    static final int MAX_BODY = 5 * 1024 * 1024;

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable secrets;
    private ResultsTable endpoints;
    private JCheckBox scopeOnly;
    private JCheckBox showInfo;
    private final Set<String> seenSecrets = ConcurrentHashMap.newKeySet();
    private final Set<String> seenEndpoints = ConcurrentHashMap.newKeySet();
    private final Set<String> seenMaps = ConcurrentHashMap.newKeySet();
    private JCheckBox fetchMaps;
    private final AtomicInteger n1 = new AtomicInteger();
    private final AtomicInteger n2 = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "secretsweep", 2);
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.http().registerHttpHandler(new Recorder());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded — " + Secrets.RULES.size() + " secret rules active.");
    }

    private JComponent buildUi() {
        scopeOnly = new JCheckBox("In-scope traffic only", Ui.prefBool(api, "ss.scope", true));
        scopeOnly.addActionListener(e -> Ui.savePrefBool(api, "ss.scope", scopeOnly.isSelected()));
        showInfo = new JCheckBox("Show informational findings (JWTs, internal IPs, source maps)", Ui.prefBool(api, "ss.info", true));
        showInfo.addActionListener(e -> Ui.savePrefBool(api, "ss.info", showInfo.isSelected()));
        fetchMaps = new JCheckBox("Fetch source maps of in-scope scripts (one request per .map)", Ui.prefBool(api, "ss.maps", false));
        fetchMaps.setToolTipText("Source maps seen in traffic are always unpacked. With this option SecretSweep also requests the .map a script points to.");
        fetchMaps.addActionListener(e -> Ui.savePrefBool(api, "ss.maps", fetchMaps.isSelected()));
        secrets = new ResultsTable(api, new String[]{"#", "Severity", "Type", "Value (redacted)", "Found in"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class});
        secrets.persistIn("secrets");
        secrets.setColumnWidths(40, 70, 220, 260, 520);
        endpoints = new ResultsTable(api, new String[]{"#", "Endpoint", "Source"},
                new Class<?>[]{Integer.class, String.class, String.class});
        endpoints.persistIn("endpoints");
        endpoints.setColumnWidths(40, 520, 520);
        endpoints.addToolbarComponent(Ui.button("Copy all endpoints", e -> {
            StringBuilder sb = new StringBuilder();
            for (ResultsTable.Row r : endpoints.rows()) sb.append(r.value(1)).append('\n');
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
        }));
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Secrets", secrets);
        tabs.addTab("Endpoints", endpoints);
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("SecretSweep — secrets & endpoint hunter",
                "Watches Proxy responses (JS bundles, HTML, JSON, configs) for " + Secrets.RULES.size()
                        + " kinds of keys and tokens, and extracts API paths and URLs referenced in JavaScript. No extra requests are sent."), BorderLayout.NORTH);
        top.add(Ui.row(scopeOnly, showInfo, fetchMaps), BorderLayout.SOUTH);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        return root;
    }

    static AuditIssueSeverity sev(Secrets.Sev s) {
        return switch (s) {
            case HIGH -> AuditIssueSeverity.HIGH;
            case MEDIUM -> AuditIssueSeverity.MEDIUM;
            case LOW -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    static boolean scannable(HttpResponse r) {
        return r != null && r.body().length() > 0 && r.body().length() <= MAX_BODY && SCANNED.contains(r.mimeType());
    }

    // -------------------------------------------------------------- scanning

    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return "SecretSweep"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            if (rr.response() == null || !scannable(rr.response())) return AuditResult.auditResult();
            Map<Secrets.Rule, List<Secrets.Match>> byRule = new LinkedHashMap<>();
            for (Secrets.Match m : Secrets.scan(rr.response().bodyToString(), 10)) byRule.computeIfAbsent(m.rule(), k -> new ArrayList<>()).add(m);
            List<AuditIssue> issues = new ArrayList<>();
            for (Map.Entry<Secrets.Rule, List<Secrets.Match>> e : byRule.entrySet()) {
                Secrets.Rule rule = e.getKey();
                List<String> vals = new ArrayList<>();
                List<String> items = new ArrayList<>();
                for (Secrets.Match m : e.getValue()) {
                    vals.add(m.value());
                    items.add(Issues.code(Secrets.redact(m.value())) + " — " + Issues.code(Text.snippet(rr.response().bodyToString(), m.index(), 50)));
                }
                issues.add(Issues.issue(rule.name() + " disclosed (SecretSweep)",
                        "The response contains " + e.getValue().size() + " value(s) matching <b>" + Text.html(rule.name()) + "</b>:" + Issues.ul(items)
                                + (rule.severity() == Secrets.Sev.INFO ? "" : "Verify the value is real and still valid before reporting."),
                        FIX, BG, rr, sev(rule.severity()),
                        rule.severity() == Secrets.Sev.LOW ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM,
                        Issues.markResponse(rr, vals.toArray(new String[0]))));
            }
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    void analyze(HttpRequestResponse rr) {
        analyze(rr, false);
    }

    /** @param forceMaps fetch the script's source map even when the option is off (explicit menu action) */
    void analyze(HttpRequestResponse rr, boolean forceMaps) {
        String body = rr.response().bodyToString();
        String url = rr.request().url();
        if (SourceMaps.isSourceMap(body)) {
            if (seenMaps.add(rr.request().url().replaceAll("\\?.*$", ""))) unpack(rr, url);
            return;
        }
        String mapUrl = SourceMaps.mapUrl(url, body);
        if (mapUrl != null && (forceMaps || fetchMaps.isSelected()) && seenMaps.add(mapUrl.replaceAll("\\?.*$", ""))) {
            HttpRequestResponse map = fetch(rr, mapUrl, forceMaps);
            if (map != null && SourceMaps.isSourceMap(Net.body(map))) unpack(map, mapUrl);
        }
        scanText(body, Text.truncate(url, 200), rr, rr.response().mimeType());
    }

    /** Requests a source map with the script's request as template (cookies, headers), same scope rules. */
    HttpRequestResponse fetch(HttpRequestResponse script, String mapUrl, boolean forced) {
        try {
            if (!forced && !api.scope().isInScope(mapUrl)) return null;
            HttpRequest r = HttpRequest.httpRequestFromUrl(mapUrl);
            String cookie = script.request().headerValue("Cookie");
            if (cookie != null && r.httpService().host().equalsIgnoreCase(script.request().httpService().host())) r = r.withHeader("Cookie", cookie);
            return Net.send(api, r);
        } catch (Exception e) {
            api.logging().logToError("SecretSweep: could not fetch " + mapUrl + ": " + e.getMessage());
            return null;
        }
    }

    /** Scans every original file of a source map; findings name the map and the file. */
    void unpack(HttpRequestResponse map, String mapUrl) {
        List<SourceMaps.Source> files = SourceMaps.sources(Net.body(map));
        for (SourceMaps.Source f : files) scanText(f.content(), Text.truncate(mapUrl, 120) + " → " + Text.truncate(f.name(), 120), map, MimeType.SCRIPT);
        api.logging().logToOutput("SecretSweep: unpacked " + files.size() + " original file(s) from " + mapUrl);
    }

    void scanText(String body, String where, HttpRequestResponse rr, MimeType mt) {
        for (Secrets.Match m : Secrets.scan(body, 10)) {
            if (m.rule().severity() == Secrets.Sev.INFO && !showInfo.isSelected()) continue;
            if (!seenSecrets.add(m.rule().name() + "|" + m.value())) continue;
            Color c = switch (m.rule().severity()) {
                case HIGH -> ResultsTable.RED;
                case MEDIUM -> ResultsTable.ORANGE;
                case LOW -> ResultsTable.YELLOW;
                default -> null;
            };
            secrets.add(new Object[]{n1.incrementAndGet(), m.rule().severity().name(), m.rule().name(), Secrets.redact(m.value()), where},
                    c, "Response", Issues.markResponse(rr, m.value()));
        }
        if (mt == MimeType.SCRIPT || mt == MimeType.HTML || mt == MimeType.JSON) {
            for (String e : Secrets.endpoints(body, 500)) {
                if (seenEndpoints.add(e)) endpoints.add(new Object[]{n2.incrementAndGet(), e, where}, null, "Source", rr);
            }
        }
    }

    private final class Recorder implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            if (secrets != null && resp.toolSource().isFromTool(ToolType.PROXY) && scannable(resp)
                    && (!scopeOnly.isSelected() || resp.initiatingRequest().isInScope())) {
                HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(resp.initiatingRequest(), resp);
                Workers.run(api, pool, () -> analyze(rr));
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> withResp = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr.response() != null) withResp.add(rr);
            if (withResp.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("SecretSweep: scan selected responses (" + withResp.size() + ")");
            item.addActionListener(e -> withResp.forEach(rr -> Workers.run(api, pool, () -> analyze(rr))));
            JMenuItem siteMap = new JMenuItem("SecretSweep: scan the in-scope site map");
            siteMap.addActionListener(e -> Workers.run(api, pool, () -> {
                Set<String> done = new LinkedHashSet<>();
                for (HttpRequestResponse rr : api.siteMap().requestResponses(node -> api.scope().isInScope(node.url()))) {
                    if (rr.response() != null && scannable(rr.response()) && done.add(rr.request().url())) analyze(rr);
                }
                api.logging().logToOutput("SecretSweep: scanned " + done.size() + " in-scope site map responses"
                        + (done.isEmpty() ? " (add the target to Target → Scope first)." : "."));
            }));
            JMenuItem maps = new JMenuItem("SecretSweep: unpack source maps of selected scripts");
            maps.addActionListener(e -> withResp.forEach(rr -> Workers.run(api, pool, () -> analyze(rr, true))));
            return List.of(item, siteMap, maps);
        }
    }
}
