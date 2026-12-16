package io.github.begdebekir.burp.chunkhunter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The chunk maps found so far, every chunk they list and its state. Only strings are kept (no HTTP messages), so
 * the model stays small on large projects; it is saved in the Burp project file as text. Thread-safe.
 */
final class Model {

    enum Status {
        LOADED("loaded"),
        UNLOADED("unloaded"),
        FETCHING("fetching"),
        FETCHED("fetched (was unloaded)"),
        FAILED("unloaded, fetch failed"),
        CROSS_ORIGIN("other origin, not fetched"),
        OUT_OF_SCOPE("out of scope, not fetched");

        final String label;

        Status(String label) { this.label = label; }

        /** Chunks that only exist because the browser never loaded them (the ones ChunkHunter is about). */
        boolean wasUnloaded() { return this != LOADED; }
    }

    static final class Chunk {
        final String url;
        final String key;
        final String origin;
        volatile String name;
        volatile String route;
        volatile Status status;
        volatile int code;

        Chunk(String url, String name, String route, Status status) {
            this.url = url;
            this.key = ChunkMaps.normalize(url);
            this.origin = ChunkMaps.origin(url);
            this.name = name;
            this.route = route;
            this.status = status;
        }
    }

    static final class Manifest {
        final String id;
        final ChunkMaps.Kind kind;
        final String source;
        final String origin;
        final List<String> chunkKeys = new ArrayList<>();
        final Set<String> routes = new LinkedHashSet<>();

        Manifest(ChunkMaps.Kind kind, String source, String origin) {
            this.id = kind.name() + " " + ChunkMaps.normalize(source);
            this.kind = kind;
            this.source = source;
            this.origin = origin;
        }
    }

    static final int MAX_SEEN = 200_000;
    static final int MAX_CHUNKS = 20_000;

    private final Map<String, Manifest> manifests = new LinkedHashMap<>();
    private final Map<String, Chunk> chunks = new LinkedHashMap<>();
    private final Map<String, Set<String>> probes = new LinkedHashMap<>();
    private final Set<String> probed = new LinkedHashSet<>();
    private final Set<String> seen = ConcurrentHashMap.newKeySet();

    /**
     * Adds a chunk map found in a response from {@code origin}. A chunk on another origin than the response is
     * marked CROSS_ORIGIN and never fetched. Returns the number of chunks that are new and unloaded.
     */
    synchronized int merge(ChunkMaps.ChunkMap map, String origin) {
        if (origin == null) return 0;
        Manifest m = manifests.computeIfAbsent(new Manifest(map.kind(), map.source(), origin).id,
                k -> new Manifest(map.kind(), map.source(), origin));
        m.routes.addAll(map.routes());
        for (String p : map.probes()) addProbe(origin, p);
        int fresh = 0;
        for (ChunkMaps.Entry e : map.entries()) {
            String key = ChunkMaps.normalize(e.url());
            Chunk c = chunks.get(key);
            if (c == null) {
                if (chunks.size() >= MAX_CHUNKS) break;
                Status s = !origin.equals(ChunkMaps.origin(e.url())) ? Status.CROSS_ORIGIN
                        : seen.contains(key) ? Status.LOADED : Status.UNLOADED;
                c = new Chunk(e.url(), e.name(), e.route(), s);
                chunks.put(key, c);
                if (s == Status.UNLOADED) fresh++;
            } else {
                if (e.route() != null && c.route == null) c.route = e.route();
                if (c.name == null || c.name.equals(ChunkMaps.name(c.url))) c.name = e.name();
            }
            if (!m.chunkKeys.contains(key)) m.chunkKeys.add(key);
        }
        return fresh;
    }

    /** A URL was answered in Proxy traffic: the browser loaded it. */
    void markSeen(String url) {
        String key = ChunkMaps.normalize(url);
        if (seen.size() < MAX_SEEN) seen.add(key);
        synchronized (this) {
            Chunk c = chunks.get(key);
            if (c != null && c.status == Status.UNLOADED) c.status = Status.LOADED;
        }
    }

    /** Claims an unloaded chunk for fetching (so two runs never fetch it twice). */
    synchronized boolean claim(Chunk c) {
        if (c.status != Status.UNLOADED) return false;
        c.status = Status.FETCHING;
        return true;
    }

    synchronized void setStatus(Chunk c, Status s, int code) {
        c.status = s;
        c.code = code;
    }

    synchronized List<Chunk> unloaded(String origin) {
        List<Chunk> out = new ArrayList<>();
        for (Manifest m : manifests.values()) {
            if (!m.origin.equals(origin)) continue;
            for (String k : m.chunkKeys) {
                Chunk c = chunks.get(k);
                if (c != null && c.status == Status.UNLOADED && !out.contains(c)) out.add(c);
            }
        }
        return out;
    }

    synchronized List<Manifest> manifests(String origin) {
        List<Manifest> out = new ArrayList<>();
        for (Manifest m : manifests.values()) if (origin == null || m.origin.equals(origin)) out.add(m);
        return out;
    }

    synchronized Set<String> origins() {
        Set<String> out = new LinkedHashSet<>();
        for (Manifest m : manifests.values()) out.add(m.origin);
        return out;
    }

    synchronized Chunk chunk(String key) { return chunks.get(key); }

    /** The first manifest (in discovery order) that lists the chunk. */
    synchronized Manifest manifestOf(Chunk c) {
        for (Manifest m : manifests.values()) if (m.chunkKeys.contains(c.key)) return m;
        return null;
    }

    synchronized List<Chunk> chunksOf(Manifest m) {
        List<Chunk> out = new ArrayList<>();
        for (String k : m.chunkKeys) { Chunk c = chunks.get(k); if (c != null) out.add(c); }
        return out;
    }

    synchronized void addProbe(String origin, String url) {
        if (origin == null || url == null || !origin.equals(ChunkMaps.origin(url))) return;
        Set<String> s = probes.computeIfAbsent(origin, k -> new LinkedHashSet<>());
        if (s.size() < 20) s.add(url);
    }

    /** Build-manifest URLs not requested yet (each is requested at most once). */
    synchronized List<String> takeProbes(String origin) {
        List<String> out = new ArrayList<>();
        for (String p : probes.getOrDefault(origin, Set.of())) {
            String k = ChunkMaps.normalize(p);
            if (!seen.contains(k) && probed.add(k)) out.add(p);
        }
        return out;
    }

    /** {chunk maps, chunks, never loaded and not fetched yet (incl. failed), fetched, fetch failures}. */
    synchronized int[] counts() {
        int unloaded = 0, fetched = 0, failed = 0;
        for (Chunk c : chunks.values()) {
            if (c.status == Status.UNLOADED || c.status == Status.FAILED) unloaded++;
            if (c.status == Status.FETCHED) fetched++;
            if (c.status == Status.FAILED) failed++;
        }
        return new int[]{manifests.size(), chunks.size(), unloaded, fetched, failed};
    }

    /** True when this chunk map (same kind, same source URL) is already recorded. */
    synchronized boolean hasManifest(ChunkMaps.Kind kind, String source) {
        return manifests.containsKey(kind.name() + " " + ChunkMaps.normalize(source));
    }

    synchronized void clear() {
        manifests.clear();
        chunks.clear();
        probes.clear();
        probed.clear();
    }

    // ------------------------------------------------------------------ persistence (plain text)

    private static String clean(String s) {
        return s == null ? "" : s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }

    synchronized String encode() {
        StringBuilder sb = new StringBuilder("chunkhunter-model 1\n");
        for (Manifest m : manifests.values()) {
            sb.append("M\t").append(m.kind.name()).append('\t').append(clean(m.source)).append('\t').append(clean(m.origin)).append('\n');
            for (String r : m.routes) sb.append("R\t").append(clean(r)).append('\n');
            for (String k : m.chunkKeys) {
                Chunk c = chunks.get(k);
                if (c == null) continue;
                Status s = c.status == Status.FETCHING ? Status.UNLOADED : c.status;
                sb.append("C\t").append(clean(c.url)).append('\t').append(clean(c.name)).append('\t').append(clean(c.route))
                        .append('\t').append(s.name()).append('\t').append(c.code).append('\n');
            }
        }
        for (String p : probed) sb.append("P\t").append(clean(p)).append('\n');
        return sb.toString();
    }

    /**
     * Restores a model saved by {@link #encode()}. Returns the number of damaged lines that were skipped (the caller
     * logs them); text that is not a saved model at all is ignored.
     */
    synchronized int decode(String text) {
        if (text == null || !text.startsWith("chunkhunter-model 1\n")) return 0;
        int damaged = 0;
        Manifest cur = null;
        for (String line : text.split("\n")) {
            String[] p = line.split("\t", -1);
            try {
                switch (p[0]) {
                    case "M" -> {
                        cur = new Manifest(ChunkMaps.Kind.valueOf(p[1]), p[2], p[3]);
                        Manifest existing = manifests.putIfAbsent(cur.id, cur);
                        if (existing != null) cur = existing;
                    }
                    case "R" -> { if (cur != null) cur.routes.add(p[1]); }
                    case "C" -> {
                        if (cur == null) continue;
                        Chunk c = new Chunk(p[1], p[2], p[3].isEmpty() ? null : p[3], Status.valueOf(p[4]));
                        c.code = Integer.parseInt(p[5]);
                        chunks.putIfAbsent(c.key, c);
                        if (!cur.chunkKeys.contains(c.key)) cur.chunkKeys.add(c.key);
                    }
                    case "P" -> probed.add(p[1]);
                    default -> { }
                }
            } catch (RuntimeException damagedLine) {
                damaged++; // parsing fallback: skip the damaged line, counted and logged by the caller
            }
        }
        return damaged;
    }

    /** One line per chunk: "kind | manifest source | chunk url | status" (used by the end-to-end test and the log). */
    synchronized List<String> report() {
        List<String> out = new ArrayList<>();
        for (Manifest m : manifests.values())
            for (String k : m.chunkKeys) {
                Chunk c = chunks.get(k);
                if (c != null) out.add(m.kind.name() + " | " + m.source + " | " + c.url + " | " + c.status.name());
            }
        return out;
    }
}
