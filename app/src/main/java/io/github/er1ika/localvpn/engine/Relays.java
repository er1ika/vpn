package io.github.er1ika.localvpn.engine;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Адреса посредников для сайтов, которые сами не пускают Россию: ChatGPT, Gemini, Spotify и других.
 * Маскировка тут бессильна: сайт видит страну по адресу. То же делают строки в файле hosts, но адреса
 * посредников меняются, поэтому спрашиваем их у общедоступного DNS https://geohide.ru.
 *
 * <p>Посредник передаёт соединение сайту, не расшифровывая: сертификат по-прежнему проверяет приложение.
 * Но он видит имя сайта и IP-адрес телефона. Поэтому спрашиваем только об именах из этого списка; о
 * банках, магазинах и обо всём, что открывается и так, посредник ничего не узнаёт.
 */
public final class Relays implements DnsResolver {
    /** Отдельный список GeoHide для игр Supercell: Clash Royale, Brawl Stars и других. */
    private static final Set<String> SUPERCELL_DOMAINS = new HashSet<>(Arrays.asList(
            ("boombeach.com boombeachgame.com brawlstars.com brawlstarsgame.com clash.com "
            + "clashmini.com clashofclans.com clashroyale.com clashroyaleapp.com "
            + "gamesfirsthelsinki.com hayday.com haydaygame.com mo.co mocogame.com "
            + "seeurlpcl.com squadbusters.com squadbustersgame.com supercell.com "
            + "supercell.helpshift.com supercell.net supercellcreators.com supercellgames.com "
            + "supercellid.com supercellstore.com").split(" ")));

    /** Вместе с поддоменами. Отобраны из https://github.com/Internet-Helper/GeoHideDNS. */
    private static final Set<String> DOMAINS = new HashSet<>(Arrays.asList((
            // Нейросети
            "openai.com chatgpt.com oaistatic.com oaiusercontent.com claude.ai claude.com anthropic.com "
            + "claudeusercontent.com grok.com x.ai grok.x.com meta.ai pi.ai manus.im files.manuscdn.com "
            + "genspark.ai openrouter.ai opencode.ai hume.ai cerebras.ai api.groq.com console.groq.com "
            + "elevenlabs.io elevenmusic.io elevenreader.io deepl.com deepl.app linguee.com reve.art "
            + "reve.com remove.bg monica.im yupp.ai arkoselabs.com "
            // Google
            + "gemini.google.com gemini.google aistudio.google.com ai.google.dev makersuite.google.com "
            + "generativelanguage.googleapis.com alkalimakersuite-pa.clients6.google.com "
            + "alkalicore-pa.clients6.google.com webchannel-alkalimakersuite-pa.clients6.google.com "
            + "geminiweb-pa.clients6.google.com geminiweb-pa.clients.google.com bard.google.com "
            + "aisandbox-pa.googleapis.com robinfrontend-pa.googleapis.com "
            + "assistant-s3-pa.googleapis.com proactivebackend-pa.googleapis.com "
            + "notebooklm.google.com notebooklm.google notebook.google.com notebook.google "
            + "notebook-pa.googleapis.com notebooklm-pa.googleapis.com labstailwind.pa.googleapis.com "
            + "labs.google labs.google.com flow.google flow.google.com jules.google jules.google.com "
            + "opal.google opal.google.com stitch.withgoogle.com aitestkitchen.withgoogle.com "
            + "antigravity.google antigravity.googleapis.com antigravity-pa.googleapis.com "
            + "daily-cloudcode-pa.googleapis.com generativeai.google deepmind.google deepmind.com "
            // Microsoft и игры
            + "copilot.microsoft.com sydney.bing.com edgeservices.bing.com designer.microsoft.com "
            + "gssv-play-prod.xboxlive.com xboxdesignlab.xbox.com "
            // Музыка и видео
            + "spotify.com spotify.dev scdn.co deezer.com last.fm ws.audioscrobbler.com gql.twitch.tv "
            + "usher.ttvnw.net crunchyroll.com api.imgur.com "
            // Работа
            + "notion.so notion.com canva.com canva.dev canva-apps.com miro.com linear.app clickup.com "
            + "slack.com slack-edge.com slack-imgs.com slack-files.com slack-core.com slackb.com "
            + "atlassian.com framer.com whimsical.com make.com zapier.com n8n.cloud behance.net "
            + "capcut.com scribd.com scribdassets.com tableau.com "
            // Разработка
            + "jetbrains.com jetbrains.space myjetbrains.com api.jetbrains.ai cursor.com cursor-cdn.com "
            + "cursor.sh cursorapi.com windsurf.com codeium.com api.trae.ai mongodb.com oracle.com "
            + "developer.nvidia.com build.nvidia.com ngc.nvidia.com intel.com amd.com dell.com "
            + "autodesk.com autodesk.net sketchup.com download.teamviewer.com dl.teamviewer.com "
            // Разное
            + "web.archive.org strava.com chess.com formula1.com weather.com wunderground.com "
            + "malwarebytes.com ecosia.org qwant.com tuta.com pcmag.com").split(" ")));

    static {
        DOMAINS.addAll(SUPERCELL_DOMAINS);
    }

    private static final long PAUSE_MS = 60_000;
    private static final long DEADLINE_MS = 4_000;
    /** До секунды ждём другие регионы после первого ответа, чтобы не задерживать сайт сильнее. */
    private static final long REGION_GRACE_MS = 1_000;

    private final List<DnsResolver> resolvers;
    private final ExecutorService workers;
    /** До этого времени DNS посредников не спрашиваем: он не отвечал. */
    private volatile long downUntil;

    public Relays() {
        this(new ArrayList<DnsResolver>(Arrays.asList(
                new DohResolver(DEADLINE_MS, "https://eu.geohide.ru/dns-query"),
                new DohResolver(DEADLINE_MS, "https://geohide.ru/dns-query"),
                new DohResolver(DEADLINE_MS, "https://us.geohide.ru/dns-query"))));
    }

    Relays(DnsResolver resolver) {
        this(Collections.singletonList(resolver));
    }

    Relays(List<DnsResolver> resolvers) {
        this.resolvers = resolvers;
        workers = resolvers.size() > 1 ? Executors.newCachedThreadPool(
                task -> Threads.create(task, "relay")) : null;
    }

    static boolean covers(String host) {
        return inDomains(host, DOMAINS);
    }

    /** UDP/443 для игр нельзя заменить TCP: без него QuicClient не сможет отправить gameplay. */
    static boolean coversGameplay(String host) {
        return inDomains(host, SUPERCELL_DOMAINS);
    }

    /** Chess.com app делает много коротких запросов; ему не нужна задержка на проверки адресов. */
    static boolean coversChess(String host) {
        return host.equals("chess.com") || host.endsWith(".chess.com");
    }

    private static boolean inDomains(String host, Set<String> domains) {
        for (String name = host; ; ) {
            if (domains.contains(name)) return true;
            int dot = name.indexOf('.');
            if (dot < 0) return false;
            name = name.substring(dot + 1);
        }
    }

    @Override
    public byte[] resolve(byte[] query) throws IOException {
        if (VpnEngine.now() < downUntil) throw new IOException("DNS посредников не отвечает");
        try {
            if (resolvers.size() == 1) return resolvers.get(0).resolve(query);
            return resolveRegions(query);
        } catch (IOException e) {
            downUntil = VpnEngine.now() + PAUSE_MS;
            throw e;
        }
    }

    /** Спрашивает регионы параллельно и объединяет их адреса, чтобы один мёртвый не ломал остальные. */
    private byte[] resolveRegions(byte[] query) throws IOException {
        if (resolvers.isEmpty()) throw new IOException("DNS посредников не настроен");
        CompletionService<byte[]> answers = new ExecutorCompletionService<>(workers);
        for (DnsResolver resolver : resolvers) {
            answers.submit(() -> resolver.resolve(query.clone()));
        }
        List<byte[]> addresses = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        byte[] fallback = null;
        IOException last = null;
        String host = DnsMessage.addressQuestion(query);
        // Chess и играм нужен быстрый ответ: ожидание остальных регионов и отдельный TCP-probe
        // только добавляют паузу перед первым подключением.
        boolean fast = host != null && (coversChess(host) || coversGameplay(host));
        long deadline = VpnEngine.now() + DEADLINE_MS;
        long grace = Long.MAX_VALUE;
        for (int i = 0; i < resolvers.size(); i++) {
            long until = addresses.isEmpty() ? deadline : Math.min(deadline, grace);
            long wait = until - VpnEngine.now();
            if (wait <= 0) break;
            Future<byte[]> future;
            try {
                future = answers.poll(wait, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("поиск посредников прерван", e);
            }
            if (future == null) break;
            try {
                byte[] response = future.get();
                if (fallback == null) fallback = response;
                for (byte[] address : DnsMessage.addresses(response)) {
                    if (seen.add(Arrays.toString(address))) addresses.add(address);
                }
                if (fast && !addresses.isEmpty()) break; // один рабочий регион быстрее ожидания остальных
                if (!addresses.isEmpty() && grace == Long.MAX_VALUE) {
                    grace = VpnEngine.now() + REGION_GRACE_MS;
                }
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                last = cause instanceof IOException ? (IOException) cause : new IOException(cause);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("поиск посредников прерван", e);
            }
        }
        if (!addresses.isEmpty()) return DnsMessage.answer(query, addresses, 60);
        if (fallback != null) return fallback;
        if (last != null) throw last;
        throw new IOException("DNS посредников не ответил");
    }

    @Override
    public void reset() {
        downUntil = 0;
        for (DnsResolver resolver : resolvers) resolver.reset();
    }
}
