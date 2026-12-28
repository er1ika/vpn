package io.github.er1ika.localvpn.engine;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Помнит, какой способ работает для сайта. Общий для всех поддоменов: у YouTube и Instagram серверов
 * с видео и фото тысячи, и подбирать способ для каждого заново было бы очень медленно.
 *
 * <p>Методы синхронизированы: кроме движка, памятью пользуются потоки {@link TelegramBridge}.
 */
final class StrategyMemory {
    private static final int SIZE = 500;
    private static final int COUNT = Desync.AUTO_ORDER.length;
    /** Сколько очков за зависания нужно, чтобы отказаться от способа. */
    private static final int LIMIT = 2;
    /** То же для способа, который уже передал много данных: там виновата скорее плохая связь. */
    private static final int LIMIT_PROVED = 6;

    /** Один сервис под разными именами: блокируют их вместе, и способ для них общий. */
    private static final String[][] SERVICES = {
        {"youtube.com", "ytimg.com", "ggpht.com", "youtu.be",
            "youtubei.googleapis.com", "youtube.googleapis.com", "youtube-nocookie.com",
            "youtubekids.com"},
        {"instagram.com", "cdninstagram.com", "facebook.com", "facebook.net", "fbcdn.net", "fb.com",
            "threads.net", "threads.com", "whatsapp.com", "whatsapp.net"},
        {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
            "discordusercontent.com"},
        {"x.com", "twitter.com", "twimg.com", "t.co"},
    };

    /**
     * Российские сайты не блокируют, а маскировка им может только помешать: в сетях с «белыми
     * списками» пропускают лишь то, где имя видно целиком. Если сайт всё же закрыт, подбор идёт дальше.
     */
    private static final String[] LOCAL = {
        "ru", "su", "xn--p1ai", "vk.com", "vk.me", "vk-cdn.net", "vkuser.net", "vkuservideo.net",
        "userapi.com", "mycdn.me", "yandex.net", "yandex.com", "yastatic.net", "ya.cc", "ok.me",
        "avito.st", "tbank-online.com",
    };
    private static final int PLAIN = indexOf(Desync.NONE);
    /** Видеосерверы YouTube: у фильтров для них отдельные правила, поэтому и способ отдельный. */
    private static final String VIDEO = "googlevideo.com";
    private static final int[] FAKES = {
        indexOf(Desync.FAKE_LOCAL), indexOf(Desync.FAKE), indexOf(Desync.FAKE_FAR),
        indexOf(Desync.LATE_URGENT),
    };

    private static final class Choice {
        int index;
        /** Способ хотя бы раз получил ответ. */
        boolean worked;
        boolean proved;
        int stalls;
        /** Когда способ последний раз получил ответ. */
        long workedAt = Long.MIN_VALUE;
        /** Соединения замирали: сначала пробуем подделки, они это лечат. */
        boolean fakesFirst;
        /** Первый способ не сработал: пришлось перейти к запасному. */
        boolean fallback;
        /** Записан ли способ в хранилище. */
        boolean saved;
        /** Способы, которые отвечают, но потом зависают: ответ — ещё не успех. */
        final boolean[] bad = new boolean[COUNT];
        /** Способы, которые не сработали в этом круге подбора. */
        final boolean[] tried = new boolean[COUNT];

        Choice(int index) {
            this.index = index;
        }
    }

    private final StrategyStore store;
    private final Map<String, Choice> bySite =
            new LinkedHashMap<String, Choice>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Choice> eldest) {
                    return size() > SIZE;
                }
            };

    StrategyMemory(StrategyStore store) {
        this.store = store;
    }

    static int indexOf(Desync desync) {
        return Arrays.asList(Desync.AUTO_ORDER).indexOf(desync);
    }

    /** Стоят ли за этим именем серверы, на которых нет ничего, кроме самого сервиса. */
    static boolean ownServers(String host) {
        String site = siteOf(host);
        return site.equals(VIDEO) || site.equals(SERVICES[0][0]) || AddressFinder.covers(host);
    }

    /** Имя, под которым запоминается способ: сервис из списка или две последние части имени. */
    static String siteOf(String host) {
        for (String[] service : SERVICES) {
            for (String domain : service) {
                if (host.equals(domain) || host.endsWith("." + domain)) return service[0];
            }
        }
        int dot = host.lastIndexOf('.');
        int previous = dot < 0 ? -1 : host.lastIndexOf('.', dot - 1);
        return host.substring(previous + 1);
    }

    /** Заново читает сохранённое: при запуске и после смены сети. */
    synchronized void reload() {
        bySite.clear();
        for (Map.Entry<String, Desync> saved : store.load().entrySet()) {
            int index = indexOf(saved.getValue());
            if (index < 0) continue;
            String site = saved.getKey();
            Choice e = new Choice(index);
            e.saved = true;
            if (index != firstFor(site)) {
                e.worked = true;
                e.fallback = true;
            }
            bySite.put(site, e);
        }
    }

    private Choice choiceFor(String site) {
        Choice e = bySite.get(site);
        if (e == null) {
            e = new Choice(defaultFor(site));
            bySite.put(site, e);
        }
        return e;
    }

    private static boolean isBlockedService(String site) {
        if (site.equals(VIDEO) || site.equals("telegram.org") || Relays.covers(site)) return true;
        for (String[] service : SERVICES) {
            if (site.equals(service[0])) return true;
        }
        return false;
    }

    private static int firstFor(String site) {
        for (String domain : LOCAL) {
            if (site.equals(domain) || site.endsWith("." + domain)) return PLAIN;
        }
        if (site.equals("freeze.test")) return indexOf(Desync.SPLIT);
        return 0;
    }

    /** Пока для сервиса способ не подбирался, берём уже проверенный на другом заблокированном сервисе. */
    private int defaultFor(String site) {
        Choice youtube = site.equals(VIDEO) ? bySite.get(SERVICES[0][0]) : null;
        if (youtube != null) return youtube.index;
        if (isBlockedService(site)) {
            for (Map.Entry<String, Choice> entry : bySite.entrySet()) {
                Choice c = entry.getValue();
                if (!entry.getKey().equals(site) && isBlockedService(entry.getKey())
                        && c.worked && (c.fallback || c.bad[0])) {
                    return c.index;
                }
            }
        }
        return firstFor(site);
    }

    synchronized int startFor(String host) {
        String site = siteOf(host);
        Choice e = bySite.get(site);
        return e == null ? defaultFor(site) : e.index;
    }

    /** О сайте пока ничего не известно, и он не российский. */
    synchronized boolean isNew(String host) {
        String site = siteOf(host);
        return !bySite.containsKey(site) && firstFor(site) != PLAIN;
    }

    /** Способ сайта уже получал ответ, с тех пор как телефон подключился к этой сети. */
    synchronized boolean isConfirmed(String host) {
        Choice e = bySite.get(siteOf(host));
        return e != null && e.worked;
    }

    /** Способ признан негодным: отвечает, но замирает после первых килобайтов. */
    synchronized boolean isRejected(String host, int index) {
        Choice e = bySite.get(siteOf(host));
        return e != null && e.bad[index];
    }

    synchronized boolean workedSince(String host, long time) {
        Choice e = bySite.get(siteOf(host));
        return e != null && e.worked && e.workedAt >= time;
    }

    synchronized void preferFakes(String host) {
        choiceFor(siteOf(host)).fakesFirst = true;
    }

    /** Лучший способ, кроме отмеченных битами tried; -1 — таких нет. Выбор сайта не меняет. */
    synchronized int another(String host, int tried) {
        Choice e = choiceFor(siteOf(host));
        boolean[] skip = e.bad.clone();
        for (int i = 0; i < COUNT; i++) skip[i] |= (tried >> i & 1) != 0;
        return best(e, skip);
    }

    /**
     * Следующий способ: сначала те, что уже выручили другие сайты в этой сети. Фильтр у оператора
     * один, поэтому после первого подобранного сайта остальные открываются со второй попытки.
     */
    private int next(Choice e) {
        boolean[] skip = e.bad.clone();
        for (int i = 0; i < COUNT; i++) skip[i] |= e.tried[i];
        int best = best(e, skip);
        if (best >= 0) return best;
        Arrays.fill(e.tried, false); // перебрали все — начинаем сначала
        for (int i = 0; i < COUNT; i++) if (!e.bad[i]) return i;
        return e.index;
    }

    private int best(Choice e, boolean[] skip) {
        if (e.fakesFirst) {
            for (int i : FAKES) if (!skip[i]) return i;
        }
        int[] votes = new int[COUNT];
        for (Map.Entry<String, Choice> other : bySite.entrySet()) {
            Choice c = other.getValue();
            // Первый способ ничего не доказывает: сайт, может быть, и не закрыт.
            if ((c.worked || c.saved) && c.index != firstFor(other.getKey())) votes[c.index]++;
        }
        int best = -1;
        for (int i = 0; i < COUNT; i++) {
            if (!skip[i] && (best < 0 || votes[i] > votes[best])) best = i;
        }
        return best;
    }

    /**
     * Способ не сработал. Возвращает следующий. Если параллельное соединение уже перешло дальше,
     * присоединяется к нему, а не перескакивает через способ.
     */
    synchronized int failed(String host, int index) {
        String site = siteOf(host);
        Choice e = choiceFor(site);
        if (e.index == index) {
            if (index == 0) e.fallback = true;
            e.tried[index] = true;
            e.index = next(e);
            e.worked = false;
            e.proved = false;
            e.stalls = 0;
            // Сохранённый способ одиночным failed() не стираем: один таймаут не доказывает, что
            // способ плох. Стирание — только в reject(), когда поток доказанно замер после ответа.
        }
        return e.index;
    }

    /** Сервер ответил. */
    synchronized void worked(String host, int index) {
        String site = siteOf(host);
        Choice e = choiceFor(site);
        if (e.bad[index]) return;
        e.workedAt = VpnEngine.now();
        if (e.worked && e.index == index) return;
        e.index = index;
        Arrays.fill(e.tried, false);
        e.worked = true;
        e.proved = false;
        e.stalls = 0;
        // Первый способ и так пробуется первым: незачем записывать все посещённые сайты.
        int base = site.equals(VIDEO) ? defaultFor(site) : firstFor(site);
        save(site, e, index == base ? null : Desync.AUTO_ORDER[index]);
    }

    /** Соединение передало столько данных, что заморозка его точно не коснулась. */
    synchronized void proved(String host, int index) {
        worked(host, index);
        Choice e = choiceFor(siteOf(host));
        if (e.index != index) return;
        e.proved = true;
        e.stalls = 0;
    }

    /**
     * Соединение ответило, а потом замерло. Возвращает true, если от способа решено отказаться.
     *
     * @param certainty 2 — данные оборвались на полуслове, 1 — сервер просто молчит
     */
    synchronized boolean stalled(String host, int index, int certainty) {
        Choice e = choiceFor(siteOf(host));
        if (e.index != index) return true; // от него уже отказались
        e.stalls += certainty;
        if (e.stalls < (e.proved ? LIMIT_PROVED : LIMIT)) return false;
        reject(host, index);
        return true;
    }

    /** Способ получил ответ, но пользоваться им нельзя. */
    synchronized void reject(String host, int index) {
        String site = siteOf(host);
        Choice e = choiceFor(site);
        e.bad[index] = true;
        boolean allBad = true;
        for (boolean b : e.bad) allBad &= b;
        if (allBad) Arrays.fill(e.bad, false); // хуже не будет: начинаем сначала
        if (e.index != index) return;
        failed(host, index);
        save(site, e, null);
    }

    private void save(String site, Choice e, Desync desync) {
        if (desync != null || e.saved) store.save(site, desync);
        e.saved = desync != null;
    }
}
