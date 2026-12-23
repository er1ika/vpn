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
        {"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtu.be",
            "youtubei.googleapis.com", "youtube-nocookie.com", "youtubekids.com"},
        {"instagram.com", "cdninstagram.com", "facebook.com", "facebook.net", "fbcdn.net", "fb.com",
            "threads.net", "threads.com", "whatsapp.com", "whatsapp.net"},
        {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"},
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
    private static final int PLAIN = Arrays.asList(Desync.AUTO_ORDER).indexOf(Desync.NONE);

    private static final class Choice {
        int index;
        /** Способ хотя бы раз получил ответ. */
        boolean worked;
        boolean proved;
        int stalls;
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
            int index = Arrays.asList(Desync.AUTO_ORDER).indexOf(saved.getValue());
            if (index < 0) continue;
            Choice e = choiceFor(saved.getKey());
            e.index = index;
            e.saved = true;
        }
    }

    private Choice choiceFor(String site) {
        Choice e = bySite.get(site);
        if (e == null) {
            e = new Choice(firstFor(site));
            bySite.put(site, e);
        }
        return e;
    }

    private static int firstFor(String site) {
        for (String domain : LOCAL) {
            if (site.equals(domain) || site.endsWith("." + domain)) return PLAIN;
        }
        return 0;
    }

    synchronized int startFor(String host) {
        String site = siteOf(host);
        Choice e = bySite.get(site);
        return e == null ? firstFor(site) : e.index;
    }

    /**
     * Следующий способ: сначала те, что уже выручили другие сайты в этой сети. Фильтр у оператора
     * один, поэтому после первого подобранного сайта остальные открываются со второй попытки.
     */
    private int next(Choice e) {
        int[] votes = new int[COUNT];
        for (Map.Entry<String, Choice> other : bySite.entrySet()) {
            Choice c = other.getValue();
            // Первый способ ничего не доказывает: сайт, может быть, и не закрыт.
            if ((c.worked || c.saved) && c.index != firstFor(other.getKey())) votes[c.index]++;
        }
        int best = -1;
        for (int i = 0; i < COUNT; i++) {
            if (!e.tried[i] && !e.bad[i] && (best < 0 || votes[i] > votes[best])) best = i;
        }
        if (best >= 0) return best;
        Arrays.fill(e.tried, false); // перебрали все — начинаем сначала
        for (int i = 0; i < COUNT; i++) if (!e.bad[i]) return i;
        return e.index;
    }

    /**
     * Способ не сработал. Возвращает следующий. Если параллельное соединение уже перешло дальше,
     * присоединяется к нему, а не перескакивает через способ.
     */
    synchronized int failed(String host, int index) {
        Choice e = choiceFor(siteOf(host));
        if (e.index == index) {
            e.tried[index] = true;
            e.index = next(e);
            e.worked = false;
            e.proved = false;
            e.stalls = 0;
        }
        return e.index;
    }

    /** Сервер ответил. */
    synchronized void worked(String host, int index) {
        String site = siteOf(host);
        Choice e = choiceFor(site);
        if (e.bad[index] || (e.worked && e.index == index)) return;
        e.index = index;
        Arrays.fill(e.tried, false);
        e.worked = true;
        e.proved = false;
        e.stalls = 0;
        // Первый способ и так пробуется первым: незачем записывать все посещённые сайты.
        save(site, e, index == firstFor(site) ? null : Desync.AUTO_ORDER[index]);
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
