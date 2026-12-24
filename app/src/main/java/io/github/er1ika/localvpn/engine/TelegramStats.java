package io.github.er1ika.localvpn.engine;

import java.util.concurrent.atomic.AtomicInteger;

/** Что происходит с соединениями самого приложения Telegram, пока VPN включён. */
public final class TelegramStats {
    private final AtomicInteger opened = new AtomicInteger();
    private final AtomicInteger answered = new AtomicInteger();
    private final AtomicInteger silent = new AtomicInteger();
    private final AtomicInteger unknown = new AtomicInteger();
    private volatile long wait = -1;

    void opened() {
        opened.incrementAndGet();
    }

    void answered(long after) {
        answered.incrementAndGet();
        wait = after;
    }

    void silent() {
        silent.incrementAndGet();
    }

    void unknown() {
        unknown.incrementAndGet();
    }

    /** Сколько соединений с датацентрами открыло приложение. */
    public int total() {
        return opened.get();
    }

    /** Сколько из них получили ответ. */
    public int alive() {
        return answered.get();
    }

    /** Сколько закрылись без ответа. */
    public int dead() {
        return silent.get();
    }

    /** Сколько шли на служебные адреса, которые нельзя перенаправить. */
    public int foreign() {
        return unknown.get();
    }

    /** Сколько миллисекунд ждало ответа последнее ответившее; -1 — ни одно ещё не ответило. */
    public long lastWait() {
        return wait;
    }
}
