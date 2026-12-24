package io.github.er1ika.localvpn.engine;

import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Вспомогательные потоки. Непредвиденная ошибка в любом потоке закрывает на Android всё приложение, а
 * тут она касается одного соединения или вопроса: записываем её и работаем дальше.
 */
public final class Threads {
    private Threads() {}

    public static Thread create(Runnable task, String name) {
        Thread t = new Thread(task, name);
        t.setDaemon(true);
        t.setUncaughtExceptionHandler((thread, e) -> Logger.getLogger("vpn").log(Level.WARNING,
                "ошибка в потоке " + thread.getName(), e));
        return t;
    }
}
