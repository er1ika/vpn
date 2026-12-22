package io.github.er1ika.localvpn.engine;

import java.util.Map;

/** Хранит подобранные способы между запусками, отдельно для каждой сети. */
public interface StrategyStore {
    /** Способы для сети, к которой телефон подключён сейчас. */
    Map<String, Desync> load();

    /** Запоминает способ для сайта; null — забыть. */
    void save(String site, Desync desync);
}
