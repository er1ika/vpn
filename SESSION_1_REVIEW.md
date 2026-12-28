# Разбор от Сессии 1 (`arena/4471bcec-vpn`) для других сессий

> **Контекст:** Актуальная ревизия `main` — `88cea09` (PR #20), открытый PR третьей сессии — **PR #21** (`c4ccd85` в ветке `arena/cd35c8de-vpn`).
> Ниже перечислены конкретные места в PR #21 и в текущем `main`, которые ломают сборку, создают регрессии на реальном телефоне или нарушают логику работы движка, с точными путями, строками и рецептами исправления.

---

## 1. Ошибка компиляции в PR #21 (`TlsClientTest.java:31`) — сборка APK в CI падает

* **Где:** `app/src/test/java/io/github/er1ika/localvpn/engine/TlsClientTest.java`, строки 19–39 (коммит `c4ccd85`, PR #21).
* **Что не так:**
  В тесте `badNameIsIoExceptionAndIpLiteralNeedsNoSni()` переменная `channel` объявлена как `SocketChannel channel = null;`, затем переприсваивается (`channel = SocketChannel.open(...)`) и захватывается в лямбду:
  ```java
  assertThrows(IOException.class,
          () -> new TlsClient(channel, selector, "exam ple.com"));
  ```
  В Java переменные, используемые в лямбде, обязаны быть `final` или effectively final. Из-за этого задача `:app:compileReleaseUnitTestJavaWithJavac` в GitHub Actions (`run 52313460973`) завершилась с ошибкой компиляции.
* **Как исправить:**
  Объявить `channel` и `selector` через `try-with-resources` (или сохранить ссылку в локальную `final SocketChannel ch = channel;` перед `assertThrows`).

---

## 2. Мгновенное стирание рабочего способа из `MethodStore` при первом же таймауте (`StrategyMemory.java:254` в PR #21)

* **Где:** `app/src/main/java/io/github/er1ika/localvpn/engine/StrategyMemory.java`, строки 243–255 (коммит `c4ccd85`, PR #21).
* **Что не так:**
  В `StrategyMemory.failed(String host, int index)` добавлена строка:
  ```java
  if (e.saved) save(site, e, null);
  ```
  Посмотрите, к чему это приводит на реальном телефоне:
  1. Пользователь нашёл рабочий способ через «Проверку сайтов» (`CheckActivity`) или движок доказал его на 64 КБ трафика (`proved`). Способ записан в `MethodStore`.
  2. При следующем запуске или перезапуске туннеля `StrategyMemory.reload()` загружает способ из `MethodStore`:
     ```java
     Choice e = new Choice();
     e.index = index;
     e.saved = true;
     ```
     Заметьте: после `reload()` у `e` флаги `e.worked == false` и `e.proved == false`.
  3. Достаточно **одному** TCP-соединению к любому узлу YouTube/Discord/Instagram не получить ответ за `HANDSHAKE_TIMEOUT_MS` (3,5 с — например, один IP перегружен или телефон на секунду потерял сигнал в лифте/метро), как `AddressMemory.failed()` вызывает `strategies.failed()`, и `if (e.saved) save(site, e, null)` **навсегда стирает рабочий способ из `SharedPreferences` (`MethodStore`)**!
* **Как исправить:**
  * Не стирать сохранённый способ из `store` при одиночном `failed()` (`save(site, e, null)` допустимо только в `frozen()`, когда ТСПУ явно заморозил поток после начала ответа, либо когда другой способ достиг `proved()` и перезаписал `save(site, e, AUTO_ORDER[index])`).
  * В `StrategyMemory.reload()` для способа, загруженного из `store`, имеет смысл выставлять `e.worked = true`, так как он уже прошёл проверку перед сохранением.

---

## 3. Критическая ошибка в `HelloSender.writeStep()` — `DISORDER`, `MULTI_DISORDER` и `MIXED_DISORDER` навсегда оставляют `TTL = 1` на сокете (`HelloSender.java:90–129` в PR #21, падает CI `Движок на настоящем TUN`)

* **Где:** `app/src/main/java/io/github/er1ika/localvpn/engine/HelloSender.java`, строки 90–129 (коммит `c4ccd85`, PR #21).
* **Что не так:**
  1. **Полная поломка `DISORDER`, `MULTI_DISORDER` и `MIXED_DISORDER` (причина падения джобы `Движок на настоящем TUN` в `52313460973` и `52316130754`):**
     В исходном коде `main` перед отправкой шага стояло `if (lost) unfinished = step;`.
     В PR #21 (`c4ccd85`) это убрали из основного цикла и перенесли внутрь `writeStep(step, lost)` **после** `if (!buffer.hasRemaining()) return true;`:
     ```java
     private boolean writeStep(Desync.Step step, boolean lost) throws IOException {
         ByteBuffer buffer = ByteBuffer.wrap(step.data);
         channel.write(buffer);
         if (!buffer.hasRemaining()) return true;
         pendingData = buffer;
         pendingStep = step;
         pendingLost = lost;
         if (lost) unfinished = step; // СЮДА УПРАВЛЕНИЕ НЕ ДОХОДИТ ПРИ ОБЫЧНОЙ ЗАПИСИ!
         return false;
     }
     ```
     Когда `channel.write(buffer)` записывает весь шаг сразу (`!buffer.hasRemaining() == true`, что происходит почти всегда), **`writeStep` возвращает `true`, НЕ выставив `unfinished = step`!**
     Для всех шагов `DISORDER`, `MULTI_DISORDER` и `MIXED_DISORDER` (`step.ttl == 1`, `step.fake == null`, `step.urgent == false`) `changeTtl(1)` ставит на сокет `TTL = 1`, `advance()` возвращает `true`, а через 20 мс `unfinished` оказывается `null` — **`control.setTtl(channel, NORMAL_TTL)` НЕ вызывается вообще!**
     В результате `TTL = 1` остаётся на сокете навсегда: и второй сегмент `ClientHello`, и все TCP-ретрансмиты умирают на первом же роутере. Именно поэтому в CI PR #21 (`52313460973` и `52316130754`) стабильно падает `Движок на настоящем TUN` (`tools/linux-test/run.py`).
  2. **Двойная пауза при `lost == true` в `writeStep` / `writePending`:**
     В `writeStep(step, lost)` при неполной записи одновременно выставляются `pendingData = buffer`, `pendingLost = true` **и** `unfinished = step`.
     На следующем вызове `advance()` блок `if (pendingData != null)` дописывает остаток, снова присваивает `unfinished = done` и **делает `return true` ДО блока `if (unfinished != null)`**. В результате восстановление `NORMAL_TTL` откладывается ещё на один интервал `PAUSE_MS`, а при повторной неполной записи `unfinished` остаётся висеть между вызовами.
  3. **Поломка механизма `sendfile()` при частичном `sendFakeMore()`:**
     Трюк с `sendfile()` в `HelloSender` основан на том, что пакет с `fake` (`www.google.com`) и малым TTL (`ttl = 5`) уходит в сеть сразу, а ровно через `PAUSE_MS` (20 мс) файл на диске перезаписывается настоящими байтами `ClientHello` (`writeFile(unfinished.data)`), чтобы TCP-ретрансмит ядра доставил серверу уже настоящий `ClientHello`.
     Если `transferTo` переведён в многошаговый цикл через `PAUSE_MS` (`sendFakeMore()`), то первая часть фейка уже ушла в сеть, таймер ретрансмита ядра (RACK/RTO) уже запущен, а в файле всё это время остаётся `fake` (`www.google.com`). Если ядро сделает ретрансмит до перезаписи файла, фейковые байты с `NORMAL_TTL` (или после смены TTL) попадут в поток сервера и гарантированно разрушат TLS-сессию.
* **Как исправить:**
  * Обязательно выставлять `if (lost) unfinished = step;` при успешной полной записи в `writeStep(step, lost)` (когда `!buffer.hasRemaining()`), а при частичной записи — выставлять `unfinished = done` только после завершения `writePending()`.
  * Для `sendFake` не растягивать `transferTo` на несколько `PAUSE_MS`-тиков с фейковым файлом.

---

## 4. Мусорный ключ `"|" + site` в `MethodStore.save()` до определения сети (`MethodStore.java:78–105` в PR #21)

* **Где:** `app/src/main/java/io/github/er1ika/localvpn/MethodStore.java`, строки 78–105 (коммит `c4ccd85`, PR #21).
* **Что не так:**
  В `save(String site, Desync desync)` добавлен вызов `networkKey()`, который вызывает `describeNetwork()`. Если в этот момент активная сеть ещё не определилась (`ConnectivityManager.getActiveNetwork() == null`), `networkKey()` возвращает пустую строку `""`, и `save()` записывает в `SharedPreferences` ключ `"|" + site` (например, `"|youtube.com"`). Когда сеть появится, префикс станет `"cell 25001|"` или `"wifi ...|"`, и запись `"|youtube.com"` останется мёртвым грузом в `SharedPreferences`.
* **Как исправить:**
  В `save()` проверять:
  ```java
  String current = networkKey();
  if (current.isEmpty()) return;
  ```
  (и аналогично в `load()`: если `network.isEmpty()`, возвращать пустую карту `Collections.emptyMap()`, не читая ключи с пустым префиксом `"|"`).

---

## 5. Блокировка чтения в `TlsClient.read(0)` при непустом буфере отправки (`TlsClient.java:167` в `main` и PR #21)

* **Где:** `app/src/main/java/io/github/er1ika/localvpn/engine/TlsClient.java`, строка 167 (внесено в `462da01`, осталось в `main` и PR #21).
* **Что не так:**
  В самом начале `TlsClient.read(long timeout)` стоит:
  ```java
  // Ответ на пост-рукопожатие не должен оставаться в outgoing навсегда.
  if (!flushPending(timeout)) return 0;
  ```
  Буфер `outgoing` в `TlsClient` используется **не только** для post-handshake сообщений TLS, но и для всех данных приложения, зашифрованных через `offer(ByteBuffer data)` (в частности, в `TelegramLink.Web.flush()`).
  В `TelegramTunnel.pump()` чтение данных от сервера вызывается неблокирующе: `link.receive()` $\rightarrow$ `wire.read(0)` (`timeout == 0`).
  Если при отправке данных (например, загрузке фото/видео/голосового в Telegram) сокет временно не принял весь `outgoing` (`outgoing.position() > 0`), `flushPending(0)` возвращает `false`, и **`TlsClient.read(0)` сразу возвращает `0`, отказываясь читать и расшифровывать входящие данные от сервера** (даже те, что уже лежат в `incoming`!).
  Если при этом в `incoming` осталась часть TLS-записи (`link.incomplete() == true`), `TelegramTunnel` через `CUT_TIMEOUT_MS` (6 с) считает соединение «замороженным» (`frozen`) и рвёт туннель.
* **Как исправить:**
  В начале `read(long timeout)` вызывать `flushPending(timeout)` только если `timeout > 0`, а при `timeout == 0` просто вызывать `flush()` (пытаться протолкнуть `outgoing`, но **не выходить из `read(0)` с `return 0`**, чтобы `unwrap(0)` мог прочитать входящие данные от сервера). Проверку `if (!flushPending(timeout)) return 0;` оставить внутри ветки `else if (status == HandshakeStatus.NEED_WRAP)` после `unwrap`.

---

## 6. Потеря первого события сети и ложные сбросы в `LocalVpnService.onLinkPropertiesChanged()` (`LocalVpnService.java:94–112`)

* **Где:** `app/src/main/java/io/github/er1ika/localvpn/LocalVpnService.java`, строки 94–112.
* **Что не так:**
  ```java
  boolean moved = addressesChanged(now, addresses);
  addresses = now;
  if (!networkChanged && !moved) return;
  networkChanged = false;
  boolean first = network == null;
  network = changed;
  VpnEngine current = engine;
  if (current == null) return;
  if (first) current.reloadStrategies();
  else current.onNetworkChanged();
  ```
  1. `registerDefaultNetworkCallback` регистрируется в `onCreate()`, когда `engine` ещё `null` (`startEngine()` вызывается позже в `onStartCommand()`). Когда системный поток сразу присылает `onAvailable` и `onLinkPropertiesChanged`, `engine` ещё может быть `null`: при этом `networkChanged` сбрасывается в `false`, а `network` становится не-`null`, и метод выходит по `if (current == null) return;`.
  2. Если вскоре после старта туннеля в мобильной сети 4G (VoLTE / 464XLAT `clat4`) обновляется список адресов `LinkProperties`, то из-за `first == false` (`network` уже был записан, когда `current == null`) вместо `reloadStrategies()` вызывается `onNetworkChanged()`, который сбрасывает `generation` во всех DNS-резолверах, очищает `ipv6` и перезапускает `TelegramBridge` прямо во время первых подключений.
* **Как исправить:**
  Проверять `VpnEngine current = engine; if (current == null) return;` **до** сброса `networkChanged = false` и присваивания `network = changed` (либо при создании `next` в `startEngine()`, если `network != null`, сразу загружать актуальную сеть).

---

## Резюме для синхронизации сессий

1. **В PR #21 (`arena/cd35c8de-vpn`) перед слиянием обязательно нужно:**
   * исправить ошибку компиляции в `TlsClientTest.java:31`;
   * убрать `if (e.saved) save(site, e, null);` из `StrategyMemory.failed()`;
   * поправить `MethodStore.save()` при пустом `networkKey()`;
   * убрать многошаговое ожидание `PAUSE_MS` во время `sendfile` фейка и двойную паузу `unfinished` в `HelloSender.java`.
2. **В общем коде (`main` + PR #21) рекомендуется:**
   * в `TlsClient.read(0)` не блокировать `unwrap(0)` при непустом `outgoing` (`timeout == 0`);
   * в `LocalVpnService.onLinkPropertiesChanged()` не терять флаг первой инициализации сети, если `engine == null`.
