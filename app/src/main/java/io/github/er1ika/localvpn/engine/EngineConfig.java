package io.github.er1ika.localvpn.engine;

import java.net.InetAddress;

public final class EngineConfig {
    /**
     * В интернет эти пакеты не уходят, поэтому их размер не ограничен сетью. Чем они крупнее, тем
     * меньше переходов в ядро на каждый мегабайт и меньше нагрузка на процессор.
     */
    public static final int MTU = 9000;
    /** Адрес телефона внутри туннеля и адрес «DNS-сервера», который на самом деле — этот движок. */
    public static final String TUN_ADDRESS = "10.111.222.1";
    public static final String DNS_ADDRESS = "10.111.222.2";

    /** Нужен только Telegram: остальным приложениям DNS не выдаёт адресов IPv6, см. {@link Ipv6}. */
    public static final String TUN_ADDRESS_6 = "fd6c:7670:6e::1";
    /** Все адреса интернета по IPv6. */
    public static final String ROUTE_6 = "2000::";
    public static final int ROUTE_6_PREFIX = 3;

    /** null — автоматический подбор для каждого сайта. */
    public final Desync desync;
    /** Отклонять UDP/443, чтобы приложения перешли с QUIC на TCP, где работает {@link Desync}. */
    public final boolean blockQuic;
    /** Разрешены ли для Telegram чужие домены за Cloudflare, см. {@link TelegramBridge}. */
    public final boolean telegramSpare;

    public EngineConfig(Desync desync, boolean blockQuic, boolean telegramSpare) {
        this.desync = desync;
        this.blockQuic = blockQuic;
        this.telegramSpare = telegramSpare;
    }

    static int ipToInt(String literal) {
        try {
            return Packets.readInt(InetAddress.getByName(literal).getAddress(), 0);
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(literal, e);
        }
    }
}
